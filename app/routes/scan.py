from fastapi import APIRouter, HTTPException, BackgroundTasks
from app.models.schema import ScanRequest, ScanResponse, ScanStatus
from app.services.github_service import GitHubService
from app.services.static_analyzer import StaticAnalyzer
from app.services.llm_analyzer import LLMAnalyzer
from app.ml.predictor import predict_severity, calculate_security_score
from app.database.db import db
import uuid
from datetime import datetime
import logging
import hashlib

router = APIRouter()
logger = logging.getLogger(__name__)

github_service = GitHubService()
static_analyzer = StaticAnalyzer()
llm_analyzer = LLMAnalyzer()

# ── Vulnerability type → danger weight (0–15 bonus points) ───────────────────
_TYPE_WEIGHTS = {
    # Critical injection attacks
    "sql_injection":       15, "sqli":                15,
    "command_injection":   15, "os_injection":        15,
    "code_injection":      14,
    # Remote / server-side
    "xxe":                 13, "ssrf":                13,
    "deserialization":     13, "insecure_deserial":   13,
    # Injection / auth
    "xss":                 10, "csrf":                 9,
    "path_traversal":      10, "directory_traversal": 10,
    "open_redirect":        8,
    # Secrets / config
    "hardcoded_secret":    12, "hardcoded_password":  12,
    "hardcoded_key":       12,
    # Crypto
    "weak_cryptography":    9, "insecure_random":      8,
    "broken_auth":         11,
    # Low impact
    "information_disclosure": 4, "missing_header":    3,
}

_BANDIT_CONFIDENCE_MAP = {"HIGH": 1.0, "MEDIUM": 0.75, "LOW": 0.55}

def _compute_risk_score(vuln: dict, index: int) -> tuple[float, float]:
    """
    Return (risk_score 0-100, confidence 0.0-1.0) computed from real signals.

    Score ranges are CLAMPED per severity so they can never overlap:
        HIGH   → 70 – 100
        MEDIUM → 35 – 69
        LOW    →  1 – 34

    Within each band, bonuses differentiate how dangerous a finding is
    relative to other findings of the same severity.
    """
    severity  = str(vuln.get("severity", "LOW")).upper()
    tool      = str(vuln.get("tool", "")).lower()
    vuln_type = str(vuln.get("type", "")).lower()

    # 1. Severity band definition  (min, max, base)
    BANDS = {
        "HIGH":   (70, 100, 70),
        "MEDIUM": (35,  69, 35),
        "LOW":    ( 1,  34,  1),
    }
    band_min, band_max, base = BANDS.get(severity, BANDS["MEDIUM"])
    band_width = band_max - band_min   # 30 points to distribute within the band

    # 2. Type-based bonus scaled to 0 – 50 % of band width
    type_bonus_raw = 0
    for key, weight in _TYPE_WEIGHTS.items():
        if key in vuln_type:
            type_bonus_raw = weight   # 0 – 15
            break
    # Normalise: max weight (15) maps to 50 % of band width
    type_bonus = round((type_bonus_raw / 15) * (band_width * 0.50))

    # 3. Tool confidence signal (scaled to 0 – 30 % of band width)
    if tool == "bandit":
        raw_conf = vuln.get("confidence", "MEDIUM")
        confidence = _BANDIT_CONFIDENCE_MAP.get(
            raw_conf.upper() if isinstance(raw_conf, str) else "MEDIUM", 0.75
        ) if isinstance(raw_conf, str) else float(raw_conf)
    else:
        # Semgrep: derive confidence from severity
        confidence = {"HIGH": 0.88, "MEDIUM": 0.78, "LOW": 0.62}.get(severity, 0.75)

    # Map confidence 0.0-1.0 → 0 to 30 % of band width
    conf_bonus = round(confidence * (band_width * 0.30))

    # 4. Deterministic jitter: 0 – 20 % of band width
    #    Hash of (file + line) → unique score per finding, repeatable across runs
    jitter_input = f"{vuln.get('file', '')}{vuln.get('line', index)}"
    jitter = int(hashlib.md5(jitter_input.encode()).hexdigest(), 16) % max(1, int(band_width * 0.20) + 1)

    # 5. Clamp strictly within severity band — can NEVER cross into another band
    raw = base + type_bonus + conf_bonus + jitter
    risk_score = float(max(band_min, min(band_max, raw)))

    return risk_score, round(confidence, 3)

@router.post("/scan", response_model=ScanResponse)
async def start_scan(request: ScanRequest, background_tasks: BackgroundTasks):
    """Start a new vulnerability scan"""
    scan_id = str(uuid.uuid4())
    
    if not github_service.validate_url(request.repo_url):
        raise HTTPException(status_code=400, detail="Invalid GitHub repository URL")
    
    # Insert scan record
    scans_collection = db.get_collection("scans")
    scans_collection.insert_one({
        "scan_id": scan_id,
        "repo_url": request.repo_url,
        "timestamp": datetime.utcnow(),
        "status": "pending",
        "progress": 0.0,
        "message": "Scan queued"
    })
    
    # Start background processing
    background_tasks.add_task(process_scan, scan_id, request.repo_url)
    
    return ScanResponse(
        scan_id=scan_id,
        status="started",
        message="Scan initiated successfully. Use /report/{scan_id} to check results."
    )

@router.get("/scan/{scan_id}/status", response_model=ScanStatus)
async def get_scan_status(scan_id: str):
    """Get current status of a scan"""
    scans_collection = db.get_collection("scans")
    scan = scans_collection.find_one({"scan_id": scan_id})
    
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    
    return ScanStatus(
        scan_id=scan_id,
        status=scan.get("status", "unknown"),
        progress=scan.get("progress", 0.0),
        message=scan.get("message", "")
    )

def process_scan(scan_id: str, repo_url: str):
    """
    Background task — hybrid scanning pipeline.

    1. Clone repository
    2. Run Semgrep + Bandit (LOCAL, no API)
    3. Send vulnerability summary to Groq for explanation (1–2 API calls)
    4. Classify risks with ML model
    5. Store results
    """
    scans_collection = db.get_collection("scans")
    vulns_collection = db.get_collection("vulnerabilities")
    
    repo_path = None
    
    try:
        # ── Step 1: Clone ────────────────────────────────────────────
        scans_collection.update_one(
            {"scan_id": scan_id},
            {"$set": {"status": "cloning", "progress": 10, "message": "Cloning repository..."}}
        )
        
        repo_path = github_service.clone_repository(repo_url, scan_id)
        if not repo_path:
            raise Exception("Failed to clone repository")
        
        # ── Step 2: Static analysis (LOCAL) ──────────────────────────
        scans_collection.update_one(
            {"scan_id": scan_id},
            {"$set": {
                "status": "analyzing",
                "progress": 30,
                "message": "Running static analysis (Semgrep + Bandit)..."
            }}
        )
        
        static_vulns = static_analyzer.run_analysis(repo_path)
        logger.info("Scan %s: static analysis found %d vulnerabilities", scan_id, len(static_vulns))
        
        if not static_vulns:
            # No findings — still mark as completed
            scans_collection.update_one(
                {"scan_id": scan_id},
                {"$set": {
                    "status": "completed",
                    "progress": 100,
                    "message": "Scan completed. No vulnerabilities detected.",
                    "total_vulnerabilities": 0,
                    "high": 0, "medium": 0, "low": 0,
                    "ai_analysis": {
                        "explanations": [],
                        "summary": "No vulnerabilities were detected by static analysis tools."
                    },
                    "completed_at": datetime.utcnow()
                }}
            )
            return
        
        # ── Step 3: ML risk classification (MANDATORY) ───────────────
        scans_collection.update_one(
            {"scan_id": scan_id},
            {"$set": {
                "status": "classifying",
                "progress": 50,
                "message": "Classifying risks with ML model..."
            }}
        )
        
        classified_vulns = []
        for idx, vuln in enumerate(static_vulns):
            snippet = vuln.get("code_snippet", "")
            predicted_sev = predict_severity(snippet)
            vuln["severity"] = predicted_sev

            # Compute real risk_score and confidence from actual signals
            risk_score, confidence = _compute_risk_score(vuln, idx)
            vuln["risk_score"]  = risk_score
            vuln["confidence"]  = confidence
            classified_vulns.append(vuln)
            
        # ── Step 4: AI explanation (1–2 API calls) ───────────────────
        scans_collection.update_one(
            {"scan_id": scan_id},
            {"$set": {
                "status": "explaining",
                "progress": 70,
                "message": f"Generating AI explanations for {len(classified_vulns)} findings..."
            }}
        )
        
        ai_analysis = llm_analyzer.explain_vulnerabilities(classified_vulns)
        
        ai_lookup = {}
        for exp in ai_analysis.get("explanations", []):
            key = (exp.get("file", ""), exp.get("line"))
            ai_lookup[key] = exp
        
        # ── Step 5: Format Final Output JSON ─────────────────────────
        final_results = []
        for vuln in classified_vulns:
            key = (vuln.get("file", ""), vuln.get("line"))
            ai_exp = ai_lookup.get(key, {})
            
            # Follow requested TASK 10 format
            final_results.append({
                "vulnerability": vuln.get("type", "unknown"),
                "severity": vuln.get("severity", "HIGH"),
                "confidence": vuln.get("confidence", 0.85),
                "explanation": ai_exp.get("explanation", "Generated by LLM"),
                
                # Extended fields for full app compatibility
                "file_path": vuln.get("file", "unknown"),
                "line_number": vuln.get("line"),
                "fix_suggestion": ai_exp.get("fix_suggestion", "Review and remediate this finding."),
                "code_snippet": vuln.get("code_snippet", ""),
                "tool": vuln.get("tool", "unknown"),
                "scan_id": scan_id,
                "timestamp": datetime.utcnow()
            })
        
        # ── Step 6: Store results ────────────────────────────────────
        if final_results:
            vulns_collection.insert_many(final_results)
        
        # Calculate overall security score using the new predictor function
        security_score = calculate_security_score(final_results)
        
        # Count severities
        high_count = sum(1 for v in final_results if v.get("severity", "").upper() == "HIGH")
        medium_count = sum(1 for v in final_results if v.get("severity", "").upper() == "MEDIUM")
        low_count = sum(1 for v in final_results if v.get("severity", "").upper() == "LOW")
        
        scans_collection.update_one(
            {"scan_id": scan_id},
            {"$set": {
                "status": "completed",
                "progress": 100,
                "message": f"Scan completed. Found {len(final_results)} vulnerabilities.",
                "total_vulnerabilities": len(final_results),
                "high": high_count,
                "medium": medium_count,
                "low": low_count,
                "security_score": security_score,
                "ai_analysis": ai_analysis,
                "completed_at": datetime.utcnow()
            }}
        )
        
        logger.info("Scan %s completed. Found %d issues.", scan_id, len(classified_vulns))
        
    except Exception as e:
        logger.error("Error processing scan %s: %s", scan_id, e)
        scans_collection.update_one(
            {"scan_id": scan_id},
            {"$set": {"status": "failed", "progress": 0, "message": str(e)}}
        )
    finally:
        if repo_path:
            github_service.cleanup(repo_path)