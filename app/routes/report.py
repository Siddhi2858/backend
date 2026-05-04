from fastapi import APIRouter, HTTPException
from app.models.schema import VulnerabilityReport, VulnerabilityDetail, AIAnalysis
from app.database.db import db
from typing import List
from datetime import datetime

router = APIRouter()

@router.get("/report/{scan_id}", response_model=VulnerabilityReport)
async def get_report(scan_id: str):
    """Get vulnerability report for a scan"""
    scans_collection = db.get_collection("scans")
    vulns_collection = db.get_collection("vulnerabilities")
    
    scan = scans_collection.find_one({"scan_id": scan_id})
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    
    if scan.get("status") != "completed":
        raise HTTPException(status_code=400, detail=f"Scan status: {scan.get('status')}. Please wait for completion.")
    
    # Get vulnerabilities
    vulns_cursor = vulns_collection.find({"scan_id": scan_id})
    vulnerabilities = list(vulns_cursor)
    
    # Build details
    details = []
    for vuln in vulnerabilities:
        details.append(VulnerabilityDetail(
            file_name=vuln.get('file_path', 'unknown'),
            vulnerability_type=vuln.get('vulnerability', vuln.get('vulnerability_type', 'Unknown')),
            severity=vuln.get('severity', 'low').lower(),
            explanation=vuln.get('explanation', ''),
            fix_suggestion=vuln.get('fix_suggestion', ''),
            line_number=vuln.get('line_number'),
            # Use stored risk_score if present; fall back to confidence-derived value for legacy records
            risk_score=vuln.get('risk_score') or round(vuln.get('confidence', 0.85) * 100),
            risk_classification=vuln.get('risk_classification', vuln.get('severity', 'low').capitalize()),
            code_snippet=vuln.get('code_snippet'),
            tool=vuln.get('tool')
        ))
    
    # Sort by severity (high -> low)
    severity_order = {'high': 0, 'medium': 1, 'low': 2}
    details.sort(key=lambda x: severity_order.get(x.severity, 3))
    
    # Build AI analysis block from stored scan data
    ai_data = scan.get("ai_analysis", {})
    ai_analysis = AIAnalysis(
        explanations=ai_data.get("explanations", []),
        summary=ai_data.get("summary", "")
    )
    
    summary = f"Found {len(details)} vulnerabilities: "
    summary += f"{scan.get('high', 0)} High, "
    summary += f"{scan.get('medium', 0)} Medium, "
    summary += f"{scan.get('low', 0)} Low risk issues."
    
    return VulnerabilityReport(
        scan_id=scan_id,
        repo_url=scan.get('repo_url', ''),
        timestamp=scan.get('timestamp', datetime.utcnow()),
        total_vulnerabilities=len(details),
        high=scan.get('high', 0),
        medium=scan.get('medium', 0),
        low=scan.get('low', 0),
        details=details,
        ai_analysis=ai_analysis,
        summary=summary
    )

@router.get("/reports", response_model=List[dict])
async def list_reports():
    """List all completed scans"""
    scans_collection = db.get_collection("scans")
    scans = scans_collection.find(
        {"status": "completed"},
        {"_id": 0, "scan_id": 1, "repo_url": 1, "timestamp": 1, 
         "total_vulnerabilities": 1, "high": 1, "medium": 1, "low": 1}
    ).sort("timestamp", -1).limit(50)
    
    return list(scans)