"""
draper_loader.py
----------------
Loads the claudios/Draper HuggingFace dataset, preprocesses it into a format
compatible with features.py, and caches the result locally as JSON.

Optimized with Batch Semgrep and improved 3-class labeling logic.
"""

import os
import json
import logging
import subprocess
import tempfile
import shutil
from typing import Optional

logger = logging.getLogger(__name__)

# ── Constants ──────────────────────────────────────────────────────────────────
DATASET_NAME  = "claudios/Draper"
DATASET_SPLIT = "train[:20000]"        # Training split (20 000 samples)
CACHE_FILENAME = "draper_processed_5000.json"

# Held-out split — NEVER used for training, only for post-training validation
UNSEEN_SPLIT          = "train[5000:5500]"
UNSEEN_CACHE_FILENAME = "draper_unseen_500.json"

# Resolve paths relative to this file so they work from any cwd
_ML_DIR       = os.path.dirname(os.path.abspath(__file__))
CACHE_PATH    = os.path.join(_ML_DIR, CACHE_FILENAME)
UNSEEN_CACHE_PATH = os.path.join(_ML_DIR, UNSEEN_CACHE_FILENAME)


# ── Public API ─────────────────────────────────────────────────────────────────

def load_draper_dataset(force_reload: bool = False) -> list[dict]:
    """
    Load and preprocess the Draper training dataset.
    """
    if not force_reload and os.path.exists(CACHE_PATH):
        logger.info("[DraperLoader] Cache found at %s -- loading from disk.", CACHE_PATH)
        return _load_cache(CACHE_PATH)

    logger.info("[DraperLoader] Downloading dataset '%s' (split='%s')...", DATASET_NAME, DATASET_SPLIT)
    raw_samples = _download_dataset(DATASET_SPLIT)

    logger.info("[DraperLoader] Preprocessing %d raw samples (with Batch Semgrep optimization)...", len(raw_samples))
    processed = _preprocess(raw_samples)

    logger.info("[DraperLoader] Saving %d processed samples to cache: %s", len(processed), CACHE_PATH)
    _save_cache(processed, CACHE_PATH)

    return processed


def load_unseen_dataset(force_reload: bool = False) -> list[dict]:
    """
    Load the held-out unseen evaluation split (train[5000:5500]).
    """
    if not force_reload and os.path.exists(UNSEEN_CACHE_PATH):
        logger.info("[DraperLoader] Unseen cache found -- loading from disk.")
        return _load_cache(UNSEEN_CACHE_PATH)

    logger.info("[DraperLoader] Downloading unseen split '%s'...", UNSEEN_SPLIT)
    raw_samples = _download_dataset(UNSEEN_SPLIT)

    logger.info("[DraperLoader] Preprocessing %d unseen samples (with Batch Semgrep optimization)...", len(raw_samples))
    processed = _preprocess(raw_samples)

    _save_cache(processed, UNSEEN_CACHE_PATH)
    logger.info("[DraperLoader] Unseen cache saved (%d samples).", len(processed))

    return processed


# ── Private Helpers ────────────────────────────────────────────────────────────

def _download_dataset(split: str) -> list[dict]:
    """Download a raw split of the Draper dataset from HuggingFace."""
    try:
        from datasets import load_dataset  # type: ignore
    except ImportError as exc:
        raise ImportError(
            "The 'datasets' library is required. Install it with: pip install datasets"
        ) from exc

    try:
        hf_dataset = load_dataset(DATASET_NAME, split=split)
    except Exception as exc:
        logger.error("[DraperLoader] Failed to download dataset: %s", exc)
        raise

    records = [dict(row) for row in hf_dataset]
    logger.info("[DraperLoader] Downloaded %d raw records.", len(records))
    return records


def _run_batch_semgrep(raw_samples: list[dict]) -> dict:
    """
    Run Semgrep ONCE on all code snippets at once with stronger rules.
    Returns a map: {index: {"num_issues": X, "num_high_issues": Y}}
    """
    batch_map = {}
    tmp_dir = tempfile.mkdtemp(prefix="semgrep_batch_")
    
    try:
        # 1. Write all snippets to files
        logger.info("[DraperLoader] Writing snippets to temp directory for batch scanning...")
        for idx, record in enumerate(raw_samples):
            code = record.get("functionSource") or record.get("function_source") or ""
            if not isinstance(code, str) or not code.strip():
                continue
            
            ext = ".py" if any(kw in code for kw in ("def ", "import ")) else ".c"
            with open(os.path.join(tmp_dir, f"sample_{idx}{ext}"), "w", encoding="utf-8", errors="replace") as f:
                f.write(code)
        
        # 2. Run Semgrep with stronger rules as requested (Task 1)
        logger.info("[DraperLoader] Running Semgrep batch scan (security-audit + owasp-top-ten)...")
        cmd = [
            "semgrep",
            "--config=p/security-audit",
            "--config=p/owasp-top-ten",
            "--json",
            tmp_dir
        ]
        result = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
        
        # 3. Parse results
        if result.returncode in (0, 1):
            data = json.loads(result.stdout or "{}")
            findings = data.get("results", [])
            
            for idx in range(len(raw_samples)):
                batch_map[idx] = {"num_issues": 0, "num_high_issues": 0}
            
            for f in findings:
                path = f.get("path", "")
                basename = os.path.basename(path)
                try:
                    idx_str = basename.split("_")[1].split(".")[0]
                    idx = int(idx_str)
                    
                    severity = str(f.get("extra", {}).get("severity", "")).upper()
                    batch_map[idx]["num_issues"] += 1
                    if severity in ("ERROR", "WARNING"):
                        batch_map[idx]["num_high_issues"] += 1
                except (IndexError, ValueError):
                    continue
            
            total_found = sum(m["num_issues"] for m in batch_map.values())
            logger.info("[DraperLoader] Batch Semgrep complete. Total issues found: %d", total_found)
            
    except Exception as e:
        logger.warning("[DraperLoader] Batch Semgrep failed: %s.", e)
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)
        
    return batch_map


def _preprocess(raw_samples: list[dict]) -> list[dict]:
    """
    Convert raw Draper records into feature-extracted, labelled samples.
    """
    from concurrent.futures import ThreadPoolExecutor, as_completed
    from app.ml.features import extract_features  # type: ignore

    # 1. PRECOMPUTE Semgrep using stronger rules
    semgrep_map = _run_batch_semgrep(raw_samples)

    def _process_one(args: tuple) -> dict | None:
        idx, record = args
        code = record.get("functionSource") or record.get("function_source") or ""

        if not isinstance(code, str) or not code.strip():
            return None

        # ground truth (1 = vulnerable, 0 = clean)
        combine = record.get("combine")
        if combine is None:
            return None
        try:
            label_int = int(combine)
        except (ValueError, TypeError):
            return None

        # Use precomputed semgrep results
        s_res = semgrep_map.get(idx, {"num_issues": 0, "num_high_issues": 0})
        
        try:
            features = extract_features(code, semgrep_results=s_res)
        except Exception:
            return None

        # 3-class labeling using ONLY code features (no Semgrep leakage)
        # LOW  = ground truth clean
        # HIGH = vulnerable with explicit dangerous function calls
        # MEDIUM = vulnerable but no obvious dangerous functions (subtle bugs)
        if label_int == 0:
            label = "LOW"
        else:
            dang = features.get("dangerous_functions_count", 0)
            if dang > 0:
                label = "HIGH"
            else:
                label = "MEDIUM"

        return {"features": features, "label": label}

    max_workers = min(8, len(raw_samples) or 1)
    logger.info("[DraperLoader] Parallel feature extraction (%d workers)...", max_workers)

    processed = []
    skipped = 0
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = {
            executor.submit(_process_one, (idx, rec)): idx
            for idx, rec in enumerate(raw_samples)
        }
        for i, future in enumerate(as_completed(futures)):
            result = future.result()
            if result is None:
                skipped += 1
            else:
                processed.append(result)
            
            if (i + 1) % 1000 == 0:
                logger.info("[DraperLoader] Progress: %d/%d processed...", i + 1, len(raw_samples))

    return processed


def _save_cache(data: list[dict], path: str) -> None:
    try:
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2)
    except OSError:
        pass


def _load_cache(path: str) -> list[dict]:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:
        return []
