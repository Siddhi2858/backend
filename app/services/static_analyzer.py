"""
Static Analysis Service
-----------------------
Runs Semgrep and Bandit locally for vulnerability detection.
No API calls — all analysis is performed on the host machine.
"""

import json
import os
import subprocess
import logging
from typing import List, Dict

logger = logging.getLogger(__name__)


class StaticAnalyzer:
    """Runs Semgrep + Bandit and merges their results into a unified format."""

    # Severity normalisation map (tools use different labels)
    _SEVERITY_MAP = {
        # Semgrep
        "ERROR": "HIGH",
        "WARNING": "MEDIUM",
        "INFO": "LOW",
        # Bandit
        "HIGH": "HIGH",
        "MEDIUM": "MEDIUM",
        "LOW": "LOW",
    }

    # ------------------------------------------------------------------ #
    #  Public API
    # ------------------------------------------------------------------ #

    def run_analysis(self, target_dir: str) -> List[Dict]:
        """
        Run both static-analysis tools and return a merged, deduplicated
        vulnerability list.

        Parameters
        ----------
        target_dir : str
            Absolute path to the cloned repository.

        Returns
        -------
        list[dict]
            Unified vulnerability records.
        """
        semgrep_vulns = self._run_semgrep(target_dir)
        bandit_vulns = self._run_bandit(target_dir)
        merged = self._merge_results(semgrep_vulns, bandit_vulns)
        logger.info(
            "Static analysis complete: %d from Semgrep, %d from Bandit, "
            "%d after merge",
            len(semgrep_vulns),
            len(bandit_vulns),
            len(merged),
        )
        return merged

    # ------------------------------------------------------------------ #
    #  Semgrep
    # ------------------------------------------------------------------ #

    def _run_semgrep(self, target_dir: str) -> List[Dict]:
        """Run Semgrep and return parsed vulnerabilities."""
        output_file = os.path.join(target_dir, "semgrep_results.json")

        try:
            cmd = [
                "semgrep",
                "--config=p/security-audit",
                "--config=p/owasp-top-ten",
                "--json",
                "-o", output_file,
                target_dir,
            ]
            logger.info("Running Semgrep: %s", " ".join(cmd))

            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=300,  # 5-minute timeout
            )

            if result.returncode not in (0, 1):
                # returncode 1 means findings were detected (not an error)
                logger.warning(
                    "Semgrep returned code %d: %s",
                    result.returncode,
                    result.stderr[:500],
                )

            return self._parse_semgrep(output_file, target_dir)

        except FileNotFoundError:
            logger.warning("Semgrep binary not found — skipping Semgrep scan")
            return []
        except subprocess.TimeoutExpired:
            logger.error("Semgrep timed out after 300 s")
            return []
        except Exception as e:
            logger.error("Semgrep failed: %s", e)
            return []
        finally:
            # Clean up output file
            if os.path.exists(output_file):
                try:
                    os.remove(output_file)
                except OSError:
                    pass

    def _parse_semgrep(self, output_file: str, target_dir: str) -> List[Dict]:
        """Parse Semgrep JSON output into unified records."""
        if not os.path.exists(output_file):
            logger.warning("Semgrep output file not found")
            return []

        try:
            with open(output_file, "r", encoding="utf-8") as f:
                data = json.load(f)
        except (json.JSONDecodeError, OSError) as e:
            logger.error("Failed to parse Semgrep output: %s", e)
            return []

        results_raw = data.get("results", [])
        
        num_issues = len(results_raw)
        num_high_issues = sum(
            1 for r in results_raw
            if r.get("extra", {}).get("severity") == "ERROR"
        )
        num_medium_issues = sum(
            1 for r in results_raw
            if r.get("extra", {}).get("severity") == "WARNING"
        )
        unique_rules = list(set(r.get("check_id", "") for r in results_raw))

        results: List[Dict] = []
        for finding in results_raw:
            file_path = finding.get("path", "")
            # Make path relative to repo root
            if file_path.startswith(target_dir):
                file_path = os.path.relpath(file_path, target_dir)

            severity_raw = finding.get("extra", {}).get("severity", "INFO")
            severity = self._SEVERITY_MAP.get(severity_raw.upper(), "LOW")

            lines = finding.get("extra", {}).get("lines", "")
            message = finding.get("extra", {}).get("message", "")
            check_id = finding.get("check_id", "unknown")

            results.append({
                "file": file_path,
                "line": finding.get("start", {}).get("line"),
                "type": check_id,
                "severity": severity,
                "message": message,
                "code_snippet": lines[:500] if lines else "",
                "tool": "semgrep",
                "num_issues": num_issues,
                "num_high_issues": num_high_issues,
                "num_medium_issues": num_medium_issues,
                "unique_rule_count": len(unique_rules)
            })

        return results

    # ------------------------------------------------------------------ #
    #  Bandit
    # ------------------------------------------------------------------ #

    def _run_bandit(self, target_dir: str) -> List[Dict]:
        """Run Bandit (Python-only) and return parsed vulnerabilities."""
        output_file = os.path.join(target_dir, "bandit_results.json")

        # Check whether there are any Python files to scan
        has_python = any(
            fname.endswith(".py")
            for dirpath, _, fnames in os.walk(target_dir)
            for fname in fnames
            if "node_modules" not in dirpath
            and "__pycache__" not in dirpath
            and ".git" not in dirpath
        )
        if not has_python:
            logger.info("No Python files found — skipping Bandit scan")
            return []

        try:
            cmd = [
                "bandit",
                "-r", target_dir,
                "-f", "json",
                "-o", output_file,
                "--exclude", ".git,node_modules,__pycache__,venv,.venv",
            ]
            logger.info("Running Bandit: %s", " ".join(cmd))

            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=300,
            )

            if result.returncode not in (0, 1):
                logger.warning(
                    "Bandit returned code %d: %s",
                    result.returncode,
                    result.stderr[:500],
                )

            return self._parse_bandit(output_file, target_dir)

        except FileNotFoundError:
            logger.warning("Bandit binary not found — skipping Bandit scan")
            return []
        except subprocess.TimeoutExpired:
            logger.error("Bandit timed out after 300 s")
            return []
        except Exception as e:
            logger.error("Bandit failed: %s", e)
            return []
        finally:
            if os.path.exists(output_file):
                try:
                    os.remove(output_file)
                except OSError:
                    pass

    def _parse_bandit(self, output_file: str, target_dir: str) -> List[Dict]:
        """Parse Bandit JSON output into unified records."""
        if not os.path.exists(output_file):
            logger.warning("Bandit output file not found")
            return []

        try:
            with open(output_file, "r", encoding="utf-8") as f:
                data = json.load(f)
        except (json.JSONDecodeError, OSError) as e:
            logger.error("Failed to parse Bandit output: %s", e)
            return []

        results: List[Dict] = []
        for issue in data.get("results", []):
            file_path = issue.get("filename", "")
            if file_path.startswith(target_dir):
                file_path = os.path.relpath(file_path, target_dir)

            severity_raw = issue.get("issue_severity", "LOW")
            severity = self._SEVERITY_MAP.get(severity_raw.upper(), "LOW")

            code = issue.get("code", "")

            results.append({
                "file": file_path,
                "line": issue.get("line_number"),
                "type": issue.get("test_id", "unknown"),
                "severity": severity,
                "message": issue.get("issue_text", ""),
                "code_snippet": code[:500] if code else "",
                "tool": "bandit",
            })

        return results

    # ------------------------------------------------------------------ #
    #  Merge & Deduplicate
    # ------------------------------------------------------------------ #

    def _merge_results(
        self,
        semgrep_vulns: List[Dict],
        bandit_vulns: List[Dict],
    ) -> List[Dict]:
        """
        Merge results from both tools and remove duplicates.

        Duplicates are identified by (file, line, normalised type fragment).
        When both tools flag the same location, the Semgrep record is kept
        because it typically provides richer metadata.
        """
        seen: set = set()
        merged: List[Dict] = []

        for vuln in semgrep_vulns + bandit_vulns:
            key = (
                vuln.get("file", ""),
                vuln.get("line"),
                vuln.get("type", "")[:40],  # first 40 chars as type key
            )
            if key not in seen:
                seen.add(key)
                merged.append(vuln)

        # Sort by severity (HIGH first) then by file path
        severity_order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
        merged.sort(key=lambda v: (
            severity_order.get(v.get("severity", "LOW"), 3),
            v.get("file", ""),
            v.get("line") or 0,
        ))

        return merged
