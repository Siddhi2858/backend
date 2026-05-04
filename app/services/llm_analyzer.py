"""
LLM Analyzer — Explanation-Only Mode
-------------------------------------
Accepts a pre-built vulnerability list (from static analysis) and uses Groq
to generate human-readable explanations + fix suggestions.  Sends at most
1–2 API calls regardless of repository size.
"""

import json
import re
import time
import logging
from typing import List, Dict, Optional

from openai import OpenAI
from app.config import settings

logger = logging.getLogger(__name__)


class LLMAnalyzer:
    """Uses Groq (LLaMA 3.3 70B) to *explain* vulnerabilities — never to detect them."""

    # Maximum vulnerabilities per API call (keeps prompt well within token limits)
    _BATCH_SIZE = 50

    def __init__(self):
        self.client = OpenAI(
            api_key=settings.GROQ_API_KEY,
            base_url="https://api.groq.com/openai/v1",
        )
        self.model = "llama-3.3-70b-versatile"
        self.max_retries = 3

        self.system_prompt = (
            "You are a cybersecurity expert. You will receive a list of "
            "vulnerabilities detected by static-analysis tools (Semgrep and "
            "Bandit). For EACH vulnerability:\n"
            "1. Provide a clear, developer-friendly explanation of the risk.\n"
            "2. Suggest a concrete fix with code where applicable.\n\n"
            "Return ONLY a valid JSON object in this exact format — no markdown, "
            "no commentary:\n"
            "{\n"
            '  "explanations": [\n'
            "    {\n"
            '      "file": "path/to/file.py",\n'
            '      "line": 23,\n'
            '      "type": "SQL Injection",\n'
            '      "severity": "HIGH",\n'
            '      "explanation": "Detailed explanation of the vulnerability",\n'
            '      "fix_suggestion": "Use parameterized queries: cursor.execute(sql, params)"\n'
            "    }\n"
            "  ],\n"
            '  "summary": "Brief overall assessment of the codebase security posture"\n'
            "}\n\n"
            "If the input list is empty, return:\n"
            '{"explanations": [], "summary": "No vulnerabilities detected."}'
        )

    # ------------------------------------------------------------------ #
    #  Public API
    # ------------------------------------------------------------------ #

    def explain_vulnerabilities(self, vulnerabilities: List[Dict]) -> Dict:
        """
        Send the vulnerability list to Groq for explanation.

        Parameters
        ----------
        vulnerabilities : list[dict]
            Unified vulnerability records produced by StaticAnalyzer.

        Returns
        -------
        dict
            ``{"explanations": [...], "summary": "..."}``
        """
        if not vulnerabilities:
            logger.info("No vulnerabilities to explain — skipping LLM call")
            return {
                "explanations": [],
                "summary": "No vulnerabilities were detected by static analysis tools.",
            }

        if not settings.GROQ_API_KEY:
            logger.warning("Groq API key not configured — returning raw results")
            return self._fallback_response(vulnerabilities)

        # Split into batches (usually just 1)
        batches = [
            vulnerabilities[i : i + self._BATCH_SIZE]
            for i in range(0, len(vulnerabilities), self._BATCH_SIZE)
        ]
        logger.info(
            "Sending %d vulnerability/-ies to Groq in %d batch(es)",
            len(vulnerabilities),
            len(batches),
        )

        all_explanations: List[Dict] = []
        overall_summary = ""

        for batch_idx, batch in enumerate(batches):
            result = self._call_groq(batch, batch_idx + 1, len(batches))
            if result:
                all_explanations.extend(result.get("explanations", []))
                # Keep the last summary (most comprehensive)
                overall_summary = result.get("summary", overall_summary)

        if not all_explanations:
            return self._fallback_response(vulnerabilities)

        return {
            "explanations": all_explanations,
            "summary": overall_summary,
        }

    # ------------------------------------------------------------------ #
    #  Private helpers
    # ------------------------------------------------------------------ #

    def _call_groq(
        self,
        vuln_batch: List[Dict],
        batch_num: int,
        total_batches: int,
    ) -> Optional[Dict]:
        """Make a single Groq API call with retries."""

        # Build a concise summary — do NOT send code snippets to save tokens
        summary_list = []
        for v in vuln_batch:
            summary_list.append({
                "file": v.get("file", "unknown"),
                "line": v.get("line"),
                "type": v.get("type", "unknown"),
                "severity": v.get("severity", "LOW"),
                "message": v.get("message", ""),
            })

        user_content = (
            f"Explain the following {len(summary_list)} vulnerabilities and "
            f"suggest fixes. Return strict JSON only.\n\n"
            f"{json.dumps(summary_list, indent=2)}"
        )

        for attempt in range(1, self.max_retries + 1):
            try:
                logger.info(
                    "Groq API call — batch %d/%d, attempt %d/%d",
                    batch_num,
                    total_batches,
                    attempt,
                    self.max_retries,
                )

                response = self.client.chat.completions.create(
                    model=self.model,
                    messages=[
                        {"role": "system", "content": self.system_prompt},
                        {"role": "user", "content": user_content},
                    ],
                    temperature=0.1,
                    max_tokens=4000,
                )

                raw = response.choices[0].message.content
                parsed = self._parse_json_response(raw)

                if parsed is not None:
                    logger.info(
                        "Groq returned %d explanations",
                        len(parsed.get("explanations", [])),
                    )
                    return parsed

                logger.warning("Could not parse Groq response on attempt %d", attempt)

            except Exception as e:
                logger.error("Groq API error (attempt %d): %s", attempt, e)

            # Back off before retry
            time.sleep(2 * attempt)

        logger.error("All Groq attempts failed for batch %d", batch_num)
        return None

    @staticmethod
    def _parse_json_response(raw: str) -> Optional[Dict]:
        """
        Extract valid JSON from the model response.

        Handles cases where the model wraps JSON in markdown code fences.
        """
        if not raw:
            return None

        # Try direct parse first
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            pass

        # Strip markdown code fences (```json ... ```)
        cleaned = re.sub(r"```(?:json)?\s*", "", raw)
        cleaned = cleaned.strip().rstrip("`")
        try:
            return json.loads(cleaned)
        except json.JSONDecodeError:
            pass

        # Last resort: find first { ... } block
        match = re.search(r"\{.*\}", cleaned, re.DOTALL)
        if match:
            try:
                return json.loads(match.group())
            except json.JSONDecodeError:
                pass

        return None

    @staticmethod
    def _fallback_response(vulnerabilities: List[Dict]) -> Dict:
        """Build a basic response when the LLM is unavailable."""
        explanations = []
        for v in vulnerabilities:
            explanations.append({
                "file": v.get("file", "unknown"),
                "line": v.get("line"),
                "type": v.get("type", "unknown"),
                "severity": v.get("severity", "LOW"),
                "explanation": v.get("message", "Detected by static analysis."),
                "fix_suggestion": "Review and remediate this finding manually.",
            })
        return {
            "explanations": explanations,
            "summary": (
                f"LLM unavailable. {len(explanations)} vulnerability/-ies "
                "reported by static analysis — review recommended."
            ),
        }