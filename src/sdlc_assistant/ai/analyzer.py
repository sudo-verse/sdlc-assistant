"""
Vulnerability analyzer — enriches scanner findings with AI insights.

Provides both individual analysis functions (explain, classify, detect FP,
suggest remediation) and a single ``analyze_finding`` function that does
everything in one API call for efficiency.
"""

from __future__ import annotations

import logging
from typing import Any

from sdlc_assistant.scanner.models import Finding

from .client import AIClient
from .prompts import (
    CLASSIFY_SEVERITY,
    DETECT_FALSE_POSITIVE,
    EXPLAIN_VULNERABILITY,
    FULL_ANALYSIS,
    SUGGEST_REMEDIATION,
)

logger = logging.getLogger("sdlc_assistant.ai.analyzer")


def _format_finding(finding: Finding) -> dict[str, str]:
    """Convert a Finding into template-friendly format strings."""
    return {
        "scanner": finding.scanner,
        "rule_id": finding.rule_id,
        "title": finding.title,
        "severity": finding.severity.value,
        "confidence": finding.confidence.value,
        "file_path": finding.file_path,
        "line_start": str(finding.line_start),
        "line_end": str(finding.line_end),
        "code_snippet": finding.code_snippet or "(no code available)",
        "description": finding.description or "(no description)",
        "cwe_ids": ", ".join(finding.cwe_ids) if finding.cwe_ids else "N/A",
    }


# ---------------------------------------------------------------------------
# Individual analysis functions
# ---------------------------------------------------------------------------

def explain_vulnerability(client: AIClient, finding: Finding) -> str:
    """Get a plain-language explanation of the vulnerability."""
    prompt = EXPLAIN_VULNERABILITY.format(**_format_finding(finding))
    return client.chat(prompt)


def classify_severity(client: AIClient, finding: Finding) -> dict[str, Any]:
    """Get AI-adjusted severity classification."""
    prompt = CLASSIFY_SEVERITY.format(**_format_finding(finding))
    return client.chat_json(prompt)


def detect_false_positive(client: AIClient, finding: Finding) -> dict[str, Any]:
    """Determine if a finding is a false positive."""
    prompt = DETECT_FALSE_POSITIVE.format(**_format_finding(finding))
    return client.chat_json(prompt)


def suggest_remediation(client: AIClient, finding: Finding) -> str:
    """Generate secure remediation code and explanation."""
    prompt = SUGGEST_REMEDIATION.format(**_format_finding(finding))
    return client.chat(prompt)


# ---------------------------------------------------------------------------
# Full analysis (all-in-one — saves API calls)
# ---------------------------------------------------------------------------

def analyze_finding(client: AIClient, finding: Finding) -> dict[str, Any]:
    """Perform comprehensive AI analysis of a single finding.

    This combines explanation, severity classification, false positive
    detection, and remediation into a single API call for efficiency.

    Args:
        client:  Initialized AI client.
        finding: The scanner finding to analyze.

    Returns:
        Dictionary with all analysis fields. On failure, returns a
        dict with ``"error"`` key.
    """
    prompt = FULL_ANALYSIS.format(**_format_finding(finding))

    try:
        result = client.chat_json(prompt, max_tokens=1500)
        logger.info(
            "Analyzed finding %s at %s (adjusted severity: %s)",
            finding.rule_id,
            finding.location,
            result.get("adjusted_severity", "N/A"),
        )
        return result
    except Exception as exc:
        logger.error("Failed to analyze finding %s: %s", finding.rule_id, exc)
        return {
            "error": str(exc),
            "explanation": "AI analysis failed for this finding.",
            "adjusted_severity": finding.severity.value,
            "is_false_positive": False,
        }


def analyze_findings(
    client: AIClient,
    findings: list[Finding],
    *,
    max_findings: int = 50,
) -> list[Finding]:
    """Analyze multiple findings, attaching AI insights to each.

    Args:
        client:       Initialized AI client.
        findings:     List of scanner findings.
        max_findings: Cap to avoid excessive API usage.

    Returns:
        The same findings list with ``ai_analysis`` populated.
    """
    count = min(len(findings), max_findings)
    if count < len(findings):
        logger.warning(
            "Capping AI analysis to %d of %d findings to manage API costs",
            max_findings,
            len(findings),
        )

    for i, finding in enumerate(findings[:count]):
        logger.info(
            "Analyzing finding %d/%d: %s (%s)",
            i + 1, count, finding.rule_id, finding.location,
        )
        finding.ai_analysis = analyze_finding(client, finding)

    return findings
