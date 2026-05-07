"""
Report generator — renders security findings into polished markdown reports.

Uses Jinja2 for template rendering. Reports include executive summaries,
detailed findings, AI analysis, and remediation guidance.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from pathlib import Path

from jinja2 import Environment

from sdlc_assistant import __version__
from sdlc_assistant.scanner.models import Finding

from .templates import REPORT_TEMPLATE

logger = logging.getLogger("sdlc_assistant.reports.generator")


def _severity_badge(severity: str) -> str:
    """Return an emoji badge for a severity level."""
    badges = {
        "CRITICAL": "🔴",
        "HIGH": "🟠",
        "MEDIUM": "🟡",
        "LOW": "🔵",
        "INFO": "⚪",
        "UNKNOWN": "⚫",
    }
    return badges.get(severity.upper(), "⚫")


def _calculate_risk_rating(findings: list[Finding]) -> str:
    """Determine the overall risk rating based on finding severities."""
    severity_weights = {
        "CRITICAL": 10,
        "HIGH": 7,
        "MEDIUM": 4,
        "LOW": 1,
        "INFO": 0,
    }

    if not findings:
        return "✅ LOW — No significant findings"

    total_weight = sum(
        severity_weights.get(f.severity.value, 0) for f in findings
    )

    # Immediate critical escalation
    critical_count = sum(1 for f in findings if f.severity.value == "CRITICAL")
    if critical_count > 0:
        return "🔴 CRITICAL — Immediate action required"

    high_count = sum(1 for f in findings if f.severity.value == "HIGH")
    if high_count >= 3 or total_weight >= 30:
        return "🟠 HIGH — Significant security concerns"

    if total_weight >= 15:
        return "🟡 MEDIUM — Moderate security concerns"

    return "🔵 LOW — Minor issues identified"


def generate_report(
    findings: list[Finding],
    target: str,
    scanners: list[str],
) -> str:
    """Render a markdown security report from findings.

    Args:
        findings: List of findings (optionally with AI analysis attached).
        target:   The scan target path.
        scanners: List of scanner names used.

    Returns:
        The rendered markdown report as a string.
    """
    # Count severity occurrences
    severity_counts: dict[str, int] = {}
    for f in findings:
        key = f.severity.value
        severity_counts[key] = severity_counts.get(key, 0) + 1

    # Count false positives and AI-analyzed findings
    false_positive_count = sum(
        1 for f in findings
        if f.ai_analysis and f.ai_analysis.get("is_false_positive")
    )
    ai_analyzed_count = sum(
        1 for f in findings if f.ai_analysis is not None
    )

    # Calculate risk rating
    risk_rating = _calculate_risk_rating(findings)

    # Build Jinja2 environment and render
    env = Environment(autoescape=False)
    env.globals["severity_badge"] = _severity_badge
    template = env.from_string(REPORT_TEMPLATE)

    report = template.render(
        timestamp=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        target=target,
        scanners=scanners,
        total_findings=len(findings),
        severity_counts=severity_counts,
        false_positive_count=false_positive_count,
        ai_analyzed_count=ai_analyzed_count,
        risk_rating=risk_rating,
        findings=findings,
        version=__version__,
    )

    logger.info("Generated report: %d findings, risk=%s", len(findings), risk_rating)
    return report


def save_report(
    report: str,
    output_dir: str | Path,
    filename: str | None = None,
) -> Path:
    """Save a rendered report to disk.

    Args:
        report:     The markdown report content.
        output_dir: Directory to save the report in.
        filename:   Optional filename (auto-generated if None).

    Returns:
        Path to the saved report file.
    """
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    if filename is None:
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"security_report_{timestamp}.md"

    filepath = output_dir / filename
    filepath.write_text(report, encoding="utf-8")
    logger.info("Report saved to %s", filepath)
    return filepath
