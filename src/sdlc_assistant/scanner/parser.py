"""
Parser — aggregates and deduplicates findings from multiple scanners.

This module is the single entry point for running all configured scanners
against a target and returning a combined result set.
"""

from __future__ import annotations

import logging
from pathlib import Path

from .bandit import run_bandit
from .models import Finding, ScanResult
from .semgrep import run_semgrep

logger = logging.getLogger("sdlc_assistant.scanner.parser")


def run_all_scanners(
    target: str | Path,
    scanners: list[str] | None = None,
) -> list[ScanResult]:
    """Run all enabled scanners against the target.

    Args:
        target:   Path to the file or directory to scan.
        scanners: List of scanner names to run. Defaults to all.

    Returns:
        List of :class:`ScanResult` objects, one per scanner.
    """
    target = Path(target).resolve()
    enabled = scanners or ["semgrep", "bandit"]
    results: list[ScanResult] = []

    for scanner_name in enabled:
        logger.info("Starting %s scan on %s", scanner_name, target)
        if scanner_name == "semgrep":
            results.append(run_semgrep(target))
        elif scanner_name == "bandit":
            results.append(run_bandit(target))
        else:
            logger.warning("Unknown scanner: %s (skipped)", scanner_name)

    return results


def merge_findings(results: list[ScanResult]) -> list[Finding]:
    """Merge findings from multiple scan results and deduplicate.

    Deduplication key: (file_path, line_start, rule_id).

    Args:
        results: List of scan results from different scanners.

    Returns:
        Deduplicated list of findings, sorted by severity then file path.
    """
    seen: set[tuple[str, int, str]] = set()
    merged: list[Finding] = []

    for result in results:
        for finding in result.findings:
            key = (finding.file_path, finding.line_start, finding.rule_id)
            if key not in seen:
                seen.add(key)
                merged.append(finding)

    # Sort: CRITICAL first, then HIGH, MEDIUM, LOW, INFO
    severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4, "UNKNOWN": 5}
    merged.sort(key=lambda f: (severity_order.get(f.severity.value, 5), f.file_path, f.line_start))

    logger.info("Merged %d unique findings from %d scan results", len(merged), len(results))
    return merged


def get_scan_summary(results: list[ScanResult]) -> dict:
    """Generate an aggregate summary across all scan results.

    Returns:
        Dictionary with total counts, per-scanner breakdowns, and errors.
    """
    all_findings = merge_findings(results)
    severity_counts = {}
    for f in all_findings:
        key = f.severity.value
        severity_counts[key] = severity_counts.get(key, 0) + 1

    return {
        "total_findings": len(all_findings),
        "severity_breakdown": severity_counts,
        "scanners_used": [r.scanner for r in results],
        "targets_scanned": list({r.target for r in results}),
        "errors": [e for r in results for e in r.errors],
    }
