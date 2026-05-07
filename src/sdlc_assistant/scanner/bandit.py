"""
Bandit scanner integration.

Runs Bandit against a target directory, captures JSON output,
and converts results into unified Finding objects.
"""

from __future__ import annotations

import json
import logging
import subprocess
from pathlib import Path

from .models import Confidence, Finding, ScanResult, Severity

logger = logging.getLogger("sdlc_assistant.scanner.bandit")


def run_bandit(
    target: str | Path,
    extra_args: list[str] | None = None,
) -> ScanResult:
    """Execute Bandit on the target and return normalized results.

    Args:
        target:     Path to the file or directory to scan.
        extra_args: Additional CLI flags passed to Bandit.

    Returns:
        A :class:`ScanResult` containing parsed findings.
    """
    target = Path(target).resolve()
    if not target.exists():
        return ScanResult(
            target=str(target),
            scanner="bandit",
            errors=[f"Target path does not exist: {target}"],
        )

    cmd = [
        "bandit",
        "-f", "json",
        "-r",  # recursive
        "-ll",  # low and above severity
        str(target),
    ]
    if extra_args:
        cmd.extend(extra_args)

    logger.info("Running Bandit: %s", " ".join(cmd))

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=300,
        )
    except FileNotFoundError:
        return ScanResult(
            target=str(target),
            scanner="bandit",
            errors=["Bandit is not installed. Install with: pip install bandit"],
        )
    except subprocess.TimeoutExpired:
        return ScanResult(
            target=str(target),
            scanner="bandit",
            errors=["Bandit timed out after 300 seconds"],
        )

    # Bandit returns exit code 1 when findings exist — that's expected
    if proc.returncode not in (0, 1):
        logger.warning("Bandit exited with code %d: %s", proc.returncode, proc.stderr)

    return _parse_bandit_output(proc.stdout, str(target))


def _parse_bandit_output(raw_json: str, target: str) -> ScanResult:
    """Parse Bandit JSON output into a ScanResult."""
    result = ScanResult(target=target, scanner="bandit")

    if not raw_json.strip():
        result.errors.append("Bandit produced no output")
        return result

    try:
        data = json.loads(raw_json)
    except json.JSONDecodeError as exc:
        result.errors.append(f"Failed to parse Bandit JSON: {exc}")
        return result

    result.raw_output = data

    # Parse errors from Bandit's output
    for err in data.get("errors", []):
        result.errors.append(str(err))

    # Parse findings
    for item in data.get("results", []):
        finding = _bandit_item_to_finding(item)
        result.findings.append(finding)

    logger.info("Bandit found %d issues in %s", result.total, target)
    return result


def _bandit_item_to_finding(item: dict) -> Finding:
    """Convert a single Bandit result entry to a Finding."""
    # Extract CWE if present
    cwe_ids: list[str] = []
    cwe = item.get("issue_cwe", {})
    if cwe:
        cwe_id = cwe.get("id")
        if cwe_id:
            cwe_ids.append(f"CWE-{cwe_id}")

    return Finding(
        scanner="bandit",
        rule_id=item.get("test_id", "unknown"),
        title=item.get("issue_text", "Unknown finding"),
        severity=Severity.from_string(item.get("issue_severity", "UNKNOWN")),
        confidence=Confidence.from_string(item.get("issue_confidence", "UNKNOWN")),
        file_path=item.get("filename", ""),
        line_start=item.get("line_number", 0),
        line_end=item.get("end_col_offset", item.get("line_number", 0)),
        code_snippet=item.get("code", ""),
        description=item.get("issue_text", ""),
        cwe_ids=cwe_ids,
        references=[item["more_info"]] if item.get("more_info") else [],
    )
