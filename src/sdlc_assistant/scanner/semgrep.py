"""
Semgrep scanner integration.

Runs Semgrep against a target directory, captures JSON output,
and converts results into unified Finding objects.
"""

from __future__ import annotations

import json
import logging
import subprocess
from pathlib import Path

from .models import Confidence, Finding, ScanResult, Severity

logger = logging.getLogger("sdlc_assistant.scanner.semgrep")


def run_semgrep(
    target: str | Path,
    config: str = "auto",
    extra_args: list[str] | None = None,
) -> ScanResult:
    """Execute Semgrep on the target and return normalized results.

    Args:
        target:     Path to the file or directory to scan.
        config:     Semgrep config string (default ``"auto"`` uses built-in rules).
        extra_args: Additional CLI flags passed to Semgrep.

    Returns:
        A :class:`ScanResult` containing parsed findings.
    """
    target = Path(target).resolve()
    if not target.exists():
        return ScanResult(
            target=str(target),
            scanner="semgrep",
            errors=[f"Target path does not exist: {target}"],
        )

    cmd = [
        "semgrep",
        "--config", config,
        "--json",
        "--quiet",
        str(target),
    ]
    if extra_args:
        cmd.extend(extra_args)

    logger.info("Running Semgrep: %s", " ".join(cmd))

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
            scanner="semgrep",
            errors=["Semgrep is not installed. Install with: pip install semgrep"],
        )
    except subprocess.TimeoutExpired:
        return ScanResult(
            target=str(target),
            scanner="semgrep",
            errors=["Semgrep timed out after 300 seconds"],
        )

    # Semgrep returns exit code 1 when findings exist — that's expected
    if proc.returncode not in (0, 1):
        logger.warning("Semgrep exited with code %d: %s", proc.returncode, proc.stderr)

    return _parse_semgrep_output(proc.stdout, str(target))


def _parse_semgrep_output(raw_json: str, target: str) -> ScanResult:
    """Parse Semgrep JSON output into a ScanResult."""
    result = ScanResult(target=target, scanner="semgrep")

    if not raw_json.strip():
        result.errors.append("Semgrep produced no output")
        return result

    try:
        data = json.loads(raw_json)
    except json.JSONDecodeError as exc:
        result.errors.append(f"Failed to parse Semgrep JSON: {exc}")
        return result

    result.raw_output = data

    # Parse errors reported by Semgrep itself
    for err in data.get("errors", []):
        result.errors.append(err.get("message", str(err)))

    # Parse findings
    for item in data.get("results", []):
        finding = _semgrep_item_to_finding(item)
        result.findings.append(finding)

    logger.info("Semgrep found %d issues in %s", result.total, target)
    return result


def _semgrep_item_to_finding(item: dict) -> Finding:
    """Convert a single Semgrep result entry to a Finding."""
    extra = item.get("extra", {})
    metadata = extra.get("metadata", {})

    # Extract CWE IDs from metadata
    cwe_ids: list[str] = []
    raw_cwe = metadata.get("cwe", [])
    if isinstance(raw_cwe, str):
        cwe_ids = [raw_cwe]
    elif isinstance(raw_cwe, list):
        cwe_ids = [str(c) for c in raw_cwe]

    # Extract OWASP categories
    owasp_ids: list[str] = []
    raw_owasp = metadata.get("owasp", [])
    if isinstance(raw_owasp, str):
        owasp_ids = [raw_owasp]
    elif isinstance(raw_owasp, list):
        owasp_ids = [str(o) for o in raw_owasp]

    # References
    refs = metadata.get("references", [])
    if isinstance(refs, str):
        refs = [refs]

    return Finding(
        scanner="semgrep",
        rule_id=item.get("check_id", "unknown"),
        title=extra.get("message", item.get("check_id", "Unknown finding")),
        severity=Severity.from_string(extra.get("severity", "UNKNOWN")),
        confidence=Confidence.from_string(metadata.get("confidence", "UNKNOWN")),
        file_path=item.get("path", ""),
        line_start=item.get("start", {}).get("line", 0),
        line_end=item.get("end", {}).get("line", 0),
        code_snippet=extra.get("lines", ""),
        description=extra.get("message", ""),
        cwe_ids=cwe_ids,
        owasp_ids=owasp_ids,
        references=refs,
    )
