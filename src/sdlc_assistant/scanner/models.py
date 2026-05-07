"""
Data models for scanner findings.

Provides a unified `Finding` model that normalizes results from different
scanners (Semgrep, Bandit) into a single representation. This decouples
downstream consumers (AI analysis, reports) from scanner-specific formats.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class Severity(str, Enum):
    """Standardized severity levels across all scanners."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"
    UNKNOWN = "UNKNOWN"

    @classmethod
    def from_string(cls, value: str) -> Severity:
        """Parse a severity string case-insensitively."""
        mapping = {
            "critical": cls.CRITICAL,
            "high": cls.HIGH,
            "error": cls.HIGH,  # Semgrep uses "ERROR"
            "medium": cls.MEDIUM,
            "warning": cls.MEDIUM,  # Semgrep uses "WARNING"
            "low": cls.LOW,
            "info": cls.INFO,
            "note": cls.INFO,
        }
        return mapping.get(value.strip().lower(), cls.UNKNOWN)


class Confidence(str, Enum):
    """Confidence levels reported by scanners."""

    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    UNKNOWN = "UNKNOWN"

    @classmethod
    def from_string(cls, value: str) -> Confidence:
        mapping = {
            "high": cls.HIGH,
            "medium": cls.MEDIUM,
            "low": cls.LOW,
        }
        return mapping.get(value.strip().lower(), cls.UNKNOWN)


@dataclass
class Finding:
    """A single security finding from any scanner.

    Attributes:
        scanner:       Name of the tool that produced this finding.
        rule_id:       Scanner rule identifier.
        title:         Human-readable title/description.
        severity:      Normalized severity level.
        confidence:    Scanner's confidence in the finding.
        file_path:     Path to the affected file.
        line_start:    Starting line number.
        line_end:      Ending line number (may equal line_start).
        code_snippet:  The vulnerable code fragment.
        description:   Detailed description from the scanner.
        cwe_ids:       Related CWE identifiers.
        owasp_ids:     Related OWASP categories.
        references:    URLs for further reading.
        ai_analysis:   Populated later by the AI module.
    """

    scanner: str
    rule_id: str
    title: str
    severity: Severity
    confidence: Confidence
    file_path: str
    line_start: int
    line_end: int
    code_snippet: str = ""
    description: str = ""
    cwe_ids: list[str] = field(default_factory=list)
    owasp_ids: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    ai_analysis: dict | None = None

    @property
    def location(self) -> str:
        """Human-readable file location string."""
        if self.line_start == self.line_end:
            return f"{self.file_path}:{self.line_start}"
        return f"{self.file_path}:{self.line_start}-{self.line_end}"


@dataclass
class ScanResult:
    """Aggregate result from scanning a target.

    Attributes:
        target:      Path that was scanned.
        scanner:     Which scanner produced these results.
        findings:    List of individual findings.
        errors:      Any errors encountered during scanning.
        raw_output:  The original JSON output from the scanner.
    """

    target: str
    scanner: str
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    raw_output: dict | None = None

    @property
    def total(self) -> int:
        return len(self.findings)

    @property
    def critical_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.CRITICAL)

    @property
    def high_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.HIGH)

    def summary(self) -> dict[str, int]:
        """Return finding counts grouped by severity."""
        counts: dict[str, int] = {}
        for f in self.findings:
            key = f.severity.value
            counts[key] = counts.get(key, 0) + 1
        return counts
