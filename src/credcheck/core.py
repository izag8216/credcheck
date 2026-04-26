"""Core scanning engine for credcheck."""

from __future__ import annotations

import fnmatch
import json
import re
import shutil
import sys
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Iterator, TextIO

from .patterns import PATTERNS, Pattern


class Severity(Enum):
    """Severity levels for detected secrets."""

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class SecretType(Enum):
    """Types of secrets that can be detected."""

    API_KEY = "API_KEY"
    AWS_KEY = "AWS_KEY"
    GCP_KEY = "GCP_KEY"
    JWT_TOKEN = "JWT_TOKEN"
    PRIVATE_KEY = "PRIVATE_KEY"
    PASSWORD = "PASSWORD"
    SECRET_TOKEN = "SECRET_TOKEN"
    DATABASE_URL = "DATABASE_URL"
    Bearer_TOKEN = "BEARER_TOKEN"


@dataclass
class SecretFinding:
    """Represents a detected secret."""

    file_path: Path
    line_number: int
    secret_type: SecretType
    severity: Severity
    matched_value: str
    masked_value: str
    context: str

    def to_dict(self) -> dict:
        """Convert to dictionary."""
        return {
            "file": str(self.file_path),
            "line": self.line_number,
            "type": self.secret_type.value,
            "severity": self.severity.value,
            "secret": self.masked_value,
            "context": self.context,
        }


@dataclass
class ScanResult:
    """Result of a scan operation."""

    findings: list[SecretFinding] = field(default_factory=list)
    files_scanned: int = 0
    files_ignored: int = 0
    scan_time: float = 0.0

    def has_findings(self) -> bool:
        """Check if any secrets were found."""
        return len(self.findings) > 0

    def to_json(self, output: TextIO | Path | None = None) -> str:
        """Export to JSON format."""
        data = {
            "summary": {
                "files_scanned": self.files_scanned,
                "files_ignored": self.files_ignored,
                "secrets_found": len(self.findings),
                "scan_time": round(self.scan_time, 3),
            },
            "findings": [f.to_dict() for f in self.findings],
        }
        json_str = json.dumps(data, indent=2)
        if output:
            if isinstance(output, Path):
                output.write_text(json_str)
            else:
                output.write(json_str)
        return json_str


class Credcheck:
    """Main scanner engine for detecting secrets in files."""

    DEFAULT_WHITELIST = {
        ".git",
        ".gitignore",
        ".github",
        "node_modules",
        "__pycache__",
        ".venv",
        "venv",
        ".tox",
        ".pytest_cache",
        ".mypy_cache",
        ".coverage",
        "*.pyc",
        "*.pyo",
        "*.so",
        "*.dll",
        "*.dylib",
        "*.egg-info",
        "dist",
        "build",
        ".eggs",
    }

    def __init__(
        self,
        root_path: Path | str,
        severity: Severity | None = None,
        whitelist_patterns: list[str] | None = None,
        custom_patterns: list[Pattern] | None = None,
    ):
        """Initialize the scanner.

        Args:
            root_path: Directory to scan
            severity: Minimum severity to report (None = all)
            whitelist_patterns: Additional glob patterns to ignore
            custom_patterns: Additional patterns to detect
        """
        self.root_path = Path(root_path).resolve()
        self.min_severity = severity
        self.whitelist = set(self.DEFAULT_WHITELIST)
        if whitelist_patterns:
            self.whitelist.update(whitelist_patterns)
        self.all_patterns = list(PATTERNS)
        if custom_patterns:
            self.all_patterns.extend(custom_patterns)

    def _should_ignore(self, path: Path) -> bool:
        """Check if path should be ignored based on whitelist."""
        path_str = str(path)
        rel_path = path_str[str(path_str).find(str(self.root_path)) + len(str(self.root_path)) + 1:]

        for pattern in self.whitelist:
            if fnmatch.fnmatch(path.name, pattern) or fnmatch.fnmatch(rel_path, pattern):
                return True
            if pattern in path_str:
                return True
        return False

    def _load_gitignore(self) -> set[str]:
        """Load patterns from .gitignore if present."""
        gitignore_path = self.root_path / ".gitignore"
        if gitignore_path.exists():
            patterns = set()
            for line in gitignore_path.read_text().splitlines():
                line = line.strip()
                if line and not line.startswith("#"):
                    patterns.add(line)
            self.whitelist.update(patterns)
            return patterns
        return set()

    def _get_files(self) -> Iterator[Path]:
        """Iterate over files to scan."""
        self._load_gitignore()

        for path in self.root_path.rglob("*"):
            if path.is_file() and not self._should_ignore(path):
                yield path

    def _mask_secret(self, value: str, secret_type: SecretType) -> str:
        """Mask a secret value for safe display."""
        if len(value) <= 8:
            return "*" * len(value)

        visible_start = min(4, len(value) // 4)
        masked_middle = "*" * max(4, len(value) - visible_start * 2)
        return f"{value[:visible_start]}{masked_middle}{value[-visible_start:]}"

    def scan_file(self, file_path: Path) -> list[SecretFinding]:
        """Scan a single file for secrets.

        Args:
            file_path: Path to file to scan

        Returns:
            List of findings in this file
        """
        findings = []
        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
        except (PermissionError, OSError):
            return findings

        lines = content.splitlines()

        for pattern_def in self.all_patterns:
            if self.min_severity:
                if pattern_def.severity.value != self.min_severity.value and pattern_def.severity.value != Severity.HIGH.value:
                    continue

            for line_no, line in enumerate(lines, start=1):
                matches = pattern_def.regex.finditer(line)
                for match in matches:
                    secret_value = match.group(0)
                    masked = self._mask_secret(secret_value, pattern_def.secret_type)

                    col_start = match.start()
                    col_end = match.end()
                    context_start = max(0, col_start - 20)
                    context_end = min(len(line), col_end + 20)
                    context = line[context_start:context_end]

                    findings.append(
                        SecretFinding(
                            file_path=file_path,
                            line_number=line_no,
                            secret_type=pattern_def.secret_type,
                            severity=pattern_def.severity,
                            matched_value=secret_value,
                            masked_value=masked,
                            context=context.strip(),
                        )
                    )

        return findings

    def scan(self) -> ScanResult:
        """Scan the root path for secrets.

        Returns:
            ScanResult with all findings
        """
        import time

        start_time = time.time()
        result = ScanResult()

        for file_path in self._get_files():
            result.files_scanned += 1
            findings = self.scan_file(file_path)
            result.findings.extend(findings)

        result.scan_time = time.time() - start_time
        return result

    def mask_file(self, file_path: Path, backup: bool = True) -> bool:
        """Mask secrets in a file in place.

        Args:
            file_path: Path to file to mask
            backup: Whether to create a .bak file

        Returns:
            True if file was modified
        """
        findings = self.scan_file(file_path)
        if not findings:
            return False

        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
        except (PermissionError, OSError):
            return False

        if backup:
            bak_path = file_path.with_suffix(file_path.suffix + ".bak")
            shutil.copy2(file_path, bak_path)

        for finding in sorted(findings, key=lambda f: (f.line_number, f.matched_value), reverse=True):
            secret = re.escape(finding.matched_value)
            masked = finding.masked_value
            content = content.replace(finding.matched_value, masked)

        file_path.write_text(content, encoding="utf-8")
        return True

    def mask_all(self, backup: bool = True) -> dict[str, bool]:
        """Mask secrets in all files.

        Args:
            backup: Whether to create backup files

        Returns:
            Dict mapping file paths to whether they were modified
        """
        results = {}
        for file_path in self._get_files():
            findings = self.scan_file(file_path)
            if findings:
                results[str(file_path)] = self.mask_file(file_path, backup=backup)
        return results


def print_findings(result: ScanResult, output_format: str = "text") -> None:
    """Print scan findings in specified format.

    Args:
        result: Scan result to print
        output_format: Output format (text, json, quiet)
    """
    if output_format == "json":
        result.to_json(sys.stdout)
        return

    if output_format == "quiet":
        return

    if not result.findings:
        print("No secrets found.")
        return

    print(f"\nFound {len(result.findings)} secret(s):\n")

    for finding in result.findings:
        severity_indicator = {
            Severity.HIGH: "[!]",
            Severity.MEDIUM: "[~]",
            Severity.LOW: "[*]",
        }.get(finding.severity, "[-]")

        print(f"{severity_indicator} {finding.file_path}:{finding.line_number}")
        print(f"    Type: {finding.secret_type.value}")
        print(f"    Found: {finding.masked_value}")
        print(f"    Context: ...{finding.context}...")
        print()
