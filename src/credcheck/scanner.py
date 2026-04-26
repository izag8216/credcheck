"""Core scanning engine for credcheck."""

from __future__ import annotations

import os
import os.path
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator, BinaryIO
import re

from .patterns import COMPILED_PATTERNS, Severity
from .gitignore import GitignoreParser
from .whitelist import Whitelist, DEFAULT_WHITELIST


@dataclass
class SecretFinding:
    """A secret detected in a file."""
    file_path: str
    line_number: int
    column_start: int
    column_end: int
    secret_type: str
    severity: str
    masked_value: str
    context_line: str


@dataclass
class ScanResult:
    """Result of a scan operation."""
    findings: list[SecretFinding] = field(default_factory=list)
    files_scanned: int = 0
    secrets_found: int = 0
    errors: list[str] = field(default_factory=list)


def is_binary_file(file_path: Path) -> bool:
    """Check if a file is likely binary."""
    try:
        with open(file_path, "rb") as f:
            chunk = f.read(8192)
            if b"\x00" in chunk:
                return True

            text_chars = bytearray({7, 8, 9, 10, 12, 13, 27} | set(range(0x20, 0x100)) - {0x7F})
            return bool(chunk.translate(None, text_chars))
    except (OSError, IOError):
        return True


def read_file_lines(file_path: Path) -> Iterator[tuple[int, str]]:
    """Read file line by line with line numbers."""
    try:
        with open(file_path, "r", encoding="utf-8", errors="replace") as f:
            for line_num, line in enumerate(f, 1):
                yield line_num, line
    except (OSError, IOError):
        return


class Scanner:
    """Scan directories for secrets."""

    DEFAULT_BINARY_EXTENSIONS = {
        ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico",
        ".pdf", ".zip", ".tar", ".gz", ".rar", ".7z",
        ".exe", ".dll", ".so", ".dylib", ".bin",
        ".mp3", ".mp4", ".wav", ".avi", ".mov",
        ".woff", ".woff2", ".ttf", ".eot", ".otf",
    }

    def __init__(
        self,
        root: Path | None = None,
        gitignore: bool = True,
        whitelist: Whitelist | None = None,
        include_patterns: list[str] | None = None,
        exclude_patterns: list[str] | None = None,
    ):
        self.root = root or Path.cwd()
        self.gitignore_parser = GitignoreParser(self.root) if gitignore else None
        self.whitelist = whitelist or DEFAULT_WHITELIST
        self.include_patterns = include_patterns or ["*"]
        self.exclude_patterns = exclude_patterns or []

    def _should_scan_file(self, file_path: Path) -> bool:
        """Determine if a file should be scanned."""
        if file_path.is_dir():
            return False

        if file_path.is_symlink():
            return False

        if file_path.stat().st_size > 10 * 1024 * 1024:
            return False

        if file_path.suffix.lower() in self.DEFAULT_BINARY_EXTENSIONS:
            return False

        if is_binary_file(file_path):
            return False

        if self.gitignore_parser:
            if not self.gitignore_parser.should_scan_file(file_path):
                return False

        for pattern in self.exclude_patterns:
            if self._match_pattern(pattern, file_path.name):
                return False

        included = False
        for pattern in self.include_patterns:
            if self._match_pattern(pattern, file_path.name):
                included = True
                break

        if not included:
            return False

        return True

    def _match_pattern(self, pattern: str, name: str) -> bool:
        """Simple glob-like pattern matching."""
        import fnmatch

        if "*" in pattern or "?" in pattern or "[" in pattern:
            return fnmatch.fnmatch(name, pattern)

        return pattern in name

    def _iter_files(self) -> Iterator[Path]:
        """Iterate over files to scan."""
        for root, dirs, files in os.walk(self.root):
            root_path = Path(root)

            if self.gitignore_parser:
                dirs[:] = [
                    d
                    for d in dirs
                    if self.gitignore_parser.should_scan_file(root_path / d)
                ]

            for file_name in files:
                file_path = root_path / file_name
                if self._should_scan_file(file_path):
                    yield file_path

    def scan_file(self, file_path: Path) -> list[SecretFinding]:
        """Scan a single file for secrets."""
        findings: list[SecretFinding] = []
        content = file_path.read_text(errors="replace")

        for line_num, line in read_file_lines(file_path):
            for name, pattern, severity, description in COMPILED_PATTERNS:
                matches = list(pattern.finditer(line))

                for match in matches:
                    matched_text = match.group(0)
                    col_start = match.start()
                    col_end = match.end()

                    if self.whitelist.is_whitelisted(
                        line, str(file_path), name
                    ):
                        continue

                    masked = self._mask_secret(matched_text, severity)

                    findings.append(
                        SecretFinding(
                            file_path=str(file_path),
                            line_number=line_num,
                            column_start=col_start,
                            column_end=col_end,
                            secret_type=name,
                            severity=severity.value,
                            masked_value=masked,
                            context_line=line.strip(),
                        )
                    )

        return findings

    def _mask_secret(self, secret: str, severity: Severity) -> str:
        """Mask a secret based on its severity."""
        if severity == Severity.HIGH:
            if len(secret) <= 8:
                return "*" * len(secret)
            return secret[:4] + "*" * (len(secret) - 8) + secret[-4:]
        elif severity == Severity.MEDIUM:
            if len(secret) <= 6:
                return "*" * len(secret)
            return secret[:3] + "*" * (len(secret) - 6) + secret[-3:]
        else:
            return "*" * min(len(secret), 12)

    def scan(
        self,
        min_severity: str = "low",
        max_results: int | None = None,
    ) -> ScanResult:
        """
        Scan the root directory for secrets.

        Args:
            min_severity: Minimum severity to report (low, medium, high)
            max_results: Maximum number of results to return

        Returns:
            ScanResult with all findings
        """
        result = ScanResult()
        severity_order = {"low": 0, "medium": 1, "high": 2}
        min_level = severity_order.get(min_severity, 0)

        for file_path in self._iter_files():
            result.files_scanned += 1

            try:
                findings = self.scan_file(file_path)

                for finding in findings:
                    if severity_order.get(finding.severity, 0) < min_level:
                        continue

                    result.findings.append(finding)
                    result.secrets_found += 1

                    if max_results and result.secrets_found >= max_results:
                        return result

            except Exception as e:
                result.errors.append(f"Error scanning {file_path}: {str(e)}")

        return result
