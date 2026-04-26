"""Mask detected secrets with placeholder text."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Iterator
import hashlib


@dataclass
class MaskResult:
    """Result of masking a secret in a file."""
    file_path: str
    line_number: int
    secret_type: str
    masked_value: str
    original_value: str
    replacement_count: int


@dataclass
class MaskedSecrets:
    """Collection of masked secrets for undo capability."""
    version: str = "1.0"
    masked_at: str = ""
    original_value: str = ""
    secrets: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "MaskedSecrets":
        return cls(**data)


class SecretMasker:
    """Replace detected secrets with placeholder text."""

    DEFAULT_PLACEHOLDER = "[REDACTED]"

    def __init__(self, placeholder: str = DEFAULT_PLACEHOLDER):
        self.placeholder = placeholder

    def mask_content(
        self, content: str, pattern: str, secret_name: str
    ) -> tuple[str, list[MaskResult]]:
        """Replace all occurrences of pattern in content with placeholder."""
        results: list[MaskResult] = []
        new_lines = []
        line_number = 0

        for line in content.splitlines(keepends=True):
            line_number += 1
            new_line = line
            matches = list(re.finditer(pattern, line))

            for match in reversed(matches):
                start, end = match.start(), match.end()
                original = line[start:end]
                masked_line = line[:start] + self.placeholder + line[end:]
                new_line = masked_line

                results.append(
                    MaskResult(
                        file_path="",
                        line_number=line_number,
                        secret_type=secret_name,
                        masked_value=self.placeholder,
                        original_value=original,
                        replacement_count=len(matches),
                    )
                )

            new_lines.append(new_line)

        return "".join(new_lines), results

    def mask_file(
        self,
        file_path: Path,
        matches: list[tuple[int, str, str]],
        backup: bool = True,
    ) -> tuple[list[MaskResult], Path | None]:
        """
        Mask secrets in a file.

        Args:
            file_path: Path to file to mask
            matches: List of (line_number, secret_type, matched_text)
            backup: Whether to create backup

        Returns:
            Tuple of (results, backup_path or None)
        """
        results: list[MaskResult] = []
        backup_path = None

        if backup:
            backup_path = file_path.with_suffix(file_path.suffix + ".credcheck.bak")
            backup_path.write_bytes(file_path.read_bytes())

        content = file_path.read_text()

        for line_num, secret_type, matched_text in sorted(matches, key=lambda x: x[0], reverse=True):
            lines = content.splitlines(keepends=True)
            if 0 < line_num <= len(lines):
                line = lines[line_num - 1]
                masked_line = line.replace(matched_text, self.placeholder)
                lines[line_num - 1] = masked_line
                results.append(
                    MaskResult(
                        file_path=str(file_path),
                        line_number=line_num,
                        secret_type=secret_type,
                        masked_value=self.placeholder,
                        original_value=matched_text,
                        replacement_count=1,
                    )
                )
            content = "".join(lines)

        file_path.write_text(content)
        return results, backup_path

    def generate_mapping_file(
        self,
        results: list[MaskResult],
        output_path: Path,
    ) -> None:
        """Generate a JSON file mapping masked positions to originals for undo."""
        mapping = MaskedSecrets(
            version="1.0",
            secrets=[
                {
                    "file": r.file_path,
                    "line": r.line_number,
                    "type": r.secret_type,
                    "masked": r.masked_value,
                    "sha256": hashlib.sha256(r.original_value.encode()).hexdigest(),
                }
                for r in results
            ],
        )

        with open(output_path, "w") as f:
            json.dump(mapping.to_dict(), f, indent=2)
