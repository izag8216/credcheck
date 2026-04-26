"""Whitelist management for false positive suppression."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator


@dataclass
class WhitelistEntry:
    """A whitelist entry for suppressing false positives."""
    pattern: re.Pattern
    reason: str
    file_pattern: str | None = None


@dataclass
class Whitelist:
    """Collection of whitelist entries."""
    entries: list[WhitelistEntry] = field(default_factory=list)

    @classmethod
    def from_file(cls, path: Path) -> "Whitelist":
        """Load whitelist from a YAML or JSON file."""
        import yaml

        try:
            with open(path) as f:
                data = yaml.safe_load(f) or {}
        except (OSError, ImportError):
            try:
                import json

                with open(path) as f:
                    data = json.load(f) or {}
            except (OSError, ImportError):
                return cls()

        entries = []
        for item in data.get("whitelist", []):
            pattern_str = item.get("pattern", "")
            if not pattern_str:
                continue

            try:
                pattern = re.compile(pattern_str)
                entries.append(
                    WhitelistEntry(
                        pattern=pattern,
                        reason=item.get("reason", "No reason provided"),
                        file_pattern=item.get("file"),
                    )
                )
            except re.error:
                continue

        return cls(entries=entries)

    def is_whitelisted(
        self, content: str, file_path: str, secret_type: str
    ) -> bool:
        """Check if a detection should be whitelisted."""
        for entry in self.entries:
            if entry.file_pattern:
                path_pattern = re.compile(entry.file_pattern)
                if not path_pattern.search(file_path):
                    continue

            if entry.pattern.search(content):
                return True

        return False

    def add(self, pattern: str, reason: str, file_pattern: str | None = None) -> None:
        """Add a new whitelist entry."""
        compiled = re.compile(pattern)
        self.entries.append(
            WhitelistEntry(
                pattern=compiled,
                reason=reason,
                file_pattern=file_pattern,
            )
        )

    def remove(self, pattern: str) -> bool:
        """Remove a whitelist entry by pattern string."""
        for i, entry in enumerate(self.entries):
            if entry.pattern.pattern == pattern:
                self.entries.pop(i)
                return True
        return False

    def save(self, path: Path) -> None:
        """Save whitelist to a YAML file."""
        import yaml

        data = {
            "whitelist": [
                {
                    "pattern": e.pattern.pattern,
                    "reason": e.reason,
                    "file": e.file_pattern,
                }
                for e in self.entries
            ]
        }

        with open(path, "w") as f:
            yaml.dump(data, f, default_flow_style=False)


DEFAULT_WHITELIST = Whitelist(
    entries=[
        WhitelistEntry(
            pattern=re.compile(r"example[_-]?key\s*=\s*['\"]?sk_test_[0-9a-zA-Z]{24,}['\"]?"),
            reason="Test/example Stripe key",
            file_pattern=r"\.env\.example",
        ),
        WhitelistEntry(
            pattern=re.compile(r"your[_-]?(api[_-]?key|secret)\s*=\s*['\"]?[0-9a-zA-Z]{20,}['\"]?"),
            reason="Placeholder API key",
            file_pattern=None,
        ),
        WhitelistEntry(
            pattern=re.compile(r"<signature>[A-Za-z0-9+/=]{40,}</signature>"),
            reason="XML signature element",
            file_pattern=None,
        ),
    ]
)
