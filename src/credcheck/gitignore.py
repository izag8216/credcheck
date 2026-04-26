"""Parse and respect .gitignore patterns."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Iterator


class GitignoreParser:
    """Parse .gitignore files and match paths against patterns."""

    def __init__(self, root: Path):
        self.root = root
        self.patterns: list[tuple[str, bool]] = []
        self._load_all_gitignores()

    def _load_all_gitignores(self) -> None:
        """Load all .gitignore files from root up to current directory."""
        current = self.root.resolve()
        visited: set[Path] = set()

        while current != current.parent:
            gitignore = current / ".gitignore"
            if gitignore.exists() and gitignore not in visited:
                self._parse_gitignore(gitignore)
                visited.add(gitignore)
            current = current.parent

        git_dir = self.root / ".git"
        if git_dir.exists():
            excludes = git_dir / "info" / "exclude"
            if excludes.exists():
                self._parse_gitignore(excludes)

    def _parse_gitignore(self, path: Path) -> None:
        """Parse a single .gitignore file."""
        try:
            content = path.read_text()
        except (OSError, UnicodeDecodeError):
            return

        for line in content.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue

            if line.startswith("!"):
                pattern = line[1:].strip()
                self.patterns.append((pattern, False))
            else:
                self.patterns.append((line, True))

    def is_ignored(self, path: Path) -> bool:
        """Check if a path should be ignored."""
        rel_path = path.resolve().relative_to(self.root.resolve())

        for pattern, is_included in self.patterns:
            if self._match_pattern(pattern, str(rel_path)):
                return is_included

        return False

    def _match_pattern(self, pattern: str, path: str) -> bool:
        """Match a single gitignore pattern against a path."""
        if pattern.startswith("**/"):
            rest = pattern[3:]
            if rest in path:
                return True
            regex_pattern = self._glob_to_regex(rest.rstrip("/"))
            return bool(re.search(regex_pattern, path))

        if pattern.endswith("/"):
            prefix = pattern[:-1]
            if prefix in path:
                return True
            regex_pattern = self._glob_to_regex(prefix)
            return bool(re.search(regex_pattern, path))

        parts = path.split(os.sep)
        pattern_parts = pattern.split("/")

        if len(pattern_parts) > 1:
            if pattern_parts[0] == "**":
                regex_pattern = self._glob_to_regex(pattern)
                return bool(re.search(regex_pattern, path))
            last_idx = 0
            for pp in pattern_parts:
                for i in range(last_idx, len(parts)):
                    if self._match_single(pp, parts[i]):
                        last_idx = i + 1
                        break
                else:
                    return False
            return True
        else:
            for part in parts:
                if self._match_single(pattern, part):
                    return True
            return False

    def _match_single(self, pattern: str, name: str) -> bool:
        """Match a pattern component against a single name."""
        if pattern == "*":
            return True

        regex_pattern = self._glob_to_regex(pattern)
        return bool(re.fullmatch(regex_pattern, name))

    def _glob_to_regex(self, glob: str) -> str:
        """Convert a glob pattern to a regex pattern."""
        result = ""
        i = 0
        while i < len(glob):
            c = glob[i]
            if c == "*":
                if i + 1 < len(glob) and glob[i + 1] == "*":
                    if i + 2 < len(glob) and glob[i + 2] == "/":
                        result += "(?:.*/)?"
                        i += 3
                        continue
                    else:
                        result += ".*"
                        i += 2
                        continue
                else:
                    result += "[^/]*"
                    i += 1
                    continue
            elif c == "?":
                result += "[^/]"
                i += 1
                continue
            elif c == ".":
                result += r"\."
                i += 1
                continue
            elif c in "()[]{}|+^$\\":
                result += "\\" + c
                i += 1
                continue
            else:
                result += regex.escape(c)
                i += 1

        return result

    def should_scan_file(self, path: Path) -> bool:
        """Determine if a file should be scanned."""
        if path.name.startswith("."):
            if path.name not in (".env", ".env.local", ".env.development", ".env.production"):
                return False

        if path.name.endswith((".pyc", ".pyo", ".so", ".dll", ".dylib", ".exe", ".bin")):
            return False

        if ".git" in path.parts:
            return False

        return not self.is_ignored(path)
