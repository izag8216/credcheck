"""Tests for credcheck CLI."""

from pathlib import Path
import tempfile

import pytest

from credcheck.cli import main


class TestCLI:
    """Test CLI functionality."""

    def test_scan_no_args(self, tmp_path):
        """Test scan with no arguments."""
        result = main(["scan", str(tmp_path)])
        assert result == 0

    def test_scan_json_format(self, tmp_path):
        """Test scan with JSON output."""
        result = main(["scan", str(tmp_path), "--format", "json"])
        assert result == 0

    def test_scan_severity_filter(self, tmp_path):
        """Test scan with severity filter."""
        result = main(["scan", str(tmp_path), "--severity", "high"])
        assert result == 0

    def test_mask_requires_in_place(self, tmp_path):
        """Test that mask requires --in-place flag."""
        result = main(["mask", str(tmp_path)])
        assert result == 1

    def test_hook_precommit(self, tmp_path, monkeypatch):
        """Test pre-commit hook installation."""
        import os
        git_dir = tmp_path / ".git"
        git_dir.mkdir()
        hooks_dir = git_dir / "hooks"

        monkeypatch.chdir(tmp_path)
        result = main(["hook", "install", "--pre-commit"])

        hook_path = hooks_dir / "pre-commit"
        assert hook_path.exists()
        assert hook_path.stat().st_mode & 0o111

    def test_version_flag(self, capsys):
        """Test --version flag."""
        with pytest.raises(SystemExit):
            main(["--version"])
        captured = capsys.readouterr()
        assert "credcheck" in captured.out

    def test_help_flag(self, capsys):
        """Test --help flag."""
        with pytest.raises(SystemExit):
            main(["--help"])
        captured = capsys.readouterr()
        assert "scan" in captured.out
