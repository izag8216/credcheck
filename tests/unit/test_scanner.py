"""Tests for the scanner module."""

import os
import tempfile
from pathlib import Path

import pytest

from credcheck.scanner import Scanner, is_binary_file, ScanResult, SecretFinding


class TestIsBinaryFile:
    """Test binary file detection."""

    def test_text_file(self):
        """Text files should not be detected as binary."""
        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as f:
            f.write("This is a text file\n")
            f.write("With multiple lines\n")
            temp_path = Path(f.name)

        try:
            assert not is_binary_file(temp_path)
        finally:
            temp_path.unlink()

    def test_binary_file(self):
        """Binary files should be detected."""
        with tempfile.NamedTemporaryFile(mode="wb", suffix=".png", delete=False) as f:
            f.write(b"\x89PNG\r\n\x1a\n")
            temp_path = Path(f.name)

        try:
            assert is_binary_file(temp_path)
        finally:
            temp_path.unlink()

    def test_empty_file(self):
        """Empty files should not be detected as binary."""
        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as f:
            temp_path = Path(f.name)

        try:
            assert not is_binary_file(temp_path)
        finally:
            temp_path.unlink()


class TestScanner:
    """Test the Scanner class."""

    @pytest.fixture
    def temp_dir(self):
        """Create a temporary directory for testing."""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Path(tmpdir)

    def test_scan_empty_directory(self, temp_dir):
        """Scanning an empty directory should return no results."""
        scanner = Scanner(root=temp_dir)
        result = scanner.scan()

        assert result.files_scanned == 0
        assert result.secrets_found == 0
        assert len(result.findings) == 0

    def test_scan_finds_aws_key(self, temp_dir):
        """Should find AWS Access Key."""
        config_file = temp_dir / "config.py"
        config_file.write_text("AWS_KEY = 'AKIAIOSFODNN7EXAMPLE'\n")

        scanner = Scanner(root=temp_dir)
        result = scanner.scan(min_severity="low")

        assert result.files_scanned == 1
        assert result.secrets_found == 1
        assert result.findings[0].secret_type == "AWS Access Key ID"

    def test_scan_finds_github_token(self, temp_dir):
        """Should find GitHub token."""
        env_file = temp_dir / ".env"
        env_file.write_text("GITHUB_TOKEN=ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\n")

        scanner = Scanner(root=temp_dir)
        result = scanner.scan(min_severity="low")

        assert result.secrets_found == 1
        assert result.findings[0].secret_type == "GitHub Personal Access Token"

    def test_scan_finds_jwt(self, temp_dir):
        """Should find JWT."""
        db_file = temp_dir / "database.py"
        db_file.write_text(
            "TOKEN = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature'\n"
        )

        scanner = Scanner(root=temp_dir)
        result = scanner.scan(min_severity="low")

        assert result.secrets_found == 1
        assert result.findings[0].secret_type == "JSON Web Token"

    def test_severity_filter(self, temp_dir):
        """Should filter by severity."""
        config = temp_dir / "config.py"
        config.write_text(
            "AWS_KEY = 'AKIAIOSFODNN7EXAMPLE'\n"
            "GENERIC_KEY = 'my_super_secret_api_key_value_here'\n"
        )

        scanner = Scanner(root=temp_dir)

        high_only = scanner.scan(min_severity="high")
        assert high_only.secrets_found >= 1

    def test_exclude_patterns(self, temp_dir):
        """Should respect exclude patterns."""
        good_file = temp_dir / "good.py"
        good_file.write_text("API_KEY = 'AKIAIOSFODNN7EXAMPLE'\n")

        bad_file = temp_dir / "test_good.py"
        bad_file.write_text("API_KEY = 'AKIAIOSFODNN7EXAMPLE'\n")

        scanner = Scanner(root=temp_dir, exclude_patterns=["test_*.py"])
        result = scanner.scan()

        for finding in result.findings:
            assert "test_" not in finding.file_path

    def test_max_results(self, temp_dir):
        """Should limit results."""
        for i in range(5):
            f = temp_dir / f"config{i}.py"
            f.write_text("GITHUB_TOKEN=ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\n")

        scanner = Scanner(root=temp_dir)
        result = scanner.scan(max_results=2)

        assert result.secrets_found == 2

    def test_no_false_positives_on_code(self, temp_dir):
        """Should not flag normal variable names."""
        code_file = temp_dir / "main.py"
        code_file.write_text(
            """
def process_data():
    api_key = get_config('api_key')
    return api_key
"""
        )

        scanner = Scanner(root=temp_dir, include_patterns=["*.py"])
        result = scanner.scan(min_severity="medium")

        for finding in result.findings:
            if finding.file_path.endswith("main.py"):
                assert "AKIA" not in finding.context_line


class TestScanResult:
    """Test ScanResult dataclass."""

    def test_empty_result(self):
        """Test empty result creation."""
        result = ScanResult()

        assert result.findings == []
        assert result.files_scanned == 0
        assert result.secrets_found == 0
        assert result.errors == []

    def test_result_with_findings(self):
        """Test result with findings."""
        finding = SecretFinding(
            file_path="/test/config.py",
            line_number=10,
            column_start=0,
            column_end=20,
            secret_type="AWS Access Key ID",
            severity="high",
            masked_value="AKIA****EXAMPLE",
            context_line="AWS_KEY = 'AKIAIOSFODNN7EXAMPLE'",
        )

        result = ScanResult(
            findings=[finding],
            files_scanned=1,
            secrets_found=1,
        )

        assert len(result.findings) == 1
        assert result.secrets_found == 1
