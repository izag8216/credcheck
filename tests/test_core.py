"""Tests for credcheck core scanner."""

import json
import tempfile
from pathlib import Path

import pytest

from credcheck.core import Credcheck, Severity, SecretType


class TestCredcheckCore:
    """Test core scanning functionality."""

    def test_scan_empty_directory(self, tmp_path):
        """Test scanning empty directory."""
        scanner = Credcheck(tmp_path)
        result = scanner.scan()
        assert result.files_scanned == 0
        assert not result.has_findings()

    def test_scan_file_with_api_key(self, tmp_path):
        """Test detecting API key in file."""
        test_file = tmp_path / "config.py"
        test_file.write_text('API_KEY = "test_api_key_1234567890abcdefghijk"')

        scanner = Credcheck(tmp_path)
        result = scanner.scan()

        assert result.has_findings()
        assert len(result.findings) == 1
        assert result.findings[0].secret_type == SecretType.API_KEY

    def test_scan_file_with_jwt(self, tmp_path):
        """Test detecting JWT token."""
        test_file = tmp_path / "token.txt"
        test_file.write_text("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c")

        scanner = Credcheck(tmp_path)
        result = scanner.scan()

        assert result.has_findings()
        assert result.findings[0].secret_type == SecretType.JWT_TOKEN

    def test_scan_file_with_password(self, tmp_path):
        """Test detecting password assignment."""
        test_file = tmp_path / "config.py"
        test_file.write_text('PASSWORD = "mysecretpassword123"')

        scanner = Credcheck(tmp_path)
        result = scanner.scan()

        assert result.has_findings()

    def test_scan_file_with_private_key(self, tmp_path):
        """Test detecting RSA private key."""
        test_file = tmp_path / "key.pem"
        test_file.write_text("""-----BEGIN RSA PRIVATE KEY-----
MIIBOgIBAAJBALjkt5gkJHhP6W1xLlvZ3m5qP
-----END RSA PRIVATE KEY-----""")

        scanner = Credcheck(tmp_path)
        result = scanner.scan()

        assert result.has_findings()
        assert result.findings[0].secret_type == SecretType.PRIVATE_KEY

    def test_scan_file_with_aws_key(self, tmp_path):
        """Test detecting AWS credentials."""
        test_file = tmp_path / ".env"
        test_file.write_text("AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE")

        scanner = Credcheck(tmp_path)
        result = scanner.scan()

        assert result.has_findings()
        assert result.findings[0].secret_type == SecretType.AWS_KEY

    def test_severity_filter(self, tmp_path):
        """Test severity filtering."""
        test_file = tmp_path / "test.py"
        test_file.write_text('password = "lowseverity123"')

        scanner = Credcheck(tmp_path, severity=Severity.HIGH)
        result = scanner.scan()

        assert not result.has_findings()

    def test_whitelist_ignores_files(self, tmp_path):
        """Test that whitelisted files are ignored."""
        gitignore = tmp_path / ".gitignore"
        gitignore.write_text("secrets.txt")

        secrets = tmp_path / "secrets.txt"
        secrets.write_text('api_key = "test_api_key_fake_value_here_12345"')

        scanner = Credcheck(tmp_path)
        result = scanner.scan()

        assert not result.has_findings()

    def test_json_export(self, tmp_path):
        """Test JSON export functionality."""
        test_file = tmp_path / "test.py"
        test_file.write_text('API_KEY = "test_api_key_value_fake_abcdefgh123"')

        scanner = Credcheck(tmp_path)
        result = scanner.scan()

        json_output = result.to_json()
        data = json.loads(json_output)

        assert "summary" in data
        assert "findings" in data
        assert data["summary"]["secrets_found"] == 1

    def test_mask_file(self, tmp_path):
        """Test masking secrets in file."""
        test_file = tmp_path / "test.py"
        test_file.write_text('API_KEY = "test_api_key_value_fake_mask_test"')

        scanner = Credcheck(tmp_path)
        was_modified = scanner.mask_file(test_file)

        assert was_modified
        content = test_file.read_text()
        assert "test_api_key" not in content

    def test_mask_creates_backup(self, tmp_path):
        """Test that masking creates backup."""
        test_file = tmp_path / "test.py"
        test_file.write_text('PASSWORD = "secret123"')

        scanner = Credcheck(tmp_path)
        scanner.mask_file(test_file, backup=True)

        assert test_file.with_suffix(".py.bak").exists()

    def test_mask_all(self, tmp_path):
        """Test masking all files."""
        file1 = tmp_path / "a.py"
        file1.write_text('key1 = "test_api_key_fake_value_one_123456"')
        file2 = tmp_path / "b.py"
        file2.write_text('key2 = "test_api_key_fake_value_two_789012"')

        scanner = Credcheck(tmp_path)
        results = scanner.mask_all()

        assert len(results) == 2
        assert all(results.values())

    def test_gitignore_loading(self, tmp_path):
        """Test that .gitignore patterns are loaded."""
        gitignore = tmp_path / ".gitignore"
        gitignore.write_text("*.log\nnode_modules/")

        scanner = Credcheck(tmp_path)
        assert "*.log" in scanner.whitelist
        assert "node_modules/" in scanner.whitelist

    def test_ignore_binary_files(self, tmp_path):
        """Test that binary files are handled gracefully."""
        test_file = tmp_path / "image.png"
        test_file.write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")

        scanner = Credcheck(tmp_path)
        result = scanner.scan()

        assert result.files_scanned == 1

    def test_scan_nested_directories(self, tmp_path):
        """Test scanning nested directory structure."""
        nested = tmp_path / "src" / "utils"
        nested.mkdir(parents=True)
        test_file = nested / "config.py"
        test_file.write_text('AWS_KEY = "AKIAIOSFODNN7EXAMPLE"')

        scanner = Credcheck(tmp_path)
        result = scanner.scan()

        assert result.has_findings()
        assert "src/utils" in str(result.findings[0].file_path)

    def test_masked_value_length(self, tmp_path):
        """Test that masked values preserve some visibility."""
        test_file = tmp_path / "test.py"
        test_file.write_text('KEY = "abcdefghijklmnop"')

        scanner = Credcheck(tmp_path)
        result = scanner.scan()

        masked = result.findings[0].masked_value
        assert len(masked) > 0
        assert "*" in masked
        assert masked[0] == "a"
        assert masked[-1] == "p"

    def test_short_secret_masking(self, tmp_path):
        """Test masking of short secrets."""
        test_file = tmp_path / "test.py"
        test_file.write_text('KEY = "abc"')

        scanner = Credcheck(tmp_path)
        result = scanner.scan()

        masked = result.findings[0].masked_value
        assert masked == "***"
