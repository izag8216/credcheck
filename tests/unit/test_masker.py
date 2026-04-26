"""Tests for the masker module."""

import tempfile
from pathlib import Path

import pytest

from credcheck.masker import SecretMasker, MaskResult


class TestSecretMasker:
    """Test the SecretMasker class."""

    def test_mask_content(self):
        """Test masking content."""
        masker = SecretMasker(placeholder="[REDACTED]")

        content = "API_KEY = 'AKIAIOSFODNN7EXAMPLE'"
        pattern = r"AKIA[0-9A-Z]{16}"

        masked, results = masker.mask_content(content, pattern, "AWS Access Key ID")

        assert "[REDACTED]" in masked
        assert len(results) == 1
        assert results[0].secret_type == "AWS Access Key ID"

    def test_mask_content_no_match(self):
        """Test masking with no match."""
        masker = SecretMasker(placeholder="[REDACTED]")

        content = "API_KEY = 'not_a_key'"
        pattern = r"AKIA[0-9A-Z]{16}"

        masked, results = masker.mask_content(content, pattern, "AWS Access Key ID")

        assert masked == content
        assert len(results) == 0

    def test_mask_file(self):
        """Test masking a file."""
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".py", delete=False
        ) as f:
            f.write("AWS_KEY = 'AKIAIOSFODNN7EXAMPLE'\n")
            f.write("GITHUB_TOKEN = 'ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx'\n")
            temp_path = Path(f.name)

        try:
            masker = SecretMasker(placeholder="[REDACTED]")
            matches = [
                (1, "AWS Access Key ID", "AKIAIOSFODNN7EXAMPLE"),
            ]

            results, backup_path = masker.mask_file(temp_path, matches, backup=True)

            assert len(results) == 1
            assert backup_path is not None
            assert backup_path.exists()

            masked_content = temp_path.read_text()
            assert "[REDACTED]" in masked_content
            assert "AKIAIOSFODNN7EXAMPLE" not in masked_content

            backup_path.unlink()
        finally:
            if temp_path.exists():
                temp_path.unlink()

    def test_mask_file_no_backup(self):
        """Test masking without backup."""
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".py", delete=False
        ) as f:
            f.write("AWS_KEY = 'AKIAIOSFODNN7EXAMPLE'\n")
            temp_path = Path(f.name)

        try:
            masker = SecretMasker(placeholder="[REDACTED]")
            matches = [(1, "AWS Access Key ID", "AKIAIOSFODNN7EXAMPLE")]

            results, backup_path = masker.mask_file(temp_path, matches, backup=False)

            assert backup_path is None
        finally:
            if temp_path.exists():
                temp_path.unlink()


class TestMaskResult:
    """Test MaskResult dataclass."""

    def test_mask_result_creation(self):
        """Test creating a MaskResult."""
        result = MaskResult(
            file_path="/test/config.py",
            line_number=10,
            secret_type="AWS Access Key ID",
            masked_value="[REDACTED]",
            original_value="AKIAIOSFODNN7EXAMPLE",
            replacement_count=1,
        )

        assert result.file_path == "/test/config.py"
        assert result.line_number == 10
        assert result.secret_type == "AWS Access Key ID"
        assert result.masked_value == "[REDACTED]"
        assert result.original_value == "AKIAIOSFODNN7EXAMPLE"
        assert result.replacement_count == 1
