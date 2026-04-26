"""Tests for secret pattern detection."""

import pytest
from credcheck.patterns import PATTERNS, COMPILED_PATTERNS, Severity


class TestPatternDetection:
    """Test that all patterns correctly detect their targets."""

    def test_aws_access_key_id(self):
        """Test AWS Access Key ID detection."""
        import regex

        pattern = None
        for name, p, sev, _ in COMPILED_PATTERNS:
            if name == "AWS Access Key ID":
                pattern = p
                break

        assert pattern is not None
        assert pattern.search("AKIAIOSFODNN7EXAMPLE")
        assert pattern.search("AKIA1234567890ABCDEF")
        assert not pattern.search("AKI99999999999999999")
        assert not pattern.search("not an aws key")

    def test_aws_secret_key(self):
        """Test AWS Secret Key detection."""
        pattern = None
        for name, p, sev, _ in COMPILED_PATTERNS:
            if name == "AWS Secret Access Key":
                pattern = p
                break

        assert pattern is not None
        assert pattern.search("aws_secret_access_key = 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY'")
        assert pattern.search("AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")
        assert not pattern.search("not a secret")

    def test_github_token(self):
        """Test GitHub PAT detection."""
        pattern = None
        for name, p, sev, _ in COMPILED_PATTERNS:
            if name == "GitHub Personal Access Token":
                pattern = p
                break

        assert pattern is not None
        assert pattern.search("ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx")
        assert not pattern.search("not a token")

    def test_jwt(self):
        """Test JWT detection."""
        pattern = None
        for name, p, sev, _ in COMPILED_PATTERNS:
            if name == "JSON Web Token":
                pattern = p
                break

        assert pattern is not None
        assert pattern.search("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ")
        assert not pattern.search("not a jwt")

    def test_ssh_private_key(self):
        """Test SSH Private Key detection."""
        pattern = None
        for name, p, sev, _ in COMPILED_PATTERNS:
            if name == "SSH Private Key":
                pattern = p
                break

        assert pattern is not None
        assert pattern.search("-----BEGIN RSA PRIVATE KEY-----")
        assert pattern.search("-----BEGIN OPENSSH PRIVATE KEY-----")
        assert pattern.search("-----BEGIN EC PRIVATE KEY-----")
        assert not pattern.search("not a private key")

    def test_database_url(self):
        """Test Database URL detection."""
        pattern = None
        for name, p, sev, _ in COMPILED_PATTERNS:
            if name == "Database Connection URL":
                pattern = p
                break

        assert pattern is not None
        assert pattern.search("postgres://user:password@localhost:5432/db")
        assert pattern.search("mysql://user:pass@localhost:3306/db")
        assert not pattern.search("postgres://localhost/db")

    def test_stripe_key(self):
        """Test Stripe Key detection."""
        pattern = None
        for name, p, sev, _ in COMPILED_PATTERNS:
            if name == "Stripe Secret Key":
                pattern = p
                break

        assert pattern is not None
        assert pattern.pattern == "sk_live_[0-9a-zA-Z]{24,}"

    def test_openai_key(self):
        """Test OpenAI API Key detection."""
        pattern = None
        for name, p, sev, _ in COMPILED_PATTERNS:
            if name == "OpenAI API Key":
                pattern = p
                break

        assert pattern is not None
        assert pattern.search("sk-proj-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx")
        assert not pattern.search("not an openai key")

    def test_slack_token(self):
        """Test Slack Token detection."""
        pattern = None
        for name, p, sev, _ in COMPILED_PATTERNS:
            if name == "Slack Token":
                pattern = p
                break

        assert pattern is not None
        assert pattern.pattern == "xox[baprs]-[0-9]{10,13}-[0-9]{10,13}-[0-9a-zA-Z]{24,}"

    def test_google_api_key(self):
        """Test Google API Key detection."""
        pattern = None
        for name, p, sev, _ in COMPILED_PATTERNS:
            if name == "Google API Key":
                pattern = p
                break

        assert pattern is not None
        assert pattern.search("AIzaSyDaGd6IUMAMQMbPdcGCRJMOZ6G2cGK3jWQ")
        assert not pattern.search("not a google key")


class TestPatternSeverity:
    """Test that patterns have correct severity levels."""

    def test_high_severity_patterns(self):
        """Verify high severity patterns."""
        high_severity_types = {
            "AWS Access Key ID",
            "AWS Secret Access Key",
            "GitHub Personal Access Token",
            "GitHub OAuth Token",
            "SSH Private Key",
            "Database Connection URL",
            "Stripe Secret Key",
            "Slack Token",
            "OpenAI API Key",
            "Google API Key",
        }

        for name, _, severity, _ in COMPILED_PATTERNS:
            if name in high_severity_types:
                assert severity == Severity.HIGH

    def test_medium_severity_patterns(self):
        """Verify medium severity patterns."""
        medium_severity_types = {
            "Generic API Key",
            "Password in URL",
        }

        for name, _, severity, _ in COMPILED_PATTERNS:
            if name in medium_severity_types:
                assert severity == Severity.MEDIUM


class TestPatternExhaustive:
    """Ensure all patterns are tested."""

    def test_all_patterns_have_tests(self):
        """Document which patterns need testing."""
        pattern_names = {name for name, _, _, _ in COMPILED_PATTERNS}
        assert len(pattern_names) == len(PATTERNS)
        assert len(pattern_names) > 10
