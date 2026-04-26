"""Pattern definitions for secret detection."""

from dataclasses import dataclass
from enum import Enum

from .core import SecretType, Severity


class PatternCategory(Enum):
    """Category of secret pattern."""

    CLOUD = "cloud"
    AUTH = "auth"
    DATABASE = "database"
    GENERAL = "general"


@dataclass
class Pattern:
    """A secret detection pattern."""

    name: str
    regex: "re.Pattern"
    secret_type: SecretType
    severity: Severity
    category: PatternCategory
    description: str


import re

PATTERNS: list[Pattern] = [
    # AWS Keys
    Pattern(
        name="AWS Access Key ID",
        regex=re.compile(r"AKIA[0-9A-Z]{16}"),
        secret_type=SecretType.AWS_KEY,
        severity=Severity.HIGH,
        category=PatternCategory.CLOUD,
        description="AWS Access Key ID",
    ),
    Pattern(
        name="AWS Secret Access Key",
        regex=re.compile(r"(?i)aws[_\-]?secret[_\-]?access[_\-]?key\s*[=:]\s*['\"]?[A-Za-z0-9/+=]{40}['\"]?"),
        secret_type=SecretType.AWS_KEY,
        severity=Severity.HIGH,
        category=PatternCategory.CLOUD,
        description="AWS Secret Access Key",
    ),
    # GCP Keys
    Pattern(
        name="GCP API Key",
        regex=re.compile(r"AIza[0-9A-Za-z\\-_]{35}"),
        secret_type=SecretType.GCP_KEY,
        severity=Severity.HIGH,
        category=PatternCategory.CLOUD,
        description="Google Cloud API Key",
    ),
    # Generic API Keys
    Pattern(
        name="Generic API Key",
        regex=re.compile(r"(?i)(api[_\-]?key|apikey|api[_\-]?secret)\s*[=:]\s*['\"]?[a-zA-Z0-9_\-]{20,}['\"]?"),
        secret_type=SecretType.API_KEY,
        severity=Severity.HIGH,
        category=PatternCategory.GENERAL,
        description="Generic API Key",
    ),
    Pattern(
        name="Stripe API Key",
        regex=re.compile(r"sk_live_[0-9a-zA-Z]{24,}"),
        secret_type=SecretType.API_KEY,
        severity=Severity.HIGH,
        category=PatternCategory.GENERAL,
        description="Stripe Live API Key",
    ),
    Pattern(
        name="Stripe Test API Key",
        regex=re.compile(r"sk_test_[0-9a-zA-Z]{24,}"),
        secret_type=SecretType.API_KEY,
        severity=Severity.MEDIUM,
        category=PatternCategory.GENERAL,
        description="Stripe Test API Key",
    ),
    # JWT Tokens
    Pattern(
        name="JWT Token",
        regex=re.compile(r"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"),
        secret_type=SecretType.JWT_TOKEN,
        severity=Severity.HIGH,
        category=PatternCategory.AUTH,
        description="JSON Web Token",
    ),
    # Private Keys
    Pattern(
        name="RSA Private Key",
        regex=re.compile(r"-----BEGIN[ ]RSA[ ]PRIVATE[ ]KEY-----"),
        secret_type=SecretType.PRIVATE_KEY,
        severity=Severity.HIGH,
        category=PatternCategory.AUTH,
        description="RSA Private Key",
    ),
    Pattern(
        name="EC Private Key",
        regex=re.compile(r"-----BEGIN[ ]EC[ ]PRIVATE[ ]KEY-----"),
        secret_type=SecretType.PRIVATE_KEY,
        severity=Severity.HIGH,
        category=PatternCategory.AUTH,
        description="EC Private Key",
    ),
    Pattern(
        name="OpenSSH Private Key",
        regex=re.compile(r"-----BEGIN[ ]OPENSSH[ ]PRIVATE[ ]KEY-----"),
        secret_type=SecretType.PRIVATE_KEY,
        severity=Severity.HIGH,
        category=PatternCategory.AUTH,
        description="OpenSSH Private Key",
    ),
    Pattern(
        name="PGP Private Key",
        regex=re.compile(r"-----BEGIN[ ]PGP[ ]PRIVATE[ ]KEY[ ]BLOCK-----"),
        secret_type=SecretType.PRIVATE_KEY,
        severity=Severity.HIGH,
        category=PatternCategory.AUTH,
        description="PGP Private Key",
    ),
    # Passwords
    Pattern(
        name="Password Assignment",
        regex=re.compile(r"(?i)(password|passwd|pwd)\s*[=:]\s*['\"][^'\"]{4,}['\"]"),
        secret_type=SecretType.PASSWORD,
        severity=Severity.MEDIUM,
        category=PatternCategory.GENERAL,
        description="Password assignment in code",
    ),
    Pattern(
        name="Password Variable",
        regex=re.compile(r"(?i)(password|passwd|pwd)\s*[=:]\s*[a-zA-Z0-9_\-]{8,}"),
        secret_type=SecretType.PASSWORD,
        severity=Severity.MEDIUM,
        category=PatternCategory.GENERAL,
        description="Password variable assignment",
    ),
    # Secret Tokens
    Pattern(
        name="Secret Token",
        regex=re.compile(r"(?i)(secret|token|auth[_\-]?token)\s*[=:]\s*['\"][a-zA-Z0-9_\-]{16,}['\"]"),
        secret_type=SecretType.SECRET_TOKEN,
        severity=Severity.MEDIUM,
        category=PatternCategory.GENERAL,
        description="Secret token assignment",
    ),
    # Bearer Tokens
    Pattern(
        name="Bearer Token",
        regex=re.compile(r"(?i)bearer\s+[a-zA-Z0-9_\-\.]+"),
        secret_type=SecretType.Bearer_TOKEN,
        severity=Severity.HIGH,
        category=PatternCategory.AUTH,
        description="Bearer authentication token",
    ),
    Pattern(
        name="Authorization Header",
        regex=re.compile(r"(?i)authorization\s*:\s*['\"]?[a-zA-Z0-9_\-]+['\""]?"),
        secret_type=SecretType.Bearer_TOKEN,
        severity=Severity.HIGH,
        category=PatternCategory.AUTH,
        description="Authorization header",
    ),
    # Database URLs
    Pattern(
        name="PostgreSQL URL",
        regex=re.compile(r"(?i)postgres(ql)?://[a-zA-Z0-9_\-:@/]+:[a-zA-Z0-9_@/]+@[a-zA-Z0-9_\-:@/]+"),
        secret_type=SecretType.DATABASE_URL,
        severity=Severity.HIGH,
        category=PatternCategory.DATABASE,
        description="PostgreSQL connection URL",
    ),
    Pattern(
        name="MySQL URL",
        regex=re.compile(r"(?i)mysql://[a-zA-Z0-9_\-:@/]+:[a-zA-Z0-9_@/]+@[a-zA-Z0-9_\-:@/]+"),
        secret_type=SecretType.DATABASE_URL,
        severity=Severity.HIGH,
        category=PatternCategory.DATABASE,
        description="MySQL connection URL",
    ),
    Pattern(
        name="MongoDB URL",
        regex=re.compile(r"(?i)mongodb(\+srv)?://[a-zA-Z0-9_\-:@/]+:[a-zA-Z0-9_@/]+@[a-zA-Z0-9_\-:@/]+"),
        secret_type=SecretType.DATABASE_URL,
        severity=Severity.HIGH,
        category=PatternCategory.DATABASE,
        description="MongoDB connection URL",
    ),
    Pattern(
        name="Redis URL",
        regex=re.compile(r"(?i)redis://[a-zA-Z0-9_\-:@/]+:[a-zA-Z0-9_@/]+@[a-zA-Z0-9_\-:@/]+"),
        secret_type=SecretType.DATABASE_URL,
        severity=Severity.HIGH,
        category=PatternCategory.DATABASE,
        description="Redis connection URL",
    ),
    # GitHub Tokens
    Pattern(
        name="GitHub Token",
        regex=re.compile(r"gh[pousr]_[A-Za-z0-9_]{36,}"),
        secret_type=SecretType.API_KEY,
        severity=Severity.HIGH,
        category=PatternCategory.CLOUD,
        description="GitHub Personal Access Token",
    ),
    # Slack Tokens
    Pattern(
        name="Slack Token",
        regex=re.compile(r"xox[baprs]-[0-9]{10,13}-[0-9]{10,13}[a-zA-Z0-9-]*"),
        secret_type=SecretType.API_KEY,
        severity=Severity.HIGH,
        category=PatternCategory.GENERAL,
        description="Slack API Token",
    ),
    # SendGrid API Key
    Pattern(
        name="SendGrid API Key",
        regex=re.compile(r"SG\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9_-]{43}"),
        secret_type=SecretType.API_KEY,
        severity=Severity.HIGH,
        category=PatternCategory.CLOUD,
        description="SendGrid API Key",
    ),
    # Twilio API Key
    Pattern(
        name="Twilio API Key",
        regex=re.compile(r"SK[a-zA-Z0-9]{32}"),
        secret_type=SecretType.API_KEY,
        severity=Severity.HIGH,
        category=PatternCategory.CLOUD,
        description="Twilio API Key",
    ),
    # Discord Token
    Pattern(
        name="Discord Token",
        regex=re.compile(r"[MN][A-Za-z\\d]{23,}\\.[A-Za-z\\d_-]{6}\\.[A-Za-z\\d_-]{27}"),
        secret_type=SecretType.API_KEY,
        severity=Severity.HIGH,
        category=PatternCategory.GENERAL,
        description="Discord Bot Token",
    ),
    # OpenAI API Key
    Pattern(
        name="OpenAI API Key",
        regex=re.compile(r"sk-[A-Za-z0-9]{48,}"),
        secret_type=SecretType.API_KEY,
        severity=Severity.HIGH,
        category=PatternCategory.CLOUD,
        description="OpenAI API Key",
    ),
]
