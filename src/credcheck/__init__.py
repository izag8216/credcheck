"""Credcheck - Local secret scanner for detecting leaked credentials."""

__version__ = "0.1.0"
__author__ = "izag8216"
__license__ = "MIT"

from .core import Credcheck, SecretType, Severity
from .patterns import PATTERNS

__all__ = ["Credcheck", "SecretType", "Severity", "PATTERNS", "__version__"]
