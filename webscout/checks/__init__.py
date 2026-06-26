"""Check registry.

Every check is listed here once. The scanner just iterates ALL_CHECKS, so adding
a new capability means writing one class and adding one line below.
"""

from .base import BaseCheck, Finding, Severity
from .headers import SecurityHeadersCheck
from .cookies import CookieFlagsCheck
from .tls import TransportSecurityCheck
from .info_disclosure import InfoDisclosureCheck
from .http_methods import HttpMethodsCheck
from .sensitive_files import SensitiveFilesCheck
from .reflection import ReflectionCheck

ALL_CHECKS = [
    TransportSecurityCheck,
    SecurityHeadersCheck,
    CookieFlagsCheck,
    InfoDisclosureCheck,
    HttpMethodsCheck,
    SensitiveFilesCheck,
    ReflectionCheck,
]

__all__ = ["BaseCheck", "Finding", "Severity", "ALL_CHECKS"]
