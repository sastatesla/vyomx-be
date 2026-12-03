from typing import Dict, List, Optional
from backend.security_tests.base import SecurityTest, TestMetadata


class SecurityTestRegistry:
    """Central registry of explicitly approved deterministic security tests."""

    def __init__(self):
        self._tests: Dict[str, SecurityTest] = {}

    def register(self, test: SecurityTest) -> None:
        self._tests[test.metadata.test_id] = test

    def get(self, test_id: str) -> Optional[SecurityTest]:
        return self._tests.get(test_id)

    def list_all(self) -> List[TestMetadata]:
        return [t.metadata for t in self._tests.values()]

    def is_registered(self, test_id: str) -> bool:
        return test_id in self._tests


registry = SecurityTestRegistry()

# Register core security test modules
from backend.security_tests.web.security_headers import SecurityHeadersTest
from backend.security_tests.web.xss import ReflectedXSSTest
from backend.security_tests.web.sqli import ErrorBasedSQLiTest
from backend.security_tests.api.idor import IDORBolaTest
from backend.security_tests.api.auth_bypass import AuthBypassTest
from backend.security_tests.api.cors import CorsMisconfigurationTest
from backend.security_tests.api.pii_leakage import UserPIIExposureTest
from backend.security_tests.api.rbac_matrix import RBACMatrixTest
from backend.security_tests.web.insecure_cookies import InsecureCookiesTest
from backend.security_tests.infra.exposed_files import ExposedFilesTest
from backend.security_tests.infra.devops_misconfig import DevOpsMisconfigurationTest
from backend.security_tests.infra.object_storage import ObjectStorageMisconfigTest
from backend.security_tests.infra.bundle_secrets import BundleSecretsTest
from backend.security_tests.infra.remote_access import RemoteAccessExposureTest
from backend.security_tests.infra.db_security import DatabaseSecurityTest
from backend.security_tests.api.chatbot_security import ChatbotSecurityTest
from backend.security_tests.api.nosql_injection import NoSQLInjectionTest
from backend.security_tests.api.media_security import MediaSecurityAndGuessingTest

registry.register(SecurityHeadersTest())
registry.register(ReflectedXSSTest())
registry.register(ErrorBasedSQLiTest())
registry.register(IDORBolaTest())
registry.register(AuthBypassTest())
registry.register(CorsMisconfigurationTest())
registry.register(UserPIIExposureTest())
registry.register(RBACMatrixTest())
registry.register(InsecureCookiesTest())
registry.register(ExposedFilesTest())
registry.register(DevOpsMisconfigurationTest())
registry.register(ObjectStorageMisconfigTest())
registry.register(BundleSecretsTest())
registry.register(RemoteAccessExposureTest())
registry.register(DatabaseSecurityTest())
registry.register(ChatbotSecurityTest())
registry.register(NoSQLInjectionTest())
registry.register(MediaSecurityAndGuessingTest())
