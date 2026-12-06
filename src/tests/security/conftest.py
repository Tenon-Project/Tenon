"""安全测试 conftest — 自动创建 fixtures。"""
import pytest


@pytest.fixture(scope="session")
def security_fixtures(django_db_setup, django_db_blocker):
    """session 级别安全测试 fixtures"""
    with django_db_blocker.unblock():
        from src.tests.security.fixtures import create_security_fixtures
        users, groups = create_security_fixtures()
        return users, groups
