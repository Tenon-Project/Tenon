"""安装状态不可判定时的失败关闭（fail-closed）安全测试。

覆盖：数据库不可达不得把已安装系统误报为未安装；安装文件不可读时不得
启用安装向导；公开安装端点一律返回 503 且不泄漏内部细节；安装进度 SSE
在状态不可判定或安装完成后拒绝提供流。
"""
from unittest.mock import Mock

from django.db import OperationalError, ProgrammingError
from django.test import RequestFactory
import pytest

from src.apps.install.api import install_api, install_state
from src.apps.install.api.config_manager import InstallConfig
from src.apps.setting.api.settings import getPageConfig


@pytest.fixture
def unavailable_database(monkeypatch):
    """模拟数据库不可达：Settings 查询抛 OperationalError。"""
    monkeypatch.setattr(install_state.Settings.objects, 'filter', Mock(side_effect=OperationalError('private database detail')))
    monkeypatch.setattr(install_state, 'read_config', lambda: InstallConfig(installed=False))
    monkeypatch.setattr(install_state.connection.introspection, 'table_names',
        lambda: [install_state.Settings._meta.db_table])


@pytest.fixture
def empty_schema_install(monkeypatch):
    """模拟空库首装：setting 表尚未迁移，任何 Settings 查询都抛 ProgrammingError。"""
    monkeypatch.setattr(
        install_state.Settings.objects,
        'filter',
        Mock(side_effect=ProgrammingError('relation "setting" does not exist')),
    )


def test_database_failure_does_not_report_an_installed_system_as_uninstalled(unavailable_database):
    """数据库故障不得把已安装系统误报为未安装。"""
    with pytest.raises(install_state.InstallationStateUnavailable, match='安装状态'):
        install_state.installation_status()


def test_known_installation_file_keeps_installation_closed(unavailable_database, monkeypatch):
    """安装文件可读且已安装时，即便库不可达仍判定为已安装。"""
    monkeypatch.setattr(install_state, 'read_config', lambda: InstallConfig(installed=True))
    assert install_state.installation_status() is True


def test_verified_missing_schema_allows_first_installation(unavailable_database, monkeypatch):
    """表清单可核实为空时才允许首装（状态为未安装）。"""
    monkeypatch.setattr(install_state.connection.introspection, 'table_names', lambda: [])
    assert install_state.installation_status() is False


def test_unreachable_schema_is_not_an_empty_schema(unavailable_database, monkeypatch):
    """表清单不可达时不得当作空库，必须判定为状态不可用。"""
    monkeypatch.setattr(install_state.connection.introspection, 'table_names', Mock(side_effect=OperationalError('private database detail')))
    with pytest.raises(install_state.InstallationStateUnavailable):
        install_state.installation_status()


def test_unreadable_installation_file_does_not_enable_setup(unavailable_database, monkeypatch):
    """安装文件不可读时不得放行首装，必须判定为状态不可用。"""
    monkeypatch.setattr(install_state, 'read_config', Mock(side_effect=ValueError('private configuration detail')))
    with pytest.raises(install_state.InstallationStateUnavailable):
        install_state.installation_status()


@pytest.mark.django_db
def test_unmigrated_schema_still_allows_the_first_installation_attempt(empty_schema_install):
    """空库首装必须能登记安装尝试，而不是因为 setting 表缺失直接 500。"""
    token = install_state.begin_installation_attempt()

    assert token
    assert len(token) == 32


@pytest.mark.parametrize('handler,method', [
    (install_api.status, 'get'), (install_api.initial_data, 'get'),
    (install_api.check_env, 'post'), (install_api.validate_admin, 'post'),
    (install_api.validate_basic_config, 'post'), (install_api.complete, 'post'),
    (getPageConfig, 'get'),
])
def test_public_installation_boundaries_fail_closed_without_credentials_or_writes(unavailable_database, monkeypatch, handler, method):
    """状态不可用时公开安装端点全部 503，且不泄漏细节、不签发票据。"""
    issue = Mock(side_effect=AssertionError('不可签发安装票据'))
    execute = Mock(side_effect=AssertionError('不可重新安装'))
    monkeypatch.setattr(install_api, 'issue_install_token', issue)
    monkeypatch.setattr(install_api, 'execute_installation', execute)
    request = RequestFactory().generic(method.upper(), '/')
    response = handler(request)
    assert response.status_code == 503
    assert response.data['status'] == 0 and response.data['code'] == 'INSTALL_STATE_UNAVAILABLE'
    assert not response.data.get('data')
    assert 'private' not in response.content.decode()
    issue.assert_not_called()
    execute.assert_not_called()


def test_install_progress_sse_fails_closed_when_state_unavailable(unavailable_database):
    """安装进度 SSE 属匿名可达面：安装状态不可判定时必须拒绝提供流，
    且不得泄漏内部错误细节。"""
    from src.apps.install.event_stream import InstallProgressStreamSSEView

    response = InstallProgressStreamSSEView.as_view()(RequestFactory().get('/api/install/stream/sse'))
    assert response.status_code == 403
    assert 'private' not in response.content.decode()


def test_install_progress_sse_refuses_stream_after_installation(monkeypatch):
    """安装完成后 SSE 流不再承载事件，直接拒绝以收紧匿名暴露面。"""
    from src.apps.install.event_stream import InstallProgressStreamSSEView

    monkeypatch.setattr('src.apps.install.event_stream.is_system_installed', lambda: True)
    response = InstallProgressStreamSSEView.as_view()(RequestFactory().get('/api/install/stream/sse'))
    assert response.status_code == 403
