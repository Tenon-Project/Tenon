"""面板启动前置准备命令的单元测试。"""

from unittest.mock import Mock, call

import pytest
from django.core.management.base import CommandError

from src.apps.command_tool.management.commands import prepare_panel
from src.apps.install.services import system_sync


@pytest.mark.parametrize('local', [True, False])
@pytest.mark.parametrize('locked', [True, False])
def test_panel_startup_order(monkeypatch, local, locked):
    """验证面板启动依次执行环境检查、迁移与系统状态同步，并正确处理调度器锁。"""
    steps = Mock()
    monkeypatch.setenv('RUNTIME_PANEL_LOCAL_BOOTSTRAP', str(local).lower())
    monkeypatch.setattr(prepare_panel, 'call_command', steps.command)
    monkeypatch.setattr(system_sync, 'sync_system_state_with_outcome', steps.sync)
    steps.sync.return_value.result = None if locked else object()
    if locked:
        with pytest.raises(SystemExit) as exc:
            prepare_panel.Command().handle()
        assert exc.value.code == 75
    else:
        prepare_panel.Command().handle()
    expected = [
        call.command('check_environment'),
        call.command('migrate', interactive=False, skip_checks=False),
        call.sync(),
    ]
    if local:
        expected.append(call.command('sync_panel_local_runtime', skip_checks=False))
    assert steps.mock_calls == expected


@pytest.mark.parametrize('fail_at', ['check_environment', 'migrate'])
def test_panel_startup_aborts_before_sync(monkeypatch, fail_at):
    """验证环境检查或迁移失败时立即中止，不再执行系统状态同步。"""
    def run(name, **kwargs):
        """按参数指定的步骤名抛出 CommandError，模拟该步骤失败。"""
        if name == fail_at:
            raise CommandError(name)

    sync = Mock()
    monkeypatch.setattr(prepare_panel, 'call_command', run)
    monkeypatch.setattr(system_sync, 'sync_system_state_with_outcome', sync)
    with pytest.raises(CommandError, match=fail_at):
        prepare_panel.Command().handle()
    sync.assert_not_called()
