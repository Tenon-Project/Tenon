from unittest.mock import Mock, call

import pytest
from django.core.management.base import CommandError

from src.apps.command_tool.management.commands import prepare_panel
from src.apps.install.services import system_sync


@pytest.mark.parametrize('local', [True, False])
@pytest.mark.parametrize('locked', [True, False])
def test_panel_startup_order(monkeypatch, local, locked):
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
    def run(name, **kwargs):
        if name == fail_at:
            raise CommandError(name)

    sync = Mock()
    monkeypatch.setattr(prepare_panel, 'call_command', run)
    monkeypatch.setattr(system_sync, 'sync_system_state_with_outcome', sync)
    with pytest.raises(CommandError, match=fail_at):
        prepare_panel.Command().handle()
    sync.assert_not_called()
