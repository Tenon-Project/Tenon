"""仓库恢复不得绕过原始调用插件、项目与创建意图。"""
from __future__ import annotations

import pytest

from test_repository_control_plane import _control_plane, _payload, REPOSITORY_ID


@pytest.mark.parametrize('changed', ('owner_plugin_id', 'project_id', 'repository_name', 'default_branch'))
def test_incomplete_repository_retry_rejects_rebound_scope(monkeypatch: pytest.MonkeyPatch, changed: str) -> None:
    """已有未完成仓库的归属或意图变化时，不补建 Webhook。"""
    service, store, _, _, _, _ = _control_plane()
    service.create(_payload())
    store.repositories[REPOSITORY_ID][changed] = 'different-scope'
    calls = []

    def ensure(binding: dict[str, object]) -> dict[str, object]:
        """记录任何不应发生的恢复副作用。"""
        calls.append(binding)
        return binding

    monkeypatch.setattr(service._webhooks, 'ensure_webhook', ensure)
    with pytest.raises((PermissionError, ValueError)):
        service.create(_payload())
    assert not calls
