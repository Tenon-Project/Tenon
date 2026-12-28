"""插件 Guard SDK 命名空间测试。"""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from src.plugin_sdk import guard


def _invocation(monkeypatch: pytest.MonkeyPatch, plugin_id: str = "demo") -> None:
    """固定当前插件调用身份。"""
    monkeypatch.setattr(
        guard,
        "_invocation",
        lambda: SimpleNamespace(target_plugin_id=plugin_id),
    )


def test_short_kind_is_namespaced(monkeypatch: pytest.MonkeyPatch) -> None:
    """短名自动补全为当前插件命名空间。"""
    _invocation(monkeypatch)
    assert guard._plugin_kind("power_control") == "plugin:demo/power_control"


def test_foreign_or_nested_kind_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    """跨插件命名空间与带斜杠短名都拒绝。"""
    _invocation(monkeypatch)
    with pytest.raises(guard.NotOwnedKind):
        guard._plugin_kind("plugin:other/power_control")
    with pytest.raises(guard.NotOwnedKind):
        guard._plugin_kind("nested/power_control")


def test_scope_is_built_when_parent_present() -> None:
    """范围输入被转换为 Guard ScopeRef。"""
    scope = guard._scope({"kind": "group", "id": "9", "parent": {"kind": "system", "id": "root"}})
    assert scope is not None
    assert scope.kind == "group"
    assert scope.id == "9"
    assert scope.parent is not None
    assert scope.parent.kind == "system"


def test_registered_handlers_are_isolated_by_plugin(monkeypatch: pytest.MonkeyPatch) -> None:
    """同名 kind 在不同插件下互不覆盖。"""
    from src.apps.plugin.core.sandbox import enter_plugin_context, exit_plugin_context

    for plugin_id in ("alpha", "beta"):
        token = enter_plugin_context(plugin_id, [], "/tmp", True)
        try:
            @guard.summary("power_control")
            def summarize(payload, _plugin=plugin_id):
                """摘要处理器替身：返回所属插件 ID。"""
                return _plugin

            @guard.scope_reviewers("site")
            def reviewers(scope, _plugin=plugin_id):
                """审批人解析器替身：返回固定审批人集合。"""
                return {1}
        finally:
            exit_plugin_context(token)
    try:
        alpha = guard.registered_handlers("alpha")
        beta = guard.registered_handlers("beta")
        assert alpha["power_control"]["summary"]({}) == "alpha"
        assert beta["power_control"]["summary"]({}) == "beta"
        assert guard.registered_extensions("alpha")["scope_reviewers"]["site"]({}) == {1}
        assert guard.registered_extensions("beta")["scope_reviewers"]["site"]({}) == {1}
    finally:
        guard.clear_registered_handlers("alpha")
        guard.clear_registered_handlers("beta")


def test_event_handler_registration_requires_plugin_identity() -> None:
    """无法确定插件身份时注册失败关闭。"""
    with pytest.raises(guard.GuardError):
        @guard.on_event("guard.decided")
        def handler(event):
            """事件处理器替身：原样回传事件。"""
            return event

