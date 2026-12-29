"""会话撤销事件的宿主契约解析与插件消费安全测试。"""
from __future__ import annotations
from src.tests.plugin_modules import plugin_paths_for

from copy import deepcopy
from uuid import UUID

import pytest
from src.plugin_sdk.events import PluginEvent


EVENT_ID = "7bb3794a-9f57-48a0-95cc-3be89b70fb86"


def _payload():
    """构造合法的会话撤销事件载荷字典。

    Returns:
        含固定 schema、event_id、user_id、reason 与 occurred_at 的载荷。
    """
    return {
        "schema_version": 1,
        "event_id": EVENT_ID,
        "user_id": 42,
        "reason": "logout",
        "occurred_at": "2026-07-19T12:34:56Z",
    }


def _event(payload=None, *, source="system", name="identity.user_sessions_revoked"):
    """构造指定来源与名称的插件事件对象。

    Args:
        payload: 事件载荷，缺省时使用 _payload()。
        source: 来源插件标识。
        name: 事件名称。

    Returns:
        对应的 PluginEvent 实例。
    """
    return PluginEvent(name=name, data=payload or _payload(), source_plugin=source)


def test_session_revocation_event_parses_exact_host_contract():
    """校验会话撤销事件精确解析宿主契约字段。"""
    from backend.services.session_revocation import UserSessionsRevokedEvent

    parsed = UserSessionsRevokedEvent.parse(_event())
    assert parsed.event_id == EVENT_ID
    assert parsed.user_id == 42
    assert parsed.reason == "logout"
    assert parsed.occurred_at.isoformat() == "2026-07-19T12:34:56+00:00"


@pytest.mark.parametrize(
    "mutate",
    [
        lambda value: value.update(extra="unknown"),
        lambda value: value.pop("event_id"),
        lambda value: value.update(schema_version=True),
        lambda value: value.update(schema_version=2),
        lambda value: value.update(event_id=EVENT_ID.upper()),
        lambda value: value.update(event_id=UUID(EVENT_ID)),
        lambda value: value.update(user_id="42"),
        lambda value: value.update(user_id=True),
        lambda value: value.update(reason=42),
        lambda value: value.update(reason="bogus_reason"),
        lambda value: value.update(occurred_at=42),
        lambda value: value.update(occurred_at="2026-07-19T12:34:56.000000Z"),
        lambda value: value.update(occurred_at="2026-07-19T12:34:56+08:00"),
    ],
)
def test_session_revocation_event_rejects_unknown_missing_or_malformed_fields(mutate):
    """校验会话撤销事件拒绝未知、缺失或畸形的字段。"""
    from backend.services.session_revocation import UserSessionsRevokedEvent

    payload = deepcopy(_payload())
    mutate(payload)
    with pytest.raises(ValueError):
        UserSessionsRevokedEvent.parse(_event(payload))


def test_session_revocation_event_rejects_spoofed_source_and_wrong_name():
    """校验会话撤销事件拒绝伪造来源与错误事件名。"""
    from backend.services.session_revocation import UserSessionsRevokedEvent

    with pytest.raises(PermissionError, match="source"):
        UserSessionsRevokedEvent.parse(_event(source="untrusted-plugin"))
    with pytest.raises(ValueError, match="name"):
        UserSessionsRevokedEvent.parse(_event(name="user.logout"))


def test_plugin_consumer_revokes_all_assertions_and_propagates_failure(monkeypatch):
    """校验插件消费者撤销全部断言并向上传播失败。"""
    import backend
    from backend.services.session_revocation import UserSessionsRevokedEvent

    calls = []

    class Service:
        """伪 SSO 服务：记录撤销调用并返回固定数量。"""

        def revoke_user_sessions(self, user_id, *, event_id, reason, occurred_at):
            """记录撤销调用参数并返回 3。"""
            calls.append((user_id, event_id, reason, occurred_at))
            return 3

    plugin = backend.ScmGiteaPlugin()
    monkeypatch.setattr(plugin, "_sso_service", lambda: Service())
    assert plugin.handle_user_sessions_revoked(_event()) == {
        "event_id": EVENT_ID,
        "user_id": 42,
        "revoked_assertions": 3,
    }
    assert calls == [
        (
            42,
            EVENT_ID,
            "logout",
            UserSessionsRevokedEvent.parse(_event()).occurred_at,
        )
    ]

    class FailingService:
        """伪 SSO 服务：模拟数据库不可用。"""

        def revoke_user_sessions(self, user_id, *, event_id, reason, occurred_at):
            """抛出数据库不可用异常。"""
            raise RuntimeError("database unavailable")

    monkeypatch.setattr(plugin, "_sso_service", lambda: FailingService())
    with pytest.raises(RuntimeError, match="database unavailable"):
        plugin.handle_user_sessions_revoked(_event())


def test_sso_service_user_revocation_is_idempotent_and_rejects_coercion():
    """校验 SSO 服务的用户撤销幂等且拒绝类型强转。"""
    from backend.services.sso import GiteaSsoService

    calls = []

    class Store:
        """伪存储：记录撤销调用并按次数返回结果数。"""

        def apply_sso_revocation(self, *, user_id, event_id, reason, occurred_at):
            """记录调用，首次返回 2，之后返回 0。"""
            calls.append((user_id, event_id, reason, occurred_at))
            return 2 if len(calls) == 1 else 0

    service = GiteaSsoService(
        store=Store(),
        signing_secret=b"s" * 32,
        clock=lambda: 1234,
    )
    assert service.revoke_user_sessions(42, event_id=EVENT_ID) == 2
    assert service.revoke_user_sessions(42, event_id=EVENT_ID) == 0
    assert len(calls) == 2
    assert calls[0][0:3] == (42, EVENT_ID, "logout")
    assert calls[1][0:3] == (42, EVENT_ID, "logout")
    assert int(calls[0][3].timestamp()) == 1234
    with pytest.raises(ValueError, match="user_id"):
        service.revoke_user_sessions("42")
    with pytest.raises(ValueError, match="user_id"):
        service.revoke_user_sessions(True)


def test_manifest_declares_neutral_revocation_subscription_and_permission():
    """校验清单声明中性的撤销订阅与权限。"""
    import django
    from pathlib import Path

    import yaml

    django.setup()
    from src.apps.plugin.core.loader import PluginLoader
    from src.plugin_sdk.hook_registry import HookRegistry

    plugin_root = plugin_paths_for(__file__).root
    raw = yaml.safe_load((plugin_root / "plugin.yaml").read_text(encoding="utf-8"))
    permissions = {item["permission"] for item in raw["permissions"]}
    assert "event.subscribe" in permissions

    loader = PluginLoader()
    plugin_class = loader._find_plugin_class(
        "scm-gitea",
        str(plugin_root / "backend"),
        raw,
        sandbox_disabled=False,
        permissions=None,
    )
    definitions = plugin_class._hook_definitions
    effective = HookRegistry.merge_with_yaml(definitions, raw, "scm-gitea")
    events = effective.get("events") or []
    revocation = next(
        item for item in events if item["name"] == "identity.user_sessions_revoked"
    )
    assert callable(revocation["handler"])


@pytest.mark.django_db(transaction=True)
def test_durable_host_dispatch_reaches_plugin_consumer_end_to_end(monkeypatch):
    """校验持久化宿主派发端到端抵达插件消费者。"""
    import uuid
    from datetime import timedelta

    import backend
    from django.utils import timezone

    from src.apps.auth.models import UserSessionRevocationEvent
    from src.apps.auth.services.session_revocation_events import (
        dispatch_user_session_revocation,
    )
    from src.apps.plugin.core.event_bus import EventBus

    revoked = []

    class Service:
        """伪 SSO 服务：记录被撤销的用户。"""

        def revoke_user_sessions(self, user_id, *, event_id, reason, occurred_at):
            """记录用户并返回 2。"""
            revoked.append(user_id)
            return 2

    plugin = backend.ScmGiteaPlugin()
    monkeypatch.setattr(plugin, "_sso_service", lambda: Service())
    bus = EventBus()

    def handler(raw_event):
        """事件处理器：归一化事件后转发给插件消费者。"""
        normalized = PluginEvent(
            name=raw_event.name,
            data=raw_event.data,
            source_plugin=raw_event.source_plugin,
            timestamp=raw_event.timestamp,
        )
        return plugin.handle_user_sessions_revoked(normalized)

    bus.subscribe(
        "identity.user_sessions_revoked",
        "scm-gitea-durable-integration",
        handler,
    )
    now = timezone.now()
    record = UserSessionRevocationEvent.objects.create(
        event_id=uuid.uuid4(),
        user_id=88,
        reason="disable",
        idempotency_key=f"integration:{uuid.uuid4()}",
        occurred_at=now,
        next_attempt_at=now - timedelta(seconds=1),
    )
    try:
        assert dispatch_user_session_revocation(str(record.event_id))["status"] == "delivered"
    finally:
        bus.unsubscribe(
            "identity.user_sessions_revoked",
            "scm-gitea-durable-integration",
        )

    record.refresh_from_db()
    assert record.status == UserSessionRevocationEvent.STATUS_DELIVERED
    assert revoked == [88]
