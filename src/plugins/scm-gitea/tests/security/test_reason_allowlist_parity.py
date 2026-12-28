"""宿主 identity.user_sessions_revoked 与插件 reason 白名单的一致性护栏。

P1-13 扩展宿主 reason 集时，唯一订阅插件 scm-gitea 的 ALLOWED_REASONS
未同步，导致新 reason 的事件经 publish_sync_strict 必然抛错、事实永久
pending（Tier4 审查 P0-2）。本测试把「两侧白名单必须一致」固化为护栏：
宿主 contracts 是唯一权威源，插件白名单必须恰好覆盖它。
"""
from __future__ import annotations

import pytest

from backend.services.session_revocation import (
    ALLOWED_REASONS,
    UserSessionsRevokedEvent,
)


def _host_reasons() -> frozenset:
    """读取宿主侧权威 reason 集（apps.core.contracts.identity_events）。"""
    from src.apps.core.contracts.identity_events import (
        USER_SESSION_REVOCATION_REASONS,
    )

    return USER_SESSION_REVOCATION_REASONS


def _make_event(reason: str):
    """构造指定 reason 的 identity.user_sessions_revoked 插件事件。

    Args:
        reason: 待注入事件的撤销原因。

    Returns:
        携带固定 schema 与 user_id 的 PluginEvent 实例。
    """
    from datetime import datetime, timezone

    from src.plugin_sdk.events import PluginEvent

    return PluginEvent(
        name="identity.user_sessions_revoked",
        source_plugin="system",
        data={
            "schema_version": 1,
            "event_id": "0f14d0ab-9605-4a62-a9e4-0e5c3f4a1d21",
            "user_id": 42,
            "reason": reason,
            "occurred_at": "2026-11-17T00:00:00Z",
        },
    )


def test_plugin_allowlist_matches_host_contract():
    """插件 ALLOWED_REASONS 必须与宿主 reason 集完全一致。"""
    assert ALLOWED_REASONS == _host_reasons(), (
        "scm-gitea 的 reason 白名单与宿主 identity_events 契约漂移："
        f"插件={sorted(ALLOWED_REASONS)} 宿主={sorted(_host_reasons())}"
    )


@pytest.mark.parametrize("reason", sorted(_host_reasons()))
def test_each_host_reason_parses_end_to_end(reason):
    """宿主声明的每个 reason 都能被插件订阅侧真实解析（端到端投递前提）。"""
    parsed = UserSessionsRevokedEvent.parse(_make_event(reason))
    assert parsed.reason == reason
    assert parsed.user_id == 42


def test_unknown_reason_still_rejected():
    """白名单之外的 reason 依旧拒绝（fail-closed 不放宽）。"""
    from src.plugin_sdk.events import PluginEvent

    event = PluginEvent(
        name="identity.user_sessions_revoked",
        source_plugin="system",
        data={
            "schema_version": 1,
            "event_id": "0f14d0ab-9605-4a62-a9e4-0e5c3f4a1d21",
            "user_id": 42,
            "reason": "bogus_reason",
            "occurred_at": "2026-11-17T00:00:00+00:00",
        },
    )
    with pytest.raises(ValueError):
        UserSessionsRevokedEvent.parse(event)
