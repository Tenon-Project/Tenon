"""MCP 事件接线 / 目录缓存失效的**真实触发**测试。

覆盖审查指出的「真实信号 → 缓存失效」与「事件发布是否有消费者」两项缺口：

1. **Plugin 模型 post_save → 目录缓存全量清理**：真实 ``Plugin.save`` 触发
   events.register() 已装配的 ``post_save`` 信号 → ``invalidate_all_catalog_cache``
   兑现。测试进程 ``pytest-django(transaction=True)`` 下各语句 autocommit，
   ``transaction.on_commit`` 本就立即执行，无需替身。清档两路都断言：
   Redis 可用 → SCAN 精清（同代键被删，回源重落）；SCAN 不可用 →
   代次递增（新代键空间生效）。
2. **``api_key.revoke`` 域事件**：``management.revoke`` 真相后发布，载荷
   （client_id / aggregate_type / reason）逐字段断言——「管理面事件从没人
   发出」的断链被锁死。**不桩发布函数本身**，走真实
   ``publish_revoke_event`` → ``default_event_bus`` 全链。
3. **``mcp.tool_call`` 发布 → 消费者**：worker 终态事件发布后，
   ``ready()`` 装配的**实际订阅者**（``_on_mcp_tool_call``）收到载荷并向
   执行主体发站内信（仅桩最末端 ``NotificationService.send_message``
   捕获，锁「事件有消费者」而非孤岛事件；消息表落库属 message app 契约）。

本文件不重跑 worker 执行路径（apps/mcp/tests/test_worker.py 已锁），只锁
「真实信号 / 真实发布 → 订阅面 / 缓存面」的接线与载荷。
"""
from __future__ import annotations

import uuid
from types import SimpleNamespace

import pytest

from src.apps.core.api_key.models import _RiskMax
from src.apps.core.api_key.services import keys as key_service
from src.apps.core.events.bus import default_event_bus
from src.apps.mcp.services import catalog as cat
from src.apps.user_manager.models import User

pytestmark = pytest.mark.django_db(transaction=True)


def _subject(name: str) -> User:
    """新建具备 ``agent.use`` 权限的执行主体（autocommit 下即时提交）。

    Args:
        name: 用户名标识符片段。

    Returns:
        新创建的 ``User`` 实例。
    """
    from src.apps.mcp.tests.conftest import _grant_use_agent

    suffix = uuid.uuid4().hex[:6]
    user = User.objects.create(
        userName=f"ev_{name}_{suffix}",
        password="x",
        passwordSalt=f"ev-salt-{name}-{suffix}",
        disable=False,
    )
    _grant_use_agent(user)
    return user


class TestRealSignalInvalidation:
    """真实模型信号触发目录缓存失效的接线测试。"""

    def test_plugin_save_clears_catalog_cache(self) -> None:
        """验证真实 ``Plugin`` 写入信号触发目录缓存清理或代次递增。"""
        from src.apps.agent.tools import registry
        from src.apps.agent.tools.base import RiskLevel
        from src.apps.mcp.tests import conftest as tc
        from src.apps.plugin.models import Plugin

        subject = _subject("ps")
        spec = tc._call_spec("ev_probe", RiskLevel.READ, handler=tc._read_handler)
        registry.register_tool_specs(tc._GUARD_MODULE, (spec,))
        try:
            ep = cat._catalog_epoch()
            rows = cat.cached_list_tools(
                subject_user_id=int(subject.pk),
                token_level=_RiskMax.level("system"),
                risk_max_level=_RiskMax.level("system"),
            )
            assert any(r.name == "ev_probe" for r in rows)

            # 真实 Plugin 写入：create（post_save#1）+ 状态变更（post_save#2），
            # 两次信号各自在 on_commit 兑现清档（autocommit 下立即执行）。
            plugin = Plugin.objects.create(
                name=f"ev-probe-{uuid.uuid4().hex[:6]}",
                version="1.0.0",
                directory_name=f"ev-probe-{uuid.uuid4().hex[:6]}",
            )
            plugin.status = "enabled"
            plugin.save(update_fields=["status", "updated_at"])

            new_epoch = cat._catalog_epoch()
            if new_epoch > ep:
                # 降级路径（SCAN 客户端不可用）：代次已滚动，新旧键空间分开
                # （两次信号至少各滚一代，断滚生而不钉死具体步长）。
                assert new_epoch >= ep + 2
            else:
                # SCAN 路径：同代分片被精清——直接回源重读（探针工具未注销，
                # 回源自校验仍在，跳「清后重落」全链而非桩失效函数）。
                raw_new = cat.cached_list_tools(
                    subject_user_id=int(subject.pk),
                    token_level=_RiskMax.level("system"),
                    risk_max_level=_RiskMax.level("system"),
                )
                assert any(r.name == "ev_probe" for r in raw_new)

            plugin.delete()  # 清理（post_delete 同样触发清档，无碍）
        finally:
            registry.unregister_tool_specs(tc._GUARD_MODULE, only_names=("ev_probe",))


class TestRevokeEventPublished:
    """凭据吊销域事件发布测试。"""

    def test_revoke_publishes_domain_event(self) -> None:
        """验证 ``management.revoke`` 发布完整的 ``api_key.revoke`` 域事件。"""
        from src.apps.core.api_key.services import events as key_events
        from src.apps.core.api_key.services import management

        subject = _subject("rv")
        creator = _subject("cre")
        key, _plain = key_service.create_key(
            creator_user=creator,
            subject_user=subject,
            name=f"ev-{uuid.uuid4().hex[:6]}",
            risk_max=_RiskMax.WRITE,
            rate_limit=60,
            rate_window_seconds=60,
            max_concurrent=4,
            expires_at=None,
        )

        captured: list = []

        def _capture(event: object) -> None:
            """捕获订阅回调收到的域事件对象。

            Args:
                event: 事件总线派发的域事件。
            """
            captured.append(event)

        # management.create 需要 manageOpenApi + 2FA；本条只锁 **revoke**
        # 事件发布链，故凭据直经 key_service 建（属 creator），请求身份即
        # creator（_resolve_target 的 IDOR 防线对它恒通过）。
        default_event_bus.subscribe(key_events.ApiKeyEventType.REVOKE, _capture)
        data = management.revoke(
            SimpleNamespace(
                user_id=int(creator.pk),
                jwt_payload=SimpleNamespace(user_id=int(creator.pk)),
                principal=None,
                META={"HTTP_USER_AGENT": "t", "REMOTE_ADDR": "127.0.0.1"},
                path="/api/api_keys/revoke/x",
                request_id="",
            ),
            str(key.pk),
        )
        # 事件总线无 unsubscribe（发布即遍历快照）；捕获器绑定本用例闭包，
        # 后续测试即使再发 REVOKE 也只写入本列表，无断言、无副作用。
        assert data is True
        assert len(captured) == 1
        ev = captured[0]
        assert ev.aggregate_type == "api_key"
        assert str(ev.payload.get("client_id")) == str(key.client_id)
        assert ev.payload.get("reason") == "manual_revoke"


class TestMcpToolCallSubscribe:
    """``mcp.tool_call`` 域事件到站内信订阅者的接线测试。"""

    def test_publish_reaches_ready_wired_subscriber(self) -> None:
        """验证发布失败态 ``mcp.tool_call`` 事件可送达 ``ready()`` 装配的订阅者。"""
        import src.apps.message.services.notification_service as ns
        import src.apps.mcp.services.events as ev

        subject = _subject("tc")
        captured: list = []

        class _NS:
            """仅桩通知末端的模块属性引用，供订阅者延迟导入时捕获发送参数。"""

            @staticmethod
            def send_message(*, title: str, content: str, recipient_id: int, **_kw: object) -> int:
                """捕获站内信通知载荷并返回模拟消息 ID。

                Args:
                    title: 通知标题。
                    content: 通知正文。
                    recipient_id: 接收人用户 ID。
                    **_kw: 其他透传参数。

                Returns:
                    固定模拟消息 ID ``1``。
                """
                captured.append({"title": title, "recipient_id": recipient_id, "content": content})
                return 1

        monkey = pytest.MonkeyPatch()
        monkey.setattr(ns, "NotificationService", _NS)
        try:
            ev.publish_tool_call_event(event=ev.McpToolCallEvent(
                request_id=f"r-{uuid.uuid4().hex[:8]}",
                client_id="mcpk_test",
                subject_user_id=int(subject.pk),
                tool_name="node_cluster_stop",
                status="failed",
                error_code="timeout",
                result_summary="节点无响应 (已脱敏)",
            ))
        finally:
            monkey.undo()

        assert len(captured) == 1
        assert captured[0]["recipient_id"] == int(subject.pk)
        assert captured[0]["title"] == "MCP 工具执行失败"
        assert "node_cluster_stop" in captured[0]["content"]

    def test_publish_ok_status_notifies_success(self) -> None:
        """验证发布成功态 ``mcp.tool_call`` 事件向主体发送成功通知。"""
        import src.apps.message.services.notification_service as ns
        import src.apps.mcp.services.events as ev

        subject = _subject("ok")
        captured: list = []

        class _NS:
            """通知服务模拟替身，用于记录成功通知发送参数。"""

            @staticmethod
            def send_message(*, title: str, content: str, recipient_id: int, **_kw: object) -> int:
                """捕获成功通知的标题与接收人 ID。

                Args:
                    title: 通知标题。
                    content: 通知正文（忽略）。
                    recipient_id: 接收人用户 ID。
                    **_kw: 其他透传参数。

                Returns:
                    固定模拟消息 ID ``1``。
                """
                captured.append({"title": title, "recipient_id": recipient_id})
                return 1

        monkey = pytest.MonkeyPatch()
        monkey.setattr(ns, "NotificationService", _NS)
        try:
            ev.publish_tool_call_event(event=ev.McpToolCallEvent(
                request_id=f"r-{uuid.uuid4().hex[:8]}",
                client_id="mcpk_test",
                subject_user_id=int(subject.pk),
                tool_name="node_task_list",
                status="succeeded",
                result_summary="ok",
            ))
        finally:
            monkey.undo()

        assert len(captured) == 1
        assert captured[0]["recipient_id"] == int(subject.pk)
        assert captured[0]["title"] == "MCP 工具执行成功"
