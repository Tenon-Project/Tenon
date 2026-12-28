"""插件动态 WS 连接存续期的宿主鉴权重查（R05 / F03）。

连接建立时通过一次鉴权不足以约束长期连接：权限被撤销、授权时间窗到期、
账号被禁用都是 connect 之后才发生的事实。宿主必须在已建连会话内继续按
节流重查，入站帧与出站推送任一路径失效都要立即以 4003 收口，且不再把
撤销后的数据回传/推送出去。

用例走真实 ``DynamicWSRouter`` ASGI 包装 + 真实 ORM 鉴权链（撤销 = 删组成员
关系 / 禁用账号），并用 ``transaction=True`` 让线程池连接看得到已提交行。
"""
from __future__ import annotations

import asyncio
import uuid

import pytest
from asgiref.sync import sync_to_async

from src.apps.core.authz.resource import invalidate_resource_authz_cache
from src.apps.node_manager.models import Node
from src.apps.permission_manager.models import UserGroupMembership
from src.apps.permission_manager.services import PermissionSeedService
from src.apps.plugin.core.dynamic_ws_router import DynamicWSRouter
from src.apps.user_manager.models import User
from src.plugin_sdk.testing import FakeHost

pytestmark = pytest.mark.django_db(transaction=True)

_PLUGIN_ID = "sample-plugin"


class _BoundPlugin:
    """宿主注册表替身：只提供 WS 包装需要的 plugin_id 与 SDK context。"""

    plugin_id = _PLUGIN_ID

    def __init__(self, context) -> None:
        """保存 SDK 上下文。"""
        self._context = context

    def _bound_sdk_context(self):
        """返回绑定了最终用户的 SDK 上下文。"""
        return self._context


class _EchoConsumer:
    """回显 Consumer：每收到一帧就回推同内容（入站路径探针）。"""

    @classmethod
    def as_asgi(cls):
        """构造回显 ASGI 应用：收帧即回推同内容。"""
        async def application(scope, receive, send):
            """ASGI 入口：accept 后循环回显入站帧。"""
            await send({"type": "websocket.accept"})
            while True:
                message = await receive()
                if str(message.get("type")) == "websocket.disconnect":
                    return
                await send({"type": "websocket.send", "text": str(message.get("text") or "")})

        return application


def _push_consumer(gate: asyncio.Event):
    """构造"主动推送"Consumer：``gate`` 放行后才推第二条。"""

    class _PushConsumer:
        """主动推送 Consumer 替身。"""

        @classmethod
        def as_asgi(cls):
            """构造先推一帧、门放行后再推一帧的 ASGI 应用。"""
            async def application(scope, receive, send):
                """ASGI 入口：推两帧，中间等待 gate 放行。"""
                await send({"type": "websocket.accept"})
                await send({"type": "websocket.send", "text": "push-1"})
                await gate.wait()
                await send({"type": "websocket.send", "text": "push-2"})
                await receive()

            return application

    return _PushConsumer


def _user() -> User:
    """建一个默认带超管组的真用户（移除成员关系 / 禁用账号即视为撤销）。"""
    PermissionSeedService().sync_tables(apply_default_groups=True)
    user = User.objects.create(
        userName=f"wsrev_{uuid.uuid4().hex[:8]}",
        password="x",
        passwordSalt=f"wsrev-{uuid.uuid4().hex[:8]}",
        disable=False,
    )
    PermissionSeedService().assign_user_group(user, "super_admin")
    from src.apps.auth.service import invalidate_all

    invalidate_all()
    invalidate_resource_authz_cache(immediate=True)
    return user


def _node() -> Node:
    """建一个节点（资源作用域鉴权需要真实 Node 行）。

    创建者故意不是被测用户：节点创建者自带 ``node_admin`` 资源角色，
    会让“撤销权限”永远不生效，掩盖重查逻辑。
    """
    owner = User.objects.create(
        userName=f"wsowner_{uuid.uuid4().hex[:8]}",
        password="x",
        passwordSalt=f"wsowner-{uuid.uuid4().hex[:8]}",
        disable=False,
    )
    return Node.objects.create(
        uuid=uuid.uuid4(),
        name=f"ws-node-{uuid.uuid4().hex[:8]}",
        token_hash=f"hash_{uuid.uuid4().hex[:10]}",
        token_salt=f"salt_{uuid.uuid4().hex[:10]}",
        creator=owner,
    )


def _revoke(user: User) -> None:
    """撤销全部权限（删组成员关系）并立即失效权限与资源鉴权缓存。"""
    from src.apps.auth.service import invalidate_all

    UserGroupMembership.objects.filter(user=user).delete()
    invalidate_all()
    invalidate_resource_authz_cache(immediate=True)


def _disable(user: User) -> None:
    """禁用账号（connect 之后发生的身份失效）并失效鉴权缓存。"""
    from src.apps.auth.service import invalidate_all

    User.objects.filter(pk=user.pk).update(disable=True)
    invalidate_all()
    invalidate_resource_authz_cache(immediate=True)


def _router(*, interval: float = 0.0) -> DynamicWSRouter:
    """构造逐帧重查的路由器（测试把节流间隔压到 0）。"""
    router = DynamicWSRouter([])
    router.authz_recheck_interval_seconds = interval
    return router


def _scope(user_id: int, node_uuid: str) -> dict:
    """构造插件 WS ASGI scope（身份来自宿主 JWT 中间件 + 资源路径参数）。"""
    return {
        "type": "websocket",
        "path": f"/api/plugins/{_PLUGIN_ID}/ws/live",
        "user_id": int(user_id),
        "is_node": False,
        "query_string": b"",
        "url_route": {"kwargs": {"node_uuid": node_uuid}},
    }


def _bind_plugin(monkeypatch, user: User):
    """把插件注册表解析替换为绑定该用户身份的宿主替身。"""
    plugin = _BoundPlugin(
        FakeHost(plugin_id=_PLUGIN_ID).with_user(user.pk, user.userName).context()
    )
    monkeypatch.setattr(
        "src.apps.plugin.core.registry.PluginRegistry.get_plugin",
        lambda _registry, plugin_id: plugin if plugin_id == _PLUGIN_ID else None,
    )
    return plugin


async def _wait_for(predicate, *, timeout: float = 10.0) -> None:
    """轮询等待条件成立（ASGI 应用在独立任务里跑，无同步信号）。"""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while loop.time() < deadline:
        if predicate():
            return
        await asyncio.sleep(0.01)
    raise AssertionError("等待条件超时")


async def _drive(application, scope: dict, script) -> list[dict]:
    """驱动 ASGI 应用：入站走队列，出站收进列表。"""
    inbound: asyncio.Queue = asyncio.Queue()
    outbound: list[dict] = []

    async def receive():
        """从入站队列取一帧。"""
        return await inbound.get()

    async def send(message):
        """把出站帧收进列表。"""
        outbound.append(dict(message))

    task = asyncio.create_task(application(scope, receive, send))
    try:
        await script(inbound, outbound, task)
    finally:
        if not task.done():
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass
    return outbound


def _texts(outbound: list[dict]) -> list[str]:
    """取出出站业务帧文本（排除 accept / close）。"""
    return [str(m.get("text") or "") for m in outbound if m["type"] == "websocket.send"]


def test_inbound_frame_after_revocation_closes_with_4003(monkeypatch):
    """已建连后撤销权限：下一入站帧不得被执行，连接以 4003 关闭。"""
    user = _user()
    node = _node()
    _bind_plugin(monkeypatch, user)
    application = _router()._bound_plugin_consumer_asgi(
        _PLUGIN_ID,
        _EchoConsumer,
        route_info={"required_permission": "node.view", "resource_scope": "node"},
    )

    async def script(inbound, outbound, task):
        """驱动脚本：收发帧后撤销权限，再发一帧等待连接关闭。"""
        await _wait_for(lambda: any(m["type"] == "websocket.accept" for m in outbound))
        await inbound.put({"type": "websocket.receive", "text": "before"})
        await _wait_for(lambda: "before" in _texts(outbound))
        await sync_to_async(_revoke)(user)
        await inbound.put({"type": "websocket.receive", "text": "after"})
        await asyncio.wait_for(task, timeout=10)

    outbound = asyncio.run(_drive(application, _scope(user.pk, str(node.uuid)), script))
    assert outbound[0]["type"] == "websocket.accept"
    assert outbound[-1] == {"type": "websocket.close", "code": 4003}
    assert _texts(outbound) == ["before"]


def test_inbound_frame_after_account_disable_closes_with_4003(monkeypatch):
    """已建连后账号被禁用：重查按当前事实判定，下一帧即被拒绝。"""
    user = _user()
    node = _node()
    _bind_plugin(monkeypatch, user)
    application = _router()._bound_plugin_consumer_asgi(
        _PLUGIN_ID,
        _EchoConsumer,
        route_info={"required_permission": "node.view", "resource_scope": "node"},
    )

    async def script(inbound, outbound, task):
        """驱动脚本：建连后禁用账号，再发一帧等待连接关闭。"""
        await _wait_for(lambda: any(m["type"] == "websocket.accept" for m in outbound))
        await sync_to_async(_disable)(user)
        await inbound.put({"type": "websocket.receive", "text": "after-disable"})
        await asyncio.wait_for(task, timeout=10)

    outbound = asyncio.run(_drive(application, _scope(user.pk, str(node.uuid)), script))
    assert outbound[-1] == {"type": "websocket.close", "code": 4003}
    assert _texts(outbound) == []


def test_outbound_push_after_revocation_is_dropped_and_closed(monkeypatch):
    """已建连后撤销权限：后续主动推送不得泄露，连接以 4003 关闭。"""
    user = _user()
    node = _node()
    _bind_plugin(monkeypatch, user)
    gate = asyncio.Event()
    application = _router()._bound_plugin_consumer_asgi(
        _PLUGIN_ID,
        _push_consumer(gate),
        route_info={"required_permission": "node.view", "resource_scope": "node"},
    )

    async def script(inbound, outbound, task):
        """驱动脚本：首帧推送后撤销权限并放行 gate，等待连接关闭。"""
        await _wait_for(lambda: "push-1" in _texts(outbound))
        await sync_to_async(_revoke)(user)
        gate.set()
        await asyncio.wait_for(task, timeout=10)

    outbound = asyncio.run(_drive(application, _scope(user.pk, str(node.uuid)), script))
    assert _texts(outbound) == ["push-1"]
    assert outbound[-1] == {"type": "websocket.close", "code": 4003}


def test_push_still_delivered_while_authorization_holds(monkeypatch):
    """鉴权仍成立时推送不受重查影响（防止重查把正常连接误杀）。"""
    user = _user()
    node = _node()
    _bind_plugin(monkeypatch, user)
    gate = asyncio.Event()
    application = _router()._bound_plugin_consumer_asgi(
        _PLUGIN_ID,
        _push_consumer(gate),
        route_info={"required_permission": "node.view", "resource_scope": "node"},
    )

    async def script(inbound, outbound, task):
        """驱动脚本：鉴权持续成立时两帧推送都应送达，最后正常断开。"""
        await _wait_for(lambda: "push-1" in _texts(outbound))
        gate.set()
        await _wait_for(lambda: "push-2" in _texts(outbound))
        await inbound.put({"type": "websocket.disconnect", "code": 1000})
        await asyncio.wait_for(task, timeout=10)

    outbound = asyncio.run(_drive(application, _scope(user.pk, str(node.uuid)), script))
    assert _texts(outbound) == ["push-1", "push-2"]
    assert not any(m["type"] == "websocket.close" for m in outbound)


def test_throttled_recheck_does_not_hit_database_every_frame(monkeypatch):
    """节流生效：间隔内连续多帧不重复查询鉴权（长连接不被逐帧查询拖垮）。"""
    from src.apps.core.authz.resource.service import ResourceAuthzService

    user = _user()
    node = _node()
    _bind_plugin(monkeypatch, user)
    calls = {"count": 0}
    original_can_node = ResourceAuthzService.can_node

    def _counting_can_node(self, actor, node_uuid, permission_code):
        """计数版 can_node：记录调用次数后委托原实现。"""
        calls["count"] += 1
        return original_can_node(self, actor, node_uuid, permission_code)

    monkeypatch.setattr(ResourceAuthzService, "can_node", _counting_can_node)
    application = _router(interval=60.0)._bound_plugin_consumer_asgi(
        _PLUGIN_ID,
        _EchoConsumer,
        route_info={"required_permission": "node.view", "resource_scope": "node"},
    )

    async def script(inbound, outbound, task):
        """驱动脚本：节流间隔内连发三帧，鉴权查询次数不得增加。"""
        await _wait_for(lambda: any(m["type"] == "websocket.accept" for m in outbound))
        connect_checks = calls["count"]
        await sync_to_async(_revoke)(user)
        for index in range(3):
            await inbound.put({"type": "websocket.receive", "text": f"f{index}"})
        await _wait_for(lambda: all(f"f{index}" in _texts(outbound) for index in range(3)))
        assert calls["count"] == connect_checks
        await inbound.put({"type": "websocket.disconnect", "code": 1000})
        await asyncio.wait_for(task, timeout=10)

    outbound = asyncio.run(_drive(application, _scope(user.pk, str(node.uuid)), script))
    assert _texts(outbound) == ["f0", "f1", "f2"]
    assert not any(m["type"] == "websocket.close" for m in outbound)


def test_connect_time_denial_still_closes_before_consumer(monkeypatch):
    """连上之前就无权限时仍在 Consumer 之前 4003（既有关闭语义不回退）。"""
    PermissionSeedService().sync_tables(apply_default_groups=True)
    user = User.objects.create(
        userName=f"wsrev_{uuid.uuid4().hex[:8]}",
        password="x",
        passwordSalt=f"wsrev-{uuid.uuid4().hex[:8]}",
        disable=False,
    )
    node = _node()
    _bind_plugin(monkeypatch, user)
    application = _router()._bound_plugin_consumer_asgi(
        _PLUGIN_ID,
        _EchoConsumer,
        route_info={"required_permission": "node.view", "resource_scope": "node"},
    )

    async def script(inbound, outbound, task):
        """驱动脚本：直接等待应用结束（建连前即被拒绝）。"""
        await asyncio.wait_for(task, timeout=10)

    outbound = asyncio.run(_drive(application, _scope(user.pk, str(node.uuid)), script))
    assert outbound == [{"type": "websocket.close", "code": 4003}]


__all__ = [
    "test_connect_time_denial_still_closes_before_consumer",
    "test_inbound_frame_after_account_disable_closes_with_4003",
    "test_inbound_frame_after_revocation_closes_with_4003",
    "test_manifest_route_keeps_declared_resource_scope",
    "test_manifest_route_rejects_unknown_resource_scope",
    "test_outbound_push_after_revocation_is_dropped_and_closed",
    "test_push_still_delivered_while_authorization_holds",
    "test_register_route_rejects_unknown_resource_scope",
    "test_throttled_recheck_does_not_hit_database_every_frame",
]


def test_manifest_route_keeps_declared_resource_scope():
    """manifest 声明的资源作用域必须留给宿主重查，不能在归一化时丢失。"""
    from src.apps.plugin.core.loader import PluginLoader

    manifest = {
        "websocket_routes": [
            {
                "path": "terminal",
                "consumer": "backend.ws.TerminalConsumer",
                "required_permission": "allowAny",
                "resource_scope": "node",
                "resource_param": "node_uuid",
            }
        ]
    }
    PluginLoader()._validate_websocket_routes(manifest, ["ws.route"], _PLUGIN_ID)
    assert manifest["websocket_routes"] == [
        {
            "path": "terminal",
            "consumer": "backend.ws.TerminalConsumer",
            "required_permission": "allowAny",
            "resource_scope": "node",
            "resource_param": "node_uuid",
        }
    ]


def test_manifest_route_rejects_unknown_resource_scope():
    """未支持的作用域必须拒绝加载，避免声明被静默忽略成“无作用域”。"""
    from src.apps.plugin.core.loader import PluginLoader

    manifest = {
        "websocket_routes": [
            {
                "path": "terminal",
                "consumer": "backend.ws.TerminalConsumer",
                "required_permission": "allowAny",
                "resource_scope": "project",
            }
        ]
    }
    with pytest.raises(ValueError, match="resource_scope"):
        PluginLoader()._validate_websocket_routes(manifest, ["ws.route"], _PLUGIN_ID)


def test_register_route_rejects_unknown_resource_scope():
    """直接调用注册接口时同样拒绝未支持的作用域。"""

    class _Consumer:
        """仅用于注册校验的最小 Consumer。"""

        @classmethod
        def as_asgi(cls):
            """返回占位 ASGI 应用（注册校验不会真正调用）。"""
            async def application(scope, receive, send):
                """占位 ASGI 应用。"""

            return application

    with pytest.raises(ValueError, match="resource_scope"):
        DynamicWSRouter({}).register_route(
            _PLUGIN_ID,
            "scoped-path",
            _Consumer,
            "node.view",
            resource_scope="project",
        )
