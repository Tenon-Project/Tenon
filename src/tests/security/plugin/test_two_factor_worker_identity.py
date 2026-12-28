"""二次验证后台调用保留宿主身份，不采用适配器载荷自报身份。"""
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

import pytest

from src.apps.auth.services.two_factor import _trigger_core_hook
from src.apps.core.two_factor.registry import two_factor_registry
from src.apps.plugin.core.invocation import (
    InvocationContextManager,
    create_invocation_context,
    get_current_invocation,
    trusted_plugin_invocation_identity,
)
from src.apps.plugin.core.manager import plugin_manager
from src.apps.plugin.core.registry import _run_awaitable_sync


@pytest.fixture
def adapter(monkeypatch):
    """通过真实 Hook 注册表调度一个声明用户身份的中性验证适配器。"""
    registry = plugin_manager.registry
    monkeypatch.setattr(registry, "_assert_cross_plugin_access", lambda *_args: None)
    monkeypatch.setattr(registry, "get_context", lambda _plugin_id: SimpleNamespace(
        sandbox_disabled=False, permissions=[], plugin_dir=None,
    ))
    monkeypatch.setattr(two_factor_registry, "_providers", {})
    monkeypatch.setattr(two_factor_registry, "_is_enabled", lambda: True)
    two_factor_registry.register_provider({
        "id": "worker-test", "plugin_id": "identity-adapter", "configured": True,
    })
    seen = []

    def state(payload):
        """读取受信调用身份并记录，返回绑定状态。"""
        identity = trusted_plugin_invocation_identity("identity-adapter")
        seen.append(identity)
        return {"bound": identity.final_user_id == 17}

    registry.register_plugin_hook("identity-adapter", "user_state", state)
    yield seen
    registry.unregister_plugin_hook("identity-adapter", "user_state")


@pytest.mark.parametrize("user_id,bound", [(17, True), (29, False)])
def test_auth_worker_without_parent_preserves_bound_state(adapter, user_id, bound):
    """没有 HTTP 或父调用上下文的线程仍以目标用户查询，线程复用不串号。"""
    def query():
        """在无父调用上下文的工作线程中触发 Hook 并断言上下文隔离。"""
        assert get_current_invocation() is None
        result = _trigger_core_hook("user_state", {"user": {"id": user_id}})
        assert get_current_invocation() is None
        return result

    with ThreadPoolExecutor(max_workers=1) as executor:
        assert executor.submit(query).result()["bound"] is bound
        assert executor.submit(lambda: get_current_invocation()).result() is None
    assert adapter[-1].final_user_id == user_id


def test_core_dispatch_does_not_authorize_payload_user(adapter):
    """载荷不能将宿主指定的未绑定用户替换成其他已绑定用户。"""
    result = two_factor_registry.invoke_for_user(
        "user_state", {"user": {"id": 17}}, actor_user_id=29,
    )
    assert result["bound"] is False
    assert adapter[-1].final_user_id == 29


def test_core_dispatch_restores_parent_when_provider_fails(monkeypatch):
    """适配器失败也不能覆盖调用者原有身份。"""
    parent = create_invocation_context("system", "worker", "plugin.worker", "job", actor_user_id=29)

    def fail(_payload):
        """模拟适配器失败：先断言身份已切换为 17，再抛错。"""
        assert get_current_invocation().actor_user_id == 17
        raise RuntimeError("adapter unavailable")

    monkeypatch.setattr(two_factor_registry, "user_state", fail)
    with InvocationContextManager(parent):
        with pytest.raises(RuntimeError, match="adapter unavailable"):
            two_factor_registry.invoke_for_user("user_state", {}, actor_user_id=17)
        assert get_current_invocation() is parent


@pytest.mark.parametrize("actor", [True, "17", 0, -1])
def test_core_dispatch_rejects_invalid_actor(actor):
    """可信入口也拒绝类型错误和无效用户标识。"""
    with pytest.raises(ValueError, match="身份无效"):
        two_factor_registry.invoke_for_user("user_state", {}, actor_user_id=actor)


@pytest.mark.asyncio
async def test_async_hook_bridge_preserves_identity_and_restores_context():
    """已有事件循环时的同步桥接线程仍保留完整 invocation。"""
    parent = create_invocation_context(
        "system", "identity-adapter", "plugin.hook", "verify", actor_user_id=17,
        project_ids=("project-a",), request_id="worker-verification",
    )

    async def verify():
        """读取当前受信调用身份用于断言。"""
        return trusted_plugin_invocation_identity("identity-adapter")

    with InvocationContextManager(parent):
        identity = _run_awaitable_sync(verify())
        assert identity.final_user_id == 17
        assert identity.project_ids == ("project-a",)
        assert identity.invocation_id == "worker-verification"
        assert get_current_invocation() is parent


def test_worker_identity_is_security_matrix_gate():
    """后台二次验证身份属于发布前的安全检查项。"""
    from scripts.generate_security_matrix import security_matrix

    assert "two_factor.worker_identity" in {item["id"] for item in security_matrix()}
