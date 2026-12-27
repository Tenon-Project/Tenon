"""api_key 测试共享 fixtures（DB / 缓存 / 内置角色 / 2FA 桩）。

纯构造助手（make_user / make_key / assign_user_permission）见 ``helpers``。
"""
from __future__ import annotations

import pytest
from django.core.cache import cache

from src.apps.permission_manager.models import (
    GroupPermissionNode,
    PermissionGroup,
)


@pytest.fixture
def db_clean_cache(db):
    """每个用例前后清空 Django cache，保证限流/凭据快照/step-up 不跨用例泄漏。"""
    cache.clear()
    yield cache
    cache.clear()


@pytest.fixture
def super_admin_group(db_clean_cache):
    """创建内置 super_admin 权限组并挂通配节点，返回组对象。"""
    group, _ = PermissionGroup.objects.get_or_create(
        key="super_admin",
        defaults={"name": "超级管理员", "builtin": True, "weight": 1000},
    )
    GroupPermissionNode.objects.get_or_create(
        group=group,
        node="*",
        context_hash="global",
        defaults={"value": True, "contexts": {}},
    )
    return group


class TwoFactorStub:
    """主系统 2FA 最小桩：按 (user, code) 白名单放行 verify / user_state。

    打桩点（模组级函数，非实例方法）：
    - ``apps.auth.services.two_factor._trigger_core_hook``：``verify`` 与
      ``user_state`` 回合都是由它触发的，所以桩按 hook_name 分支；
    - ``apps.auth.services.two_factor.user_has_two_factor``：见名知义
      （management 创建 danger/system 与 oauth consent 复检都直接调它）。
    """

    def __init__(self) -> None:
        """初始化验证码白名单与已绑定用户集合。"""
        self._verify_codes: dict[int, set[str]] = {}
        self._bound: set[int] = set()

    def bind(self, user) -> None:
        """将用户标记为已绑定 2FA。"""
        self._bound.add(int(getattr(user, "pk", 0) or 0))

    def unbind(self, user) -> None:
        """取消用户的 2FA 绑定标记。"""
        self._bound.discard(int(getattr(user, "pk", 0) or 0))

    def allow_verify(self, user, code: str) -> None:
        """为用户登记一个可通过验证的 2FA 码。"""
        self._verify_codes.setdefault(int(getattr(user, "pk", 0) or 0), set()).add(str(code))

    def _user_id(self, payload: dict) -> int:
        """从 hook 载荷中提取用户 ID，缺省返回 0。"""
        return int((payload.get("user") or {}).get("id") or 0)

    def _hook(self, hook_name: str, payload: dict):
        """按 hook 名称分派：verify 校验绑定与码白名单，user_state 返回绑定状态。"""
        if hook_name == "verify":
            uid = self._user_id(payload)
            code = str(payload.get("code") or "")
            if uid in self._bound and code in self._verify_codes.get(uid, set()):
                return {"success": True}
            return {"success": False, "code": "INVALID_2FA", "msg": "二次验证失败"}
        if hook_name == "user_state":
            return {"bound": self._user_id(payload) in self._bound}
        return {"success": True}


@pytest.fixture
def stub_2fa():
    """替换主系统 2FA registry 的 hook 触发与绑定判定（模块级函数打桩）。"""
    from src.apps.auth.services import two_factor as two_factor_service

    stub = TwoFactorStub()
    mp = pytest.MonkeyPatch()
    mp.setattr(two_factor_service, "_trigger_core_hook", stub._hook)
    mp.setattr(
        two_factor_service,
        "user_has_two_factor",
        lambda user: int(getattr(user, "pk", 0) or 0) in stub._bound,
    )
    try:
        yield stub
    finally:
        mp.undo()
