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
        self._verify_codes: dict[int, set[str]] = {}
        self._bound: set[int] = set()

    def bind(self, user) -> None:
        self._bound.add(int(getattr(user, "pk", 0) or 0))

    def unbind(self, user) -> None:
        self._bound.discard(int(getattr(user, "pk", 0) or 0))

    def allow_verify(self, user, code: str) -> None:
        self._verify_codes.setdefault(int(getattr(user, "pk", 0) or 0), set()).add(str(code))

    def _user_id(self, payload: dict) -> int:
        return int((payload.get("user") or {}).get("id") or 0)

    def _hook(self, hook_name: str, payload: dict):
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
