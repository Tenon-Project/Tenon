"""资源作用域授权缓存管理（基于 epoch 代次换代，严禁在事务内写缓存）。"""
from __future__ import annotations

import time
from typing import Any

from django.core.cache import cache
from django.db import connection, transaction

from src.util.cache_keys import (
    CACHE_KEY_RESOURCE_AUTHZ_EPOCH,
    CACHE_PREFIX_RESOURCE_AUTHZ_DECISION,
    CACHE_PREFIX_RESOURCE_AUTHZ_GRANTS,
    CACHE_TTL_RESOURCE_AUTHZ_DECISION,
    CACHE_TTL_RESOURCE_AUTHZ_GRANTS,
)


def get_resource_authz_epoch() -> str:
    """获取当前资源授权全局代次；丢失时自动生成新代次。"""
    try:
        epoch = cache.get(CACHE_KEY_RESOURCE_AUTHZ_EPOCH)
        if epoch is not None:
            return str(epoch)
        new_epoch = str(int(time.time() * 1000))
        cache.set(CACHE_KEY_RESOURCE_AUTHZ_EPOCH, new_epoch, timeout=None)
        return new_epoch
    except Exception:
        return "0"


_LOCAL_EPOCH_COUNTER = 0


def _bump_epoch_now() -> None:
    """立即递增全局授权代次（时间戳 + 本地计数防同毫秒碰撞）。"""
    global _LOCAL_EPOCH_COUNTER
    _LOCAL_EPOCH_COUNTER += 1
    try:
        new_epoch = f"{int(time.time() * 1000000)}_{_LOCAL_EPOCH_COUNTER}"
        cache.set(CACHE_KEY_RESOURCE_AUTHZ_EPOCH, new_epoch, timeout=None)
    except Exception:
        pass


def invalidate_resource_authz_cache(*, immediate: bool = False) -> None:
    """在事务提交后递增资源授权代次，使所有短 TTL 授权与裁决缓存即时失效。"""
    if immediate:
        _bump_epoch_now()
    else:
        transaction.on_commit(_bump_epoch_now)


def get_cached_user_grants(user_id: int, group_sig: str = "", *, epoch: str | None = None) -> Any | None:
    """按当前代次读取用户授权缓存；未提交事务内不读共享缓存。"""
    # 未提交事务内的读不命中共享缓存，避免读到与本事务视图不一致的数据
    if connection.in_atomic_block:
        return None
    active_epoch = epoch if epoch is not None else get_resource_authz_epoch()
    try:
        return cache.get(f"{CACHE_PREFIX_RESOURCE_AUTHZ_GRANTS}{active_epoch}:{user_id}:{group_sig}")
    except Exception:
        return None


def set_cached_user_grants(user_id: int, value: Any, group_sig: str = "", *, read_epoch: str | None = None) -> None:
    """按当前代次写入用户授权缓存；代次并发变更时放弃写入。"""
    # 严禁将未提交事务中的数据发布到共享缓存；写入前校验代次未发生并发变更（防 R10 旧结果回填新代）
    if connection.in_atomic_block:
        return
    current_epoch = get_resource_authz_epoch()
    if read_epoch is not None and current_epoch != read_epoch:
        return
    try:
        cache.set(
            f"{CACHE_PREFIX_RESOURCE_AUTHZ_GRANTS}{current_epoch}:{user_id}:{group_sig}",
            value,
            timeout=CACHE_TTL_RESOURCE_AUTHZ_GRANTS,
        )
    except Exception:
        pass


def get_cached_decision(user_id: int, scope_type: str, scope_id: str, code: str) -> Any | None:
    """按当前代次读取单资源授权裁决缓存。"""
    epoch = get_resource_authz_epoch()
    try:
        return cache.get(f"{CACHE_PREFIX_RESOURCE_AUTHZ_DECISION}{epoch}:{user_id}:{scope_type}:{scope_id}:{code}")
    except Exception:
        return None


def set_cached_decision(user_id: int, scope_type: str, scope_id: str, code: str, value: Any) -> None:
    """按当前代次写入单资源授权裁决缓存。"""
    epoch = get_resource_authz_epoch()
    try:
        cache.set(
            f"{CACHE_PREFIX_RESOURCE_AUTHZ_DECISION}{epoch}:{user_id}:{scope_type}:{scope_id}:{code}",
            value,
            timeout=CACHE_TTL_RESOURCE_AUTHZ_DECISION,
        )
    except Exception:
        pass
