"""授权缓存辅助：权限缓存键计算与用户权限缓存失效（委托 auth 侧实现）。"""
from __future__ import annotations

from django.core.cache import cache


def permission_cache_key(user_id: int) -> str:
    """计算用户的权限缓存键（与 auth 侧实现保持同一口径）。

    Args:
        user_id: 用户主键。

    Returns:
        权限缓存键字符串。
    """
    from src.apps.auth.service import permission_cache_key as auth_permission_cache_key

    return auth_permission_cache_key(user_id)


def invalidate_user_permissions(user_id: int) -> None:
    """删除指定用户的权限缓存，强制下次访问重新加载。

    Args:
        user_id: 用户主键。
    """
    cache.delete(permission_cache_key(user_id))
