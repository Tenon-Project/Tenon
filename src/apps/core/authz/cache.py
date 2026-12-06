from __future__ import annotations

from django.core.cache import cache


def permission_cache_key(user_id: int) -> str:
    from src.apps.auth.service import permission_cache_key as auth_permission_cache_key

    return auth_permission_cache_key(user_id)


def invalidate_user_permissions(user_id: int) -> None:
    cache.delete(permission_cache_key(user_id))
