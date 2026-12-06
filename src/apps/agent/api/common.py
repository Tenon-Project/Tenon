"""公共装配件：当前用户、分页、错误映射。

各资源模块共用这三件事。集中在一处而不是每处各写一遍：
错误码与 HTTP 状态的对应关系必须一致，否则前端无法用同一套分支处理失败。
"""
from __future__ import annotations

from typing import Any

from rest_framework.request import Request

from src.apps.agent import repositories as repo
from src.util.response_serializers import api_error, api_fail


def current_user(request: Request) -> Any:
    """取当前请求的最终用户。

    用 `request.principal.user_id` 而不是 `request.user`：项目的用户模型
    没有配置为 `AUTH_USER_MODEL`，DRF 的 `request.user` 是 Django 内置模型，
    拿去关联业务表会直接报外键错。

    Parameters
    ----------
    request:
        当前请求；`AuthMiddleware` 已写入 `principal`。

    Returns
    -------
    Any
        `apps.user_manager.models.User` 实例。

    Raises
    ------
    LookupError
        请求没有可用身份时抛出（调用方应转成 401/403）。
    """
    from src.apps.user_manager.models import User

    principal = getattr(request, "principal", None)
    user_id = int(getattr(principal, "user_id", 0) or 0)
    if not user_id:
        raise LookupError("请求缺少已认证身份")
    user = User.objects.filter(pk=user_id).first()
    if user is None:
        raise LookupError("当前用户不存在")
    return user


def is_superuser(request: Request) -> bool:
    """当前请求是否具备超级管理员身份。"""
    principal = getattr(request, "principal", None)
    return bool(getattr(principal, "is_superuser", False))


def page_bounds(request: Request, *, default_size: int = 50, max_size: int = 200) -> tuple[int, int]:
    """从查询参数解析分页边界。

    用 `request.validated_data`（视图层已跑过 serializer）而不是自己再解析
    query：那样两处口径会漂移。

    Parameters
    ----------
    request:
        当前请求。
    default_size:
        未指定时的每页条数。
    max_size:
        每页条数上限。

    Returns
    -------
    tuple[int, int]
        ``(limit, offset)``。
    """
    data = getattr(request, "validated_data", {}) or {}
    page = int(data.get("currentPage") or 1)
    size = int(data.get("pageSize") or default_size)
    return max(1, min(size, max_size)), max(0, page - 1) * max(1, min(size, max_size))


def not_found(message: str) -> Any:
    """统一的"不存在"响应。"""
    return api_fail(message, code="NOT_FOUND", http_status=404)


def conflict(message: str) -> Any:
    """统一的"冲突"响应（乐观锁、唯一键）。"""
    return api_fail(message, code="CONFLICT", http_status=409)


def forbidden(message: str) -> Any:
    """统一的"无权限"响应。"""
    return api_fail(message, code="FORBIDDEN", http_status=403)


def invalid(message: str) -> Any:
    """统一的"参数无效"响应。"""
    return api_error(message, code="INVALID_REQUEST", http_status=400)


__all__ = [
    "conflict",
    "current_user",
    "forbidden",
    "invalid",
    "is_superuser",
    "not_found",
    "page_bounds",
]