"""插件 SDK 声明式资源鉴权装饰器。

让插件开发者无需手写节点/集群权限校验和 403 响应逻辑：
- ``@require_node_permission("plugin.xxx.run", param="node_uuid")``
- ``@require_group_permission("plugin.xxx.run", param="group_id")``
- ``@require_nodes_permission("plugin.xxx.run", param="node_uuids", mode="filter"|"all")``
- ``@require_permission("plugin.xxx.view")``
"""
from __future__ import annotations

import inspect
import json
from collections.abc import Callable, Mapping
from functools import wraps
from typing import Any, Literal


def _request_containers(request: Any):
    """按固定优先级依次产出四个有文档约定的请求容器。"""
    try:
        yield request.validated_data
    except AttributeError:
        pass
    try:
        yield request.data
    except AttributeError:
        pass
    try:
        yield request.query_params
    except AttributeError:
        pass
    try:
        yield request.GET
    except AttributeError:
        pass


def _extract_param_from_call(args: tuple[Any, ...], kwargs: Mapping[str, Any], param: str) -> Any:
    """从调用参数中提取目标资源参数（kwargs 优先，其次请求体）。"""
    if param in kwargs and kwargs[param] is not None:
        return kwargs[param]
    if args:
        req = args[0]
        # 兼容 DRF Request / Django HttpRequest / PluginRequest。
        # 按声明的固定属性逐项惰性读取，不允许动态反射或改变优先级。
        for container in _request_containers(req):
            if isinstance(container, Mapping) and container.get(param) is not None:
                return container.get(param)
        try:
            body = req.body
        except AttributeError:
            body = None
        if isinstance(body, (bytes, bytearray)) and body:
            try:
                parsed = json.loads(body.decode("utf-8"))
                if isinstance(parsed, Mapping) and parsed.get(param) is not None:
                    return parsed.get(param)
            except Exception:
                pass
    return None


def _resolve_context_from_args(args: tuple[Any, ...], kwargs: Mapping[str, Any]) -> Any:
    """从调用参数中解析宿主鉴权上下文（ctx/context 关键字或携带 authz 的对象）。"""
    ctx = kwargs.get("ctx") or kwargs.get("context")
    if ctx is not None:
        return ctx
    for item in args:
        try:
            item.authz
            item.nodes
        except AttributeError:
            pass
        else:
            return item
        try:
            bound_ctx = item.ctx
        except AttributeError:
            bound_ctx = None
        if not bound_ctx:
            try:
                bound_ctx = item.context
            except AttributeError:
                bound_ctx = None
        if bound_ctx is not None:
            try:
                bound_ctx.authz
            except AttributeError:
                pass
            else:
                return bound_ctx
    return None


def _require_ctx_authz(args: tuple[Any, ...], kwargs: Mapping[str, Any]) -> Any:
    """要求存在宿主鉴权上下文并返回 ``ctx.authz``；缺失时拒绝执行。"""
    ctx = _resolve_context_from_args(args, kwargs)
    if ctx is not None:
        try:
            return ctx.authz
        except AttributeError:
            pass
    raise PermissionError("缺少宿主鉴权上下文 ctx.authz，拒绝执行")


def require_permission(permission: str) -> Callable:
    """声明式全局权限校验装饰器（fail-closed，支持同步与异步处理器）。"""
    clean_perm = str(permission or "").strip()
    if not clean_perm:
        raise ValueError("permission 不能为空")

    def decorator(func: Callable) -> Callable:
        """构造全局权限校验包装器并挂接鉴权声明。"""
        if inspect.iscoroutinefunction(func):
            @wraps(func)
            async def wrapper(*args: Any, **kwargs: Any):
                """异步转发：先做全局权限校验再调用原处理器。"""
                authz_client = _require_ctx_authz(args, kwargs)
                authz_client.require_global(clean_perm)
                return await func(*args, **kwargs)
        else:
            @wraps(func)
            def wrapper(*args: Any, **kwargs: Any):
                """同步转发：先做全局权限校验再调用原处理器。"""
                authz_client = _require_ctx_authz(args, kwargs)
                authz_client.require_global(clean_perm)
                return func(*args, **kwargs)

        wrapper._sdk_authz_spec = {"scope": "global", "permission": clean_perm}  # type: ignore[attr-defined]
        return wrapper

    return decorator


def require_node_permission(permission: str, *, param: str = "node_uuid") -> Callable:
    """声明式单节点权限校验装饰器（由宿主 ResourceAuthzService 权威裁决，fail-closed）。"""
    clean_perm = str(permission or "").strip()
    if not clean_perm:
        raise ValueError("permission 不能为空")

    def decorator(func: Callable) -> Callable:
        """构造单节点权限校验包装器并挂接鉴权声明。"""
        if inspect.iscoroutinefunction(func):
            @wraps(func)
            async def wrapper(*args: Any, **kwargs: Any):
                """异步转发：提取节点参数并校验单节点权限后调用原处理器。"""
                node_uuid = _extract_param_from_call(args, kwargs, param)
                if not node_uuid:
                    raise PermissionError(f"缺少目标节点参数: {param}")
                authz_client = _require_ctx_authz(args, kwargs)
                authz_client.require_node(str(node_uuid), clean_perm)
                return await func(*args, **kwargs)
        else:
            @wraps(func)
            def wrapper(*args: Any, **kwargs: Any):
                """同步转发：提取节点参数并校验单节点权限后调用原处理器。"""
                node_uuid = _extract_param_from_call(args, kwargs, param)
                if not node_uuid:
                    raise PermissionError(f"缺少目标节点参数: {param}")
                authz_client = _require_ctx_authz(args, kwargs)
                authz_client.require_node(str(node_uuid), clean_perm)
                return func(*args, **kwargs)

        wrapper._sdk_authz_spec = {"scope": "node", "permission": clean_perm, "param": param}  # type: ignore[attr-defined]
        return wrapper

    return decorator


def require_group_permission(permission: str, *, param: str = "group_id") -> Callable:
    """声明式单集群权限校验装饰器（由宿主 ResourceAuthzService 权威裁决，fail-closed）。"""
    clean_perm = str(permission or "").strip()
    if not clean_perm:
        raise ValueError("permission 不能为空")

    def decorator(func: Callable) -> Callable:
        """构造单集群权限校验包装器并挂接鉴权声明。"""
        if inspect.iscoroutinefunction(func):
            @wraps(func)
            async def wrapper(*args: Any, **kwargs: Any):
                """异步转发：提取集群参数并校验单集群权限后调用原处理器。"""
                group_id = _extract_param_from_call(args, kwargs, param)
                if not group_id:
                    raise PermissionError(f"缺少目标集群参数: {param}")
                authz_client = _require_ctx_authz(args, kwargs)
                authz_client.require_group(str(group_id), clean_perm)
                return await func(*args, **kwargs)
        else:
            @wraps(func)
            def wrapper(*args: Any, **kwargs: Any):
                """同步转发：提取集群参数并校验单集群权限后调用原处理器。"""
                group_id = _extract_param_from_call(args, kwargs, param)
                if not group_id:
                    raise PermissionError(f"缺少目标集群参数: {param}")
                authz_client = _require_ctx_authz(args, kwargs)
                authz_client.require_group(str(group_id), clean_perm)
                return func(*args, **kwargs)

        wrapper._sdk_authz_spec = {"scope": "node_group", "permission": clean_perm, "param": param}  # type: ignore[attr-defined]
        return wrapper

    return decorator


def require_nodes_permission(
    permission: str,
    *,
    param: str = "node_uuids",
    mode: Literal["filter", "all"] = "filter",
) -> Callable:
    """声明式批量节点权限校验装饰器（落实方案 A，fail-closed）。

    - ``mode="filter"``：过滤出有权节点子集并通过 ``authorized_node_uuids`` 与
      ``skipped_unauthorized_count`` 注入 kwargs；若 0 台有权直接抛 ``PermissionError``。
    - ``mode="all"``：严格模式，任一节点无权直接抛 ``PermissionError``。
    """
    clean_perm = str(permission or "").strip()
    if not clean_perm:
        raise ValueError("permission 不能为空")
    if mode not in ("filter", "all"):
        raise ValueError(f"不支持的批量校验模式: {mode}")

    def _validate_uuids(raw_uuids: Any) -> list[str]:
        """校验并清洗节点 UUID 列表，空列表直接拒绝。"""
        if not isinstance(raw_uuids, (list, tuple)) or not raw_uuids:
            raise PermissionError(f"缺少目标节点列表参数: {param}")
        cleaned = [str(u).strip() for u in raw_uuids if str(u or "").strip()]
        if not cleaned:
            raise PermissionError(f"目标节点列表参数为空: {param}")
        return cleaned

    def decorator(func: Callable) -> Callable:
        """构造批量节点权限校验包装器并挂接鉴权声明。"""
        if inspect.iscoroutinefunction(func):
            @wraps(func)
            async def wrapper(*args: Any, **kwargs: Any):
                """异步转发：过滤有权节点子集并注入 kwargs 后调用原处理器。"""
                cleaned = _validate_uuids(_extract_param_from_call(args, kwargs, param))
                authz_client = _require_ctx_authz(args, kwargs)
                allowed, skipped = authz_client.filter_node_uuids(cleaned, clean_perm, mode=mode)
                kwargs["authorized_node_uuids"] = allowed
                kwargs["skipped_unauthorized_count"] = skipped
                return await func(*args, **kwargs)
        else:
            @wraps(func)
            def wrapper(*args: Any, **kwargs: Any):
                """同步转发：过滤有权节点子集并注入 kwargs 后调用原处理器。"""
                cleaned = _validate_uuids(_extract_param_from_call(args, kwargs, param))
                authz_client = _require_ctx_authz(args, kwargs)
                allowed, skipped = authz_client.filter_node_uuids(cleaned, clean_perm, mode=mode)
                kwargs["authorized_node_uuids"] = allowed
                kwargs["skipped_unauthorized_count"] = skipped
                return func(*args, **kwargs)

        wrapper._sdk_authz_spec = {  # type: ignore[attr-defined]
            "scope": "nodes_batch",
            "permission": clean_perm,
            "param": param,
            "mode": mode,
        }
        return wrapper

    return decorator
