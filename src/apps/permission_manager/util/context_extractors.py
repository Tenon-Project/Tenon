"""HTTP / DRF 视图通用的 LP 上下文提取器。"""
from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any

ContextResult = dict[str, str] | list[dict[str, str]] | None
ContextExtractor = Callable[..., ContextResult]


def _extract_param(request: Any, kwargs: Mapping[str, Any], name: str) -> str:
    """从路由参数、已校验请求体或查询参数中提取指定名称的参数值。

    Args:
        request: HTTP 或 DRF 请求对象。
        kwargs: URL 路由关键字参数。
        name: 待查找的参数名。

    Returns:
        去除首尾空白的参数字符串，不存在时返回空串。
    """
    if name in kwargs and kwargs[name] is not None:
        return str(kwargs[name]).strip()
    validated = getattr(request, "validated_data", None)
    if isinstance(validated, Mapping) and validated.get(name) is not None:
        return str(validated[name]).strip()
    query_params = getattr(request, "query_params", None)
    if isinstance(query_params, Mapping) and query_params.get(name) is not None:
        return str(query_params[name]).strip()
    if hasattr(request, "GET") and request.GET.get(name) is not None:
        return str(request.GET[name]).strip()
    return ""


def node_group_context(param: str = "group_id") -> ContextExtractor:
    """构造从路由参数 / 请求体 / 查询参数提取 ``node_group`` 上下文的提取器。

    Args:
        param: 承载节点组 ID 的参数名。

    Returns:
        返回 ``{"node_group": value}`` 或 None 的上下文提取器函数。
    """

    def _extractor(request: Any, *args: Any, **kwargs: Any) -> ContextResult:
        """从请求中提取节点组上下文映射。

        Args:
            request: HTTP 或 DRF 请求对象。
            *args: 额外位置参数（忽略）。
            **kwargs: 路由关键字参数。

        Returns:
            包含 ``node_group`` 的上下文映射，缺失时返回 None。
        """
        value = _extract_param(request, kwargs, param)
        if not value:
            return None
        return {"node_group": value}

    return _extractor


def node_context(param: str = "node_uuid") -> ContextExtractor:
    """构造提取 ``node`` 上下文并附带所属全部 ``node_group`` 上下文的提取器。

    Args:
        param: 承载节点 UUID 的参数名。

    Returns:
        返回候选上下文映射列表或 None 的上下文提取器函数。
    """

    def _extractor(request: Any, *args: Any, **kwargs: Any) -> ContextResult:
        """从请求中提取节点及其所属节点组的上下文列表。

        Args:
            request: HTTP 或 DRF 请求对象。
            *args: 额外位置参数（忽略）。
            **kwargs: 路由关键字参数。

        Returns:
            候选上下文映射列表，缺失节点标识时返回 None。
        """
        node_uuid = _extract_param(request, kwargs, param)
        if not node_uuid:
            return None
        contexts: list[dict[str, str]] = [{"node": node_uuid}]
        try:
            from src.apps.group.manager.models import NodeGroupMembership

            group_ids = list(
                NodeGroupMembership.objects.filter(node__uuid=node_uuid).values_list("group_id", flat=True)
            )
            for gid in group_ids:
                contexts.append({"node": node_uuid, "node_group": str(gid)})
        except Exception:
            pass
        return contexts

    return _extractor


def static_context(**kv: str) -> ContextExtractor:
    """构造始终返回固定上下文映射的提取器。

    Args:
        **kv: 静态上下文键值对。

    Returns:
        返回固定上下文浅拷贝的提取器函数。
    """
    frozen = {str(k): str(v) for k, v in kv.items() if k and v is not None}

    def _extractor(request: Any, *args: Any, **kwargs: Any) -> ContextResult:
        """返回预配置静态上下文映射的副本。

        Args:
            request: HTTP 或 DRF 请求对象（忽略）。
            *args: 额外位置参数（忽略）。
            **kwargs: 额外关键字参数（忽略）。

        Returns:
            静态上下文映射浅拷贝。
        """
        return dict(frozen)

    return _extractor


def compose_contexts(*extractors: ContextExtractor) -> ContextExtractor:
    """组合多个上下文提取器，返回合并后的候选上下文列表。

    Args:
        *extractors: 按顺序执行的上下文提取器函数。

    Returns:
        返回合并后非空上下文列表或 None 的提取器函数。
    """

    def _extractor(request: Any, *args: Any, **kwargs: Any) -> ContextResult:
        """依次调用各提取器并汇总所有非空上下文映射。

        Args:
            request: HTTP 或 DRF 请求对象。
            *args: 额外位置参数。
            **kwargs: 额外关键字参数。

        Returns:
            合并后的候选上下文列表，全为空时返回 None。
        """
        collected: list[dict[str, str]] = []
        for ext in extractors:
            res = ext(request, *args, **kwargs)
            if isinstance(res, dict) and res:
                collected.append(res)
            elif isinstance(res, list):
                collected.extend(item for item in res if isinstance(item, dict) and item)
        return collected or None

    return _extractor
