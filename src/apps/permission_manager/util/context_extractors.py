"""HTTP / DRF 视图通用的 LP 上下文提取器。"""
from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any

ContextResult = dict[str, str] | list[dict[str, str]] | None
ContextExtractor = Callable[..., ContextResult]


def _extract_param(request: Any, kwargs: Mapping[str, Any], name: str) -> str:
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
    """从路由参数 / 请求体 / 查询参数提取 ``node_group`` 上下文。"""

    def _extractor(request: Any, *args: Any, **kwargs: Any) -> ContextResult:
        value = _extract_param(request, kwargs, param)
        if not value:
            return None
        return {"node_group": value}

    return _extractor


def node_context(param: str = "node_uuid") -> ContextExtractor:
    """提取 ``node`` 上下文，并附带该节点所属的全部 ``node_group`` 上下文。"""

    def _extractor(request: Any, *args: Any, **kwargs: Any) -> ContextResult:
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
    """返回固定上下文映射。"""
    frozen = {str(k): str(v) for k, v in kv.items() if k and v is not None}

    def _extractor(request: Any, *args: Any, **kwargs: Any) -> ContextResult:
        return dict(frozen)

    return _extractor


def compose_contexts(*extractors: ContextExtractor) -> ContextExtractor:
    """组合多个上下文提取器，返回合并后的候选上下文列表。"""

    def _extractor(request: Any, *args: Any, **kwargs: Any) -> ContextResult:
        collected: list[dict[str, str]] = []
        for ext in extractors:
            res = ext(request, *args, **kwargs)
            if isinstance(res, dict) and res:
                collected.append(res)
            elif isinstance(res, list):
                collected.extend(item for item in res if isinstance(item, dict) and item)
        return collected or None

    return _extractor
