"""文件与 Docker 域数据访问。

两个域均通过 `src.apps.node_manager.rpc` 同步调用 Go 网关 gRPC 到节点，形态与 `dev_data` 一致，但
各有自己的资源/操作白名单：

- 文件：`file_manager:<op>`
- Docker：`docker:<resource>:<op>`

白名单不是可选的装饰：它把「客户端能拼出的 action 集合」限制在节点侧
真实支持的那一小撮。没有白名单，任意字符串都会被拼进 action 发给节点，
节点侧的注册表校验是最后一道闸，但错误信息会变成"未知 action"而不是
"这个操作不支持"。
"""
from __future__ import annotations

from src.apps.agent.tools import dev_data
from src.apps.agent.tools.dev_data import DispatchResult


#: Docker 资源别名归一。
DOCKER_RESOURCE_ALIASES: dict[str, str] = {
    "system": "system",
    "systems": "system",
    "image": "image",
    "images": "image",
    "container": "container",
    "containers": "container",
    "network": "network",
    "networks": "network",
    "volume": "volume",
    "volumes": "volume",
    "config": "config",
    "daemon": "config",
    "compose": "compose",
    "composes": "compose",
    "stack": "compose",
    "stacks": "compose",
}

#: 每个资源允许的操作。只读操作与写操作分开标注（见 `DOCKER_WRITE_OPERATIONS`）。
DOCKER_ALLOWED_OPERATIONS: dict[str, frozenset[str]] = {
    "system": frozenset({"info", "df", "version", "events"}),
    "image": frozenset({"list", "inspect", "history", "pull", "remove", "tag", "prune"}),
    "container": frozenset({
        "list", "inspect", "stats", "logs", "create", "start", "stop", "restart",
        "kill", "pause", "unpause", "remove", "rename", "update", "exec",
    }),
    "network": frozenset({"list", "inspect", "create", "remove", "connect", "disconnect", "prune"}),
    "volume": frozenset({"list", "inspect", "create", "remove", "prune"}),
    "config": frozenset({"get", "validate", "update", "reload", "restart_service"}),
    "compose": frozenset({
        "list", "ps", "logs", "config", "save", "up", "down", "start",
        "stop", "restart", "pull", "build", "rm", "delete",
    }),
}

#: 只读操作：不需要审批。
DOCKER_READ_OPERATIONS: frozenset[str] = frozenset({
    "info", "df", "version", "events",
    "list", "inspect", "history", "stats", "logs", "ps",
    "get", "validate", "config",
})

#: 文件域的只读操作。
FILE_READ_OPERATIONS: frozenset[str] = frozenset({"list", "read", "stat"})


def normalize_docker_action(resource: str, operation: str) -> tuple[str, str]:
    """归一 Docker 资源与操作名。

    Parameters
    ----------
    resource:
        资源名（支持复数别名）。
    operation:
        操作名（支持连字符写法）。

    Returns
    -------
    tuple[str, str]
        ``(资源, 操作)``。

    Raises
    ------
    ValueError
        资源或操作不在白名单时抛出。
    """
    normalized_resource = DOCKER_RESOURCE_ALIASES.get(str(resource or "").strip().lower())
    normalized_operation = str(operation or "").strip().lower().replace("-", "_")
    if not normalized_resource:
        raise ValueError(
            f"不支持的 Docker 资源 {resource!r}，可选："
            f"{', '.join(sorted(set(DOCKER_RESOURCE_ALIASES.values())))}"
        )
    allowed = DOCKER_ALLOWED_OPERATIONS.get(normalized_resource, frozenset())
    if normalized_operation not in allowed:
        raise ValueError(
            f"资源 {normalized_resource} 不支持操作 {normalized_operation!r}，"
            f"可选：{', '.join(sorted(allowed))}"
        )
    return normalized_resource, normalized_operation


def dispatch_docker(
    user,
    node_uuid: str,
    *,
    resource: str,
    operation: str,
    payload: dict | None = None,
) -> DispatchResult:
    """在节点上执行 Docker 操作。

    Parameters
    ----------
    user:
        最终用户。
    node_uuid:
        目标节点。
    resource:
        Docker 资源。
    operation:
        操作名。
    payload:
        操作参数（容器 id、镜像名等）。

    Returns
    -------
    DispatchResult
        派发结果。

    Raises
    ------
    ValueError
        资源或操作不在白名单时抛出。
    PermissionError
        节点不可见时抛出。
    """
    import uuid
    from django.core.cache import cache
    from src.apps.node_manager.rpc import default_docker_rpc

    normalized_resource, normalized_operation = normalize_docker_action(resource, operation)
    normalized_node = dev_data.require_visible_node(user, node_uuid)
    request_id = str(uuid.uuid4())
    response_cache_key = f"{dev_data.RESULT_KEY_PREFIX}:{normalized_node}:{request_id}"
    req_payload = {"request_id": request_id, **dict(payload or {})}
    result = default_docker_rpc.dispatch_action(
        normalized_node,
        normalized_resource,
        normalized_operation,
        req_payload,
        actor_user_id=int(user.pk),
    )
    status = "completed" if result.get("ok") else "failed"
    err_msg = str(result.get("error") or result.get("message") or "")
    cache.set(
        response_cache_key,
        {"status": status, "result": result, "error": err_msg},
        timeout=dev_data.RESULT_CACHE_TTL_SECONDS,
    )
    cache.set(
        f"{dev_data.INDEX_KEY_PREFIX}:{request_id}",
        response_cache_key,
        timeout=dev_data.RESULT_CACHE_TTL_SECONDS,
    )
    return DispatchResult(
        request_id=request_id,
        status=status,
        result=result,
        message=err_msg,
    )


def is_docker_read_operation(operation: str) -> bool:
    """判断 Docker 操作是否只读。

    Parameters
    ----------
    operation:
        归一后的操作名。

    Returns
    -------
    bool
        只读返回 True。
    """
    return str(operation or "").strip().lower().replace("-", "_") in DOCKER_READ_OPERATIONS


def is_file_read_operation(operation: str) -> bool:
    """判断文件操作是否只读。"""
    return str(operation or "").strip().lower() in FILE_READ_OPERATIONS


__all__ = [
    "DOCKER_ALLOWED_OPERATIONS",
    "DOCKER_READ_OPERATIONS",
    "DOCKER_RESOURCE_ALIASES",
    "FILE_READ_OPERATIONS",
    "dispatch_docker",
    "is_docker_read_operation",
    "is_file_read_operation",
    "normalize_docker_action",
]