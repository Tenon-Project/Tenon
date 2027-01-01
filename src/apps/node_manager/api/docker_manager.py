"""节点 Docker 管理的 REST 视图：动作规范化、权限裁决与节点 RPC 派发。"""
import uuid

from django.http import HttpRequest, HttpResponse

from src.apps.core.audit.publisher import default_audit_publisher
from src.apps.core.realtime.gateway_client import GatewayRpcError
from src.apps.container_image.api.registry_account_manager import (
    resolve_registry_auth_by_account_id,
    resolve_registry_auth_for_node,
)
from src.apps.node_manager.models import Node, Node_BaseInfo
from src.apps.node_manager.rpc import default_node_rpc
from src.apps.node_manager.utils.nodeUtil import get_node_by_uuid, is_node_available_for_user, node_uuid_exists
from src.apps.node_manager.utils.node_cache import is_node_gateway_online
from src.apps.core.authz.service import default_authorization_service as authz
from src.util.permissions import PERM_MANAGE_NODE_DOCKER, PERM_MANAGE_NODE_DOCKER_WRITE
from src.apps.user_manager.util.userUtils import get_user_by_id
from src.util.cache_keys import CACHE_PREFIX_DOCKER_RESPONSE
from src.util.response_serializers import api_success, api_fail, api_error, i18n_text
from src.util.messages import MSG_DOCKER_ACTION_UNSUPPORTED, MSG_DOCKER_DISPATCHED, MSG_DOCKER_DISPATCH_FAILED, MSG_DOCKER_NODE_OFFLINE, MSG_DOCKER_PERM_DENIED, MSG_JSON_PARSE_FAILED, MSG_NODE_NOT_FOUND, MSG_NODE_PERMISSION_DENIED, MSG_NOT_LOGGED_IN
from src.util.logger import Log
from src.util.requestUtils import get_user_id_from_request

DOCKER_MANAGER_PERMISSION = PERM_MANAGE_NODE_DOCKER
DOCKER_WRITE_PERMISSION = PERM_MANAGE_NODE_DOCKER_WRITE
RESOURCE_ALIASES = {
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
ALLOWED_OPERATIONS = {
    "system": {"info", "df", "version", "events"},
    "image": {"list", "inspect", "history", "pull", "remove", "tag", "prune"},
    "container": {
        "list", "inspect", "stats", "logs", "create", "start", "stop", "restart",
        "kill", "pause", "unpause", "remove", "rename", "update", "exec",
    },
    "network": {"list", "inspect", "create", "remove", "connect", "disconnect", "prune"},
    "volume": {"list", "inspect", "create", "remove", "prune"},
    "config": {"get", "validate", "update", "reload", "restart_service"},
    "compose": {
        "list", "ps", "logs", "config", "save", "up", "down", "start",
        "stop", "restart", "pull", "build", "rm", "delete",
    },
}
READ_OPERATIONS = {
    "list", "inspect", "history", "stats", "logs", "info", "df", "version",
    "events", "get", "validate", "ps", "config",
}
WRITE_OPERATIONS = set().union(*ALLOWED_OPERATIONS.values()) - READ_OPERATIONS
RESPONSE_CACHE_PREFIX = CACHE_PREFIX_DOCKER_RESPONSE


def normalize_docker_action(resource: str, operation: str) -> tuple[str | None, str | None, str | None]:
    """规范化 Docker 管理资源与操作，并返回节点动作名。"""
    normalized_resource = RESOURCE_ALIASES.get(str(resource or "").strip().lower())
    normalized_operation = str(operation or "").strip().lower().replace("-", "_")
    if not normalized_resource or normalized_operation not in ALLOWED_OPERATIONS.get(normalized_resource, set()):
        return None, None, None
    return normalized_resource, normalized_operation, f"docker:{normalized_resource}:{normalized_operation}"


def _load_json(request: HttpRequest) -> dict | None:
    """读取已校验的 JSON 请求体；解析失败返回 None，空体返回空字典。"""
    try:
        data = request.validated_data
    except Exception as e:
        Log.error(f"Docker管理请求体解析失败: {e}")
        return None
    if data in (None, ''):
        return {}
    return data if isinstance(data, dict) else None


def _get_user_node(request: HttpRequest, node_uuid: str) -> tuple[Node | None, HttpResponse | None]:
    """解析请求对应的节点并校验登录与节点可见权限；失败时返回 (None, 错误响应)。"""
    if not node_uuid or not node_uuid_exists(node_uuid):
        return None, api_fail(message=i18n_text(MSG_NODE_NOT_FOUND, fallback="节点不存在"))
    user_id = get_user_id_from_request(request)
    user = get_user_by_id(user_id) if user_id else None
    if not user:
        return None, api_error(message=i18n_text(MSG_NOT_LOGGED_IN, fallback="账户未登录"), code="TOKEN_MISSING", http_status=403)
    node = get_node_by_uuid(node_uuid)
    if not is_node_available_for_user(user, node):
        return None, api_fail(message=i18n_text(MSG_NODE_PERMISSION_DENIED, fallback="当前无权限操作该节点"), code="PERMISSION_DENIED", http_status=403)
    return node, None


def _is_node_online(node: Node) -> bool:
    """判断节点网关是否在线（结合落库在线状态）。"""
    base_info = Node_BaseInfo.objects.filter(node=node).first()
    return is_node_gateway_online(str(node.uuid), persisted_online=bool(base_info and base_info.online))


def _parse_bool(value, default: bool = False) -> bool:
    """把宽松布尔输入归一化为 bool；None 时返回默认值。"""
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


def required_docker_permission(operation: str) -> str:
    """返回 Docker 操作所需的权限码（读操作 / 写操作二分）。"""
    return DOCKER_MANAGER_PERMISSION if operation in READ_OPERATIONS else DOCKER_WRITE_PERMISSION


def user_has_docker_permission(user, operation: str, *, node_uuid=None) -> bool:
    """判断用户是否具备执行指定 Docker 操作的权限（可限定到具体节点）。"""
    if not user:
        return False
    perm = required_docker_permission(operation)
    if node_uuid is not None:
        from src.apps.core.authz.resource import default_resource_authz_service
        return default_resource_authz_service.can_node(user, node_uuid, perm)
    return authz.check_user_permission(user, perm)


def _audit_target(payload: dict) -> str:
    """从 payload 中挑选最具代表性的资源标识作为审计目标。"""
    for key in (
            "container", "container_id", "container_name", "image", "image_id", "repository",
            "network", "network_id", "volume", "volume_name", "project", "project_name",
            "service", "name", "id"):
        value = payload.get(key)
        if value:
            return str(value)
    return "-"


def _write_docker_log(request: HttpRequest, node: Node, resource: str, operation: str, payload: dict, *, succeeded: bool = True):
    """保留实际操作及敏感读取的审计；普通成功资源列表不记录。"""
    if succeeded and operation in {"list", "stats", "info", "df", "version", "ps"}:
        return
    user_id = get_user_id_from_request(request)
    action_label = f"{resource}.{operation}"
    content = f"节点: {node.name}({node.uuid}) 操作: {action_label} 目标: {_audit_target(payload)}"
    if operation in READ_OPERATIONS:
        default_audit_publisher.write_access_log(user_id, request, "节点Docker管理", content)
    else:
        default_audit_publisher.write_audit(user_id, "执行Docker管理操作", "节点Docker管理", content)


def _resolve_registry_auth(payload: dict, resource: str, operation: str, node_uuid: str) -> dict | None:
    """根据 payload 中的仓库账户 ID 或镜像引用解析认证信息。

    优先使用显式指定的 registry_account_id，其次根据镜像引用自动匹配。

    Args:
        payload: 请求 payload。
        resource: 规范化后的资源类型。
        operation: 规范化后的操作类型。
        node_uuid: 目标节点 UUID。

    Returns:
        Docker AuthConfig 字典或 None。
    """
    # 仅在镜像拉取和容器创建时注入
    if not ((resource == "image" and operation == "pull") or (resource == "container" and operation == "create")):
        return None

    # 优先使用显式指定的仓库账户 ID
    account_id = payload.get("registry_account_id")
    if account_id:
        try:
            account_id = int(account_id)
        except (TypeError, ValueError):
            account_id = None
        if account_id:
            auth = resolve_registry_auth_by_account_id(account_id, node_uuid=str(node_uuid))
            if auth:
                return auth

    # 根据镜像引用自动匹配仓库账户
    repository = payload.get("repository", "")
    if not repository and resource == "container":
        repository = payload.get("image", "")
    if repository:
        auth = resolve_registry_auth_for_node(node_uuid, repository)
        if auth:
            return auth

    return None


def dispatch_docker_action(
        request: HttpRequest,
        node_uuid: str,
        resource: str,
        operation: str,
) -> HttpResponse:
    """规范化并派发 Docker 管理动作：权限裁决、payload 组装、RPC 下发与审计。"""
    node, error = _get_user_node(request, node_uuid)
    if error:
        return error
    if not _is_node_online(node):
        return api_fail(
            message=i18n_text(MSG_DOCKER_NODE_OFFLINE, fallback="节点未在线，无法执行Docker管理操作"),
            code="NODE_OFFLINE",
            http_status=503,
        )
    normalized_resource, normalized_operation, node_action = normalize_docker_action(resource, operation)
    if not node_action:
        return api_fail(message=i18n_text(MSG_DOCKER_ACTION_UNSUPPORTED, fallback="不支持的Docker管理操作"), http_status=400)
    user = get_user_by_id(get_user_id_from_request(request))
    if not user or not user_has_docker_permission(user, normalized_operation, node_uuid=node.uuid):
        return api_fail(
            message=i18n_text(MSG_DOCKER_PERM_DENIED, fallback="当前无Docker管理权限"),
            code="PERMISSION_DENIED",
            http_status=403
        )
    if request.method == "GET":
        payload = request.query_params.dict()
    else:
        payload = _load_json(request)
        if payload is None:
            return api_error(message=i18n_text(MSG_JSON_PARSE_FAILED, fallback="JSON解析失败"))
    request_id = payload.get("request_id") or str(uuid.uuid4())
    payload.update({
        "request_id": request_id,
        "resource": normalized_resource,
        "operation": normalized_operation,
    })
    # 镜像拉取和容器创建时，根据仓库账户 ID 或镜像引用自动注入 registry_auth
    # 前端发送的 registry_auth 视为不可信，统一由面板后端签发
    payload.pop("registry_auth", None)
    registry_auth = _resolve_registry_auth(payload, normalized_resource, normalized_operation, str(node.uuid))
    if registry_auth:
        payload["registry_auth"] = registry_auth
    # 容器创建时补齐内置仓库镜像的临时拉取凭证
    if normalized_resource == "container" and normalized_operation == "create":
        from src.apps.node_manager.services.docker_registry_auth import prepare_container_create_payload
        payload = prepare_container_create_payload(payload, creator=user)
    try:
        result = default_node_rpc.docker.dispatch_action(
            str(node.uuid),
            normalized_resource,
            normalized_operation,
            payload,
            actor_user_id=user.pk,
        )
    except GatewayRpcError as exc:
        status_code = 503 if exc.code == "NODE_OFFLINE" else (429 if exc.code == "NODE_BACKPRESSURE_LIMIT_EXCEEDED" else 502)
        return api_fail(
            message=exc.message or i18n_text(MSG_DOCKER_DISPATCH_FAILED, fallback="Docker管理操作调用失败"),
            code=exc.code or "DOCKER_RPC_FAILED",
            http_status=status_code,
            data={
                "ok": False,
                "request_id": request_id,
                "resource": normalized_resource,
                "operation": normalized_operation,
            },
        )
    except Exception as exc:
        Log.error(f"Docker管理动作 RPC 异常: {exc}")
        return api_fail(
            message=i18n_text(MSG_DOCKER_DISPATCH_FAILED, fallback="Docker管理操作下发失败"),
            code="DOCKER_RPC_ERROR",
            http_status=502,
            data={
                "ok": False,
                "request_id": request_id,
                "resource": normalized_resource,
                "operation": normalized_operation,
            },
        )
    _write_docker_log(request, node, normalized_resource, normalized_operation, payload, succeeded=bool(result.get("ok")))
    if not result.get("ok"):
        return api_fail(
            message=str(result.get("error") or result.get("message") or "Docker管理操作失败"),
            code=str(result.get("error_code") or "DOCKER_ACTION_FAILED"),
            data={
                "ok": False,
                "request_id": request_id,
                "resource": normalized_resource,
                "operation": normalized_operation,
                "result": result,
            },
        )
    return api_success(
        data={
            "ok": True,
            "request_id": request_id,
            "resource": normalized_resource,
            "operation": normalized_operation,
            "result": result,
        },
        message=i18n_text(MSG_DOCKER_DISPATCHED, fallback="Docker管理操作成功"),
    )


def docker_action(request: HttpRequest, node_uuid: str, resource: str, operation: str) -> HttpResponse:
    """
    向在线节点下发 Docker 管理动作。
    路径示例:
    - GET  /api/nodes/<uuid>/docker/container/list
    - POST /api/nodes/<uuid>/docker/container/start {"container": "..."}
    - POST /api/nodes/<uuid>/docker/config/update {"daemon_json": "..."}
    """
    return dispatch_docker_action(request, node_uuid, resource, operation)
