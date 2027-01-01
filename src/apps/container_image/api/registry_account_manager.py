"""Docker 镜像仓库账户管理业务逻辑。

提供仓库账户的 CRUD、验证、认证信息解析等功能。
密码使用 AES-256-GCM 对称加密存储，仅在 Panel→Node 服务端通道中解密传递。
"""
from __future__ import annotations

import re
import uuid
from datetime import datetime
from urllib.parse import urlsplit

import requests
from django.db import transaction
from django.db.models import Q as modelsQ
from django.utils import timezone

from src.apps.core.audit.publisher import default_audit_publisher
from src.apps.container_image.models import DockerRegistryAccount
from src.apps.container_image.utils.hub_proxy import HubProxySession, HUB_PROXY_SECRET_DOMAIN, hub_proxy_route
from src.apps.core.outbound.credentials import encrypt_pair
from src.apps.core.outbound.proxy import ProxyRoute, proxy_endpoint
from src.apps.container_image.utils.crypto import (
    decrypt_registry_password,
    encrypt_registry_password,
    mask_registry_password,
)
from src.apps.core.authz.service import default_authorization_service as authz
from src.apps.core.realtime.gateway_client import GatewayRpcError
from src.apps.core.validation.network_rules import SSRFBlockedError, assert_outbound_host
from src.apps.node_manager.models import Node
from src.apps.node_manager.rpc import default_docker_rpc
from src.apps.node_manager.utils.nodeUtil import get_node_by_uuid, is_node_available_for_user
from src.apps.user_manager.util.userUtils import get_user_by_id
from src.util.logger import Log
from src.util.messages import MSG_NOT_LOGGED_IN, MSG_PERMISSION_DENIED
from src.util.response_serializers import api_error, api_fail, api_success, i18n_text

REGISTRY_URL_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,511}$")
# Docker Hub 的多种等价地址
DOCKER_HUB_ALIASES = {"docker.io", "index.docker.io", "registry-1.docker.io"}
REGISTRY_VERIFY_TIMEOUT = (5, 10)


def _build_registry_sync_payload(node: Node) -> list[dict]:
    """构建发送给节点的仓库账户同步数据。

    收集全局账户和该节点专属账户，返回适合 docker:registry:sync payload 的列表。

    Args:
        node: 目标节点对象。

    Returns:
        账户字典列表，每个字典包含 registry_url、protocol、username、password、is_insecure。
    """
    accounts = DockerRegistryAccount.objects.filter(
        status="active"
    ).filter(
        modelsQ(scope="global") | modelsQ(scope="node", node=node)
    ).select_related("node")

    result: list[dict] = []
    for account in accounts:
        entry: dict = {
            "registry_url": account.registry_url,
            "protocol": account.protocol,
            "is_insecure": account.is_insecure,
        }
        if account.auth_enabled:
            entry["username"] = account.username
            entry["password"] = decrypt_registry_password(account.encrypted_password) if account.encrypted_password else ""
        result.append(entry)
    return result


def sync_registry_accounts_to_node(node_uuid: str) -> bool:
    """将仓库账户同步到指定节点。

    通过 NodeCommandBus 发送 docker:registry:sync 动作到节点，
    节点收到后会更新本地 daemon.json 和 ~/.docker/config.json。

    Args:
        node_uuid: 目标节点 UUID。

    Returns:
        是否成功发送。
    """
    try:
        node = get_node_by_uuid(node_uuid)
    except Exception:
        return False
    if not node:
        return False

    accounts_data = _build_registry_sync_payload(node)
    request_id = f"registry-sync-{node_uuid}-{uuid.uuid4().hex}"
    try:
        res = default_docker_rpc.registry_sync(
            node_uuid,
            accounts_data,
            request_id=request_id,
        )
        if not res.get("ok"):
            Log.warning(
                "仓库账户同步返回非成功状态: "
                f"node_uuid={node_uuid}, request_id={request_id}, "
                f"reason={res.get('error') or res.get('message')}"
            )
            return False
        return True
    except GatewayRpcError as e:
        Log.warning(f"仓库账户同步 RPC 失败: node_uuid={node_uuid}, code={e.code}, error={e.message}")
        return False
    except Exception as e:
        Log.warning(f"仓库账户同步到节点未完成: node_uuid={node_uuid}, error={e}")
        return False


def _sync_all_online_nodes() -> None:
    """将仓库账户同步到所有在线节点。

    用于全局账户变更后触发。
    """
    from src.apps.node_manager.models import Node_BaseInfo

    online_nodes = Node_BaseInfo.objects.filter(online=True).select_related("node")
    for base_info in online_nodes:
        if base_info.node:
            sync_registry_accounts_to_node(str(base_info.node.uuid))


def _normalize_registry_url(url: str) -> str:
    """标准化仓库地址：去除协议前缀，统一 Docker Hub 地址为 docker.io。

    Args:
        url: 原始仓库地址。

    Returns:
        标准化后的仓库主机地址。
    """
    url = (url or "").strip()
    if url.startswith("https://"):
        url = url[len("https://"):]
    elif url.startswith("http://"):
        url = url[len("http://"):]
    url = url.rstrip("/")
    if url in ("index.docker.io", "registry-1.docker.io"):
        url = "docker.io"
    return url


def _server_address_for_docker(registry_url: str, protocol: str) -> str:
    """生成 Docker AuthConfig 所需的 serveraddress 字段。

    Docker Engine 期望的格式：
    - Docker Hub: https://index.docker.io/v1/
    - 其他仓库: {protocol}://{host}

    Args:
        registry_url: 仓库地址。
        protocol: 协议名称（``http`` 或 ``https``）。

    Returns:
        Docker AuthConfig 格式的服务地址。
    """
    normalized = _normalize_registry_url(registry_url)
    if normalized in DOCKER_HUB_ALIASES or normalized == "docker.io":
        return "https://index.docker.io/v1/"
    return f"{protocol}://{normalized}"


def _validate_registry_url(registry_url: str) -> str:
    """校验仓库地址格式并返回标准化后的地址。

    Args:
        registry_url: 待校验的仓库地址。

    Returns:
        标准化后的仓库地址。

    Raises:
        ValueError: 仓库地址为空或格式不合法。
    """
    normalized = _normalize_registry_url(registry_url)
    if not normalized or not REGISTRY_URL_RE.match(normalized):
        raise ValueError("仓库地址格式不正确")
    return normalized


def _check_ssrf(registry_url: str) -> None:
    """检查仓库地址是否存在 SSRF 风险。

    Args:
        registry_url: 待校验的仓库地址。

    Raises:
        ValueError: 目标主机被出站安全规则拦截。
    """
    host = _normalize_registry_url(registry_url).split(":")[0]
    try:
        assert_outbound_host(host)
    except SSRFBlockedError as exc:
        raise ValueError(f"仓库地址不安全: {exc}") from exc


def _account_to_dict(account: DockerRegistryAccount, *, include_password: bool = False) -> dict:
    """将仓库账户模型转换为字典。

    Args:
        account: 仓库账户模型实例。
        include_password: 是否包含解密后的密码（仅用于 Panel→Node 注入，不暴露给前端）。

    Returns:
        账户信息字典。
    """
    result = {
        "id": account.id,
        "name": account.name,
        "registry_url": account.registry_url,
        "protocol": account.protocol,
        "auth_enabled": account.auth_enabled,
        "username": account.username,
        "password": mask_registry_password(account.encrypted_password) if not include_password else "",
        "proxy_url": account.proxy_url,
        "has_proxy_credentials": bool(account.encrypted_proxy_credentials),
        "is_default": account.is_default,
        "is_insecure": account.is_insecure,
        "scope": account.scope,
        "node_uuid": str(account.node.uuid) if account.node else None,
        "node_name": account.node.name if account.node else None,
        "status": account.status,
        "status_message": account.status_message,
        "last_verified_at": account.last_verified_at.isoformat() if account.last_verified_at else None,
        "created_at": account.created_at.isoformat() if account.created_at else None,
        "updated_at": account.updated_at.isoformat() if account.updated_at else None,
    }
    if include_password and account.auth_enabled and account.encrypted_password:
        result["password"] = decrypt_registry_password(account.encrypted_password)
    return result


def _get_registry_auth_config(account: DockerRegistryAccount) -> dict:
    """生成 Docker Engine API 所需的 AuthConfig 结构。

    Args:
        account: 仓库账户模型实例。

    Returns:
        Docker AuthConfig 字典，格式: {username, password, serveraddress}
    """
    serveraddress = _server_address_for_docker(account.registry_url, account.protocol)
    password = ""
    if account.auth_enabled and account.encrypted_password:
        password = decrypt_registry_password(account.encrypted_password)
    return {
        "username": account.username,
        "password": password,
        "serveraddress": serveraddress,
    }


def _verify_registry_connection(registry_url: str, protocol: str, username: str, password: str, *, proxy_route: ProxyRoute | None = None) -> tuple[bool, str]:
    """验证仓库连接和凭证有效性。

    使用 Docker Registry v2 API 的 /v2/ 端点进行验证。
    支持 Bearer token 认证流程（Docker Hub 等）和 Basic Auth（私有仓库）。

    Args:
        registry_url: 仓库地址。
        protocol: 协议 (http/https)。
        username: 用户名（可为空）。
        password: 密码（可为空）。

    Returns:
        (成功标志, 错误信息) 元组。
    """
    normalized = _normalize_registry_url(registry_url)
    # Docker Hub 使用 registry-1.docker.io 作为 API 端点
    api_host = normalized
    is_docker_hub = normalized in DOCKER_HUB_ALIASES
    if proxy_route and not is_docker_hub:
        return False, "Docker Hub 专用代理不能用于其他仓库"
    if is_docker_hub:
        api_host = "registry-1.docker.io"

    base_url = f"{'https' if is_docker_hub else protocol}://{api_host}"
    session = HubProxySession(proxy_route) if proxy_route else requests.Session()

    try:
        response = session.get(f"{base_url}/v2/", allow_redirects=not is_docker_hub, timeout=REGISTRY_VERIFY_TIMEOUT)

        if response.status_code == 200:
            # 无需认证或已认证成功
            return True, ""

        if response.status_code == 401:
            www_auth = response.headers.get("WWW-Authenticate", "")
            if not www_auth:
                return False, "仓库返回 401 但未提供认证方式"

            if www_auth.startswith("Bearer "):
                return _verify_bearer_auth(session, www_auth, base_url, username, password)
            elif www_auth.startswith("Basic "):
                if is_docker_hub:
                    return False, "Docker Hub 返回了非预期的认证方式"
                if not username or not password:
                    return False, "仓库需要 Basic 认证，请提供用户名和密码"
                response = session.get(
                    f"{base_url}/v2/",
                    auth=(username, password),
                    allow_redirects=True,
                    timeout=REGISTRY_VERIFY_TIMEOUT,
                )
                if response.status_code == 200:
                    return True, ""
                return False, f"认证失败，请检查用户名和密码"

        if response.status_code in (403, 404):
            return False, f"仓库不可访问 (HTTP {response.status_code})"

        return False, f"仓库返回异常状态码: {response.status_code}"

    except requests.ConnectionError:
        return False, "无法连接到仓库，请检查地址和网络"
    except requests.Timeout:
        return False, "连接仓库超时"
    except Exception as exc:
        Log.error(f"验证仓库连接异常: {exc}")
        return False, f"验证失败: {exc}"


def _verify_bearer_auth(
    session: requests.Session,
    www_auth: str,
    base_url: str,
    username: str,
    password: str,
) -> tuple[bool, str]:
    """验证 Bearer token 认证流程。

    Args:
        session: HTTP 会话。
        www_auth: WWW-Authenticate 头内容。
        base_url: 仓库基础 URL。
        username: 用户名。
        password: 密码。

    Returns:
        (成功标志, 错误信息) 元组。
    """
    challenge = _parse_www_authenticate(www_auth)
    realm = challenge.get("realm")
    if not realm:
        return False, "仓库认证信息不完整：缺少 realm"

    is_docker_hub = base_url == "https://registry-1.docker.io"
    if is_docker_hub:
        parsed = urlsplit(realm)
        if parsed.scheme != "https" or parsed.netloc != "auth.docker.io" or parsed.path != "/token":
            return False, "Docker Hub 返回了非官方的认证地址"

    service = challenge.get("service", "")
    scope = challenge.get("scope") or "repository:library/scratch:pull"

    params = {k: v for k, v in {"service": service, "scope": scope}.items() if v}
    auth = (username, password) if username and password else None

    try:
        token_response = session.get(realm, params=params, auth=auth, allow_redirects=not is_docker_hub, timeout=REGISTRY_VERIFY_TIMEOUT)
    except requests.ConnectionError:
        return False, "无法连接到认证服务器"
    except requests.Timeout:
        return False, "认证服务器连接超时"

    if token_response.status_code == 401:
        return False, "认证失败，请检查用户名和密码"
    if token_response.status_code >= 400:
        return False, f"认证服务器返回错误: {token_response.status_code}"

    token_data = token_response.json()
    token = token_data.get("token") or token_data.get("access_token")
    if not token:
        return False, "认证服务器未返回有效 token"

    retry_response = session.get(
        f"{base_url}/v2/",
        headers={"Authorization": f"Bearer {token}"},
        allow_redirects=not is_docker_hub,
        timeout=REGISTRY_VERIFY_TIMEOUT,
    )
    if retry_response.status_code == 200:
        return True, ""
    if retry_response.status_code == 401:
        return False, "Token 认证失败，权限不足"
    return False, f"Token 认证后返回异常状态码: {retry_response.status_code}"


def _parse_www_authenticate(header: str) -> dict:
    """解析 WWW-Authenticate 头。

    Args:
        header: HTTP ``WWW-Authenticate`` 响应头文本。

    Returns:
        包含认证方案和键值对参数的字典。
    """
    if not header:
        return {}
    scheme, _, params = header.partition(" ")
    parsed: dict[str, str] = {"scheme": scheme}
    current: list[str] = []
    in_quote = False
    pairs: list[str] = []
    for char in params:
        if char == '"':
            in_quote = not in_quote
        if char == "," and not in_quote:
            pairs.append("".join(current).strip())
            current = []
            continue
        current.append(char)
    if current:
        pairs.append("".join(current).strip())
    for pair in pairs:
        key, _, value = pair.partition("=")
        if key:
            parsed[key.strip()] = value.strip().strip('"')
    return parsed


def _require_permission(user, permission_code: str = "container_image.registry.manage") -> None:
    """检查用户是否拥有指定权限。

    Args:
        user: 当前用户对象。
        permission_code: 待校验的权限编码。

    Raises:
        PermissionError: 用户未登录或缺少所需权限。
    """
    if not user:
        raise PermissionError("账户未登录")
    if not authz.check_user_permission(user, permission_code):
        raise PermissionError("当前无权限管理仓库账户")


def list_registry_accounts(request, *, node_uuid: str | None = None) -> dict:
    """列出仓库账户。

    Args:
        request: HTTP 请求。
        node_uuid: 可选节点 UUID，筛选该节点的专属账户 + 全局账户。

    Returns:
        API 成功响应，data 为账户列表。
    """
    user_id = request.user_id
    user = get_user_by_id(user_id) if user_id else None
    if not user:
        return api_error(message=i18n_text(MSG_NOT_LOGGED_IN), code="TOKEN_MISSING", http_status=403)
    try:
        _require_permission(user)
    except PermissionError:
        return api_fail(message=i18n_text(MSG_PERMISSION_DENIED), code="PERMISSION_DENIED", http_status=403)

    qs = DockerRegistryAccount.objects.select_related("node", "creator")
    if node_uuid:
        qs = qs.filter(models_Q_scope_global_or_node(node_uuid))
    accounts = qs.order_by("-is_default", "name")
    return api_success(data=[_account_to_dict(a) for a in accounts])


def models_Q_scope_global_or_node(node_uuid: str):
    """构建全局或指定节点的 Q 查询。

    Args:
        node_uuid: 目标节点 UUID。

    Returns:
        匹配全局账户或该节点专属账户的 Django ``Q`` 对象。
    """
    from django.db.models import Q
    node = get_node_by_uuid(node_uuid)
    node_id = node.id if node else -1
    return Q(scope="global") | Q(scope="node", node_id=node_id)


def create_registry_account(request) -> dict:
    """创建仓库账户。

    Args:
        request: HTTP 请求，validated_data 包含账户信息。

    Returns:
        API 成功响应，data 为新创建的账户信息。
    """
    user_id = request.user_id
    user = get_user_by_id(user_id) if user_id else None
    if not user:
        return api_error(message=i18n_text(MSG_NOT_LOGGED_IN), code="TOKEN_MISSING", http_status=403)
    try:
        _require_permission(user)
    except PermissionError:
        return api_fail(message=i18n_text(MSG_PERMISSION_DENIED), code="PERMISSION_DENIED", http_status=403)

    data = request.validated_data
    name = str(data.get("name", "")).strip()
    registry_url = str(data.get("registry_url", "")).strip()
    protocol = str(data.get("protocol", "https")).strip()
    auth_enabled = bool(data.get("auth_enabled", False))
    username = str(data.get("username", "")).strip()
    password = str(data.get("password", "")).strip()
    scope = str(data.get("scope", "global")).strip()
    node_uuid = str(data.get("node_uuid", "")).strip() if data.get("node_uuid") else None
    is_insecure = bool(data.get("is_insecure", False))

    if not name:
        return api_fail(message="名称不能为空", code="VALIDATION_ERROR", http_status=400)
    try:
        registry_url = _validate_registry_url(registry_url)
    except ValueError as exc:
        return api_fail(message=str(exc), code="VALIDATION_ERROR", http_status=400)
    if protocol not in ("http", "https"):
        return api_fail(message="协议只能是 http 或 https", code="VALIDATION_ERROR", http_status=400)
    if scope not in ("global", "node"):
        return api_fail(message="作用域只能是 global 或 node", code="VALIDATION_ERROR", http_status=400)
    if auth_enabled and (not username or not password):
        return api_fail(message="启用认证时用户名和密码不能为空", code="VALIDATION_ERROR", http_status=400)
    if protocol == "http" and not is_insecure:
        return api_fail(message="HTTP 协议仓库需确认不安全标记", code="VALIDATION_ERROR", http_status=400)

    try:
        _check_ssrf(registry_url)
    except ValueError as exc:
        return api_fail(message=str(exc), code="VALIDATION_ERROR", http_status=400)

    node = None
    if scope == "node":
        if not node_uuid:
            return api_fail(message="节点作用域需指定节点", code="VALIDATION_ERROR", http_status=400)
        node = get_node_by_uuid(node_uuid)
        if not node:
            return api_fail(message="节点不存在", code="VALIDATION_ERROR", http_status=400)
        if not is_node_available_for_user(user, node):
            return api_fail(message="当前无权限操作该节点", code="PERMISSION_DENIED", http_status=403)

    if DockerRegistryAccount.objects.filter(name=name).exists():
        return api_fail(message="名称已存在", code="VALIDATION_ERROR", http_status=400)

    ok, msg = _verify_registry_connection(registry_url, protocol, username if auth_enabled else "", password if auth_enabled else "")
    status = "active" if ok else "failed"
    status_message = msg if not ok else ""

    encrypted_password = encrypt_registry_password(password) if auth_enabled and password else ""

    with transaction.atomic():
        account = DockerRegistryAccount.objects.create(
            name=name,
            registry_url=registry_url,
            protocol=protocol,
            username=username if auth_enabled else "",
            encrypted_password=encrypted_password,
            auth_enabled=auth_enabled,
            is_default=False,
            is_insecure=is_insecure,
            scope=scope,
            node=node,
            status=status,
            status_message=status_message,
            last_verified_at=timezone.now() if ok else None,
            creator=user,
        )

    default_audit_publisher.write_audit(
        user_id,
        "创建仓库账户",
        "容器镜像",
        f"名称: {name} 地址: {registry_url} 作用域: {scope}",
    )

    # 节点作用域账户创建后同步到对应节点
    if scope == "node" and node_uuid:
        transaction.on_commit(lambda: sync_registry_accounts_to_node(node_uuid))
    # 全局账户变更时同步所有在线节点
    elif scope == "global":
        transaction.on_commit(_sync_all_online_nodes)

    return api_success(data=_account_to_dict(account))


def get_registry_account_detail(request, *, account_id: int) -> dict:
    """获取仓库账户详情。

    Args:
        request: HTTP 请求。
        account_id: 账户 ID。

    Returns:
        API 成功响应，data 为账户详情。
    """
    user_id = request.user_id
    user = get_user_by_id(user_id) if user_id else None
    if not user:
        return api_error(message=i18n_text(MSG_NOT_LOGGED_IN), code="TOKEN_MISSING", http_status=403)
    try:
        _require_permission(user)
    except PermissionError:
        return api_fail(message=i18n_text(MSG_PERMISSION_DENIED), code="PERMISSION_DENIED", http_status=403)

    account = DockerRegistryAccount.objects.select_related("node", "creator").filter(id=account_id).first()
    if not account:
        return api_fail(message="仓库账户不存在", code="NOT_FOUND", http_status=404)
    return api_success(data=_account_to_dict(account))


def update_registry_account(request, *, account_id: int) -> dict:
    """更新仓库账户。

    Args:
        request: HTTP 请求。
        account_id: 账户 ID。

    Returns:
        API 成功响应，data 为更新后的账户信息。
    """
    user_id = request.user_id
    user = get_user_by_id(user_id) if user_id else None
    if not user:
        return api_error(message=i18n_text(MSG_NOT_LOGGED_IN), code="TOKEN_MISSING", http_status=403)
    try:
        _require_permission(user)
    except PermissionError:
        return api_fail(message=i18n_text(MSG_PERMISSION_DENIED), code="PERMISSION_DENIED", http_status=403)

    account = DockerRegistryAccount.objects.select_related("node").filter(id=account_id).first()
    if not account:
        return api_fail(message="仓库账户不存在", code="NOT_FOUND", http_status=404)
    data = request.validated_data
    if account.is_default:
        return _update_default_hub(account, data, user_id)
    if any(field in data for field in ("proxy_url", "proxy_username", "proxy_secret")):
        return api_fail(message="仅默认 Docker Hub 账户可配置专用代理", code="VALIDATION_ERROR", http_status=400)
    updated_fields: list[str] = []

    if "name" in data:
        new_name = str(data["name"]).strip()
        if new_name and new_name != account.name:
            if DockerRegistryAccount.objects.filter(name=new_name).exclude(id=account_id).exists():
                return api_fail(message="名称已存在", code="VALIDATION_ERROR", http_status=400)
            account.name = new_name
            updated_fields.append("name")

    if "registry_url" in data:
        try:
            new_url = _validate_registry_url(str(data["registry_url"]))
        except ValueError as exc:
            return api_fail(message=str(exc), code="VALIDATION_ERROR", http_status=400)
        try:
            _check_ssrf(new_url)
        except ValueError as exc:
            return api_fail(message=str(exc), code="VALIDATION_ERROR", http_status=400)
        if new_url != account.registry_url:
            account.registry_url = new_url
            updated_fields.append("registry_url")

    if "protocol" in data:
        new_protocol = str(data["protocol"]).strip()
        if new_protocol not in ("http", "https"):
            return api_fail(message="协议只能是 http 或 https", code="VALIDATION_ERROR", http_status=400)
        if new_protocol != account.protocol:
            account.protocol = new_protocol
            updated_fields.append("protocol")

    if "auth_enabled" in data:
        new_auth_enabled = bool(data["auth_enabled"])
        if new_auth_enabled != account.auth_enabled:
            account.auth_enabled = new_auth_enabled
            updated_fields.append("auth_enabled")

    if "username" in data:
        new_username = str(data["username"]).strip()
        if new_username != account.username:
            account.username = new_username
            updated_fields.append("username")

    if "password" in data:
        new_password = str(data["password"]).strip()
        if new_password:
            account.encrypted_password = encrypt_registry_password(new_password)
            updated_fields.append("encrypted_password")

    if "is_insecure" in data:
        new_insecure = bool(data["is_insecure"])
        if new_insecure != account.is_insecure:
            account.is_insecure = new_insecure
            updated_fields.append("is_insecure")

    if "scope" in data:
        new_scope = str(data["scope"]).strip()
        if new_scope not in ("global", "node"):
            return api_fail(message="作用域只能是 global 或 node", code="VALIDATION_ERROR", http_status=400)
        if new_scope != account.scope:
            account.scope = new_scope
            updated_fields.append("scope")

    if "node_uuid" in data:
        new_node_uuid = str(data["node_uuid"]).strip() if data["node_uuid"] else None
        new_node = None
        if new_node_uuid:
            new_node = get_node_by_uuid(new_node_uuid)
            if not new_node:
                return api_fail(message="节点不存在", code="VALIDATION_ERROR", http_status=400)
            if not is_node_available_for_user(user, new_node):
                return api_fail(message="当前无权限操作该节点", code="PERMISSION_DENIED", http_status=403)
        account.node = new_node
        updated_fields.append("node")

    # 如果认证相关字段变更，重新验证
    auth_changed = any(f in updated_fields for f in ("registry_url", "protocol", "auth_enabled", "username", "encrypted_password"))
    if auth_changed:
        verify_username = account.username if account.auth_enabled else ""
        verify_password = decrypt_registry_password(account.encrypted_password) if account.auth_enabled and account.encrypted_password else ""
        ok, msg = _verify_registry_connection(account.registry_url, account.protocol, verify_username, verify_password)
        account.status = "active" if ok else "failed"
        account.status_message = msg if not ok else ""
        account.last_verified_at = timezone.now() if ok else None

    if updated_fields or auth_changed:
        account.save()

    default_audit_publisher.write_audit(
        user_id,
        "更新仓库账户",
        "容器镜像",
        f"ID: {account_id} 名称: {account.name} 更新字段: {', '.join(updated_fields)}",
    )

    # 仓库账户变更后同步到相关节点
    if updated_fields or auth_changed:
        if account.scope == "node" and account.node:
            target_uuid = str(account.node.uuid)
            transaction.on_commit(lambda: sync_registry_accounts_to_node(target_uuid))
        elif account.scope == "global":
            transaction.on_commit(_sync_all_online_nodes)

    return api_success(data=_account_to_dict(account))


def _update_default_hub(account: DockerRegistryAccount, data: dict, user_id: int):
    """默认仓库的身份、协议和作用域固定，仅允许配置认证与专用代理。"""
    allowed = {"auth_enabled", "username", "password", "proxy_url", "proxy_username", "proxy_secret"}
    if set(data) - allowed or account.registry_url != "docker.io" or account.protocol != "https" or account.scope != "global":
        return api_fail(message="默认 Docker Hub 仓库地址、协议及作用域不可修改", code="VALIDATION_ERROR", http_status=400)

    old_proxy = account.proxy_url
    new_proxy = str(data.get("proxy_url", old_proxy)).strip()
    try:
        if new_proxy:
            proxy_endpoint(new_proxy)
        if "proxy_username" in data or "proxy_secret" in data:
            pair = (str(data.get("proxy_username", "")), str(data.get("proxy_secret", "")))
            if (pair[0] or pair[1]) and not new_proxy:
                raise ValueError("请先填写代理地址")
            account.encrypted_proxy_credentials = encrypt_pair(HUB_PROXY_SECRET_DOMAIN, pair)
        elif new_proxy != old_proxy or not new_proxy:
            # 换代理地址不得把旧代理密码自动发给不同的代理服务。
            account.encrypted_proxy_credentials = ""
        account.proxy_url = new_proxy

        old_username = account.username
        account.auth_enabled = bool(data.get("auth_enabled", account.auth_enabled))
        account.username = str(data.get("username", old_username)).strip()
        password = str(data.get("password", ""))
        if password:
            account.encrypted_password = encrypt_registry_password(password)
        elif account.username != old_username:
            account.encrypted_password = ""
        if account.auth_enabled and (not account.username or not account.encrypted_password):
            raise ValueError("启用 Docker Hub 认证时需填写用户名和 Token")
        route = hub_proxy_route(account)
        verify_username = account.username if account.auth_enabled else ""
        verify_password = decrypt_registry_password(account.encrypted_password) if account.auth_enabled else ""
    except ValueError as exc:
        return api_fail(message=str(exc), code="VALIDATION_ERROR", http_status=400)

    # 代理不通时仍保留用户配置，供后续手动重试；从不静默退回直连。
    ok, msg = _verify_registry_connection("docker.io", "https", verify_username, verify_password, proxy_route=route)
    account.status = "active" if ok else "failed"
    account.status_message = msg if not ok else ""
    account.last_verified_at = timezone.now() if ok else None
    account.save(update_fields=["auth_enabled", "username", "encrypted_password", "proxy_url", "encrypted_proxy_credentials", "status", "status_message", "last_verified_at", "updated_at"])
    default_audit_publisher.write_audit(user_id, "更新 Docker Hub 专用代理与认证", "容器镜像", "专用代理与认证配置已更新")
    return api_success(data=_account_to_dict(account))


def delete_registry_account(request, *, account_id: int) -> dict:
    """删除仓库账户。

    Args:
        request: HTTP 请求。
        account_id: 账户 ID。

    Returns:
        API 成功响应。
    """
    user_id = request.user_id
    user = get_user_by_id(user_id) if user_id else None
    if not user:
        return api_error(message=i18n_text(MSG_NOT_LOGGED_IN), code="TOKEN_MISSING", http_status=403)
    try:
        _require_permission(user)
    except PermissionError:
        return api_fail(message=i18n_text(MSG_PERMISSION_DENIED), code="PERMISSION_DENIED", http_status=403)

    account = DockerRegistryAccount.objects.filter(id=account_id).first()
    if not account:
        return api_fail(message="仓库账户不存在", code="NOT_FOUND", http_status=404)
    if account.is_default:
        return api_fail(message="默认仓库账户不可删除", code="VALIDATION_ERROR", http_status=400)

    account_name = account.name
    account_url = account.registry_url
    account_scope = account.scope
    account_node_uuid = str(account.node.uuid) if account.node else None
    account.delete()

    default_audit_publisher.write_audit(
        user_id,
        "删除仓库账户",
        "容器镜像",
        f"名称: {account_name} 地址: {account_url}",
    )

    if account_scope == "node" and account_node_uuid:
        transaction.on_commit(lambda: sync_registry_accounts_to_node(account_node_uuid))
    elif account_scope == "global":
        transaction.on_commit(_sync_all_online_nodes)

    return api_success(message="仓库账户已删除")


def verify_registry_account(request, *, account_id: int) -> dict:
    """验证仓库账户连接。

    Args:
        request: HTTP 请求。
        account_id: 账户 ID。

    Returns:
        API 成功响应，data 包含验证结果。
    """
    user_id = request.user_id
    user = get_user_by_id(user_id) if user_id else None
    if not user:
        return api_error(message=i18n_text(MSG_NOT_LOGGED_IN), code="TOKEN_MISSING", http_status=403)
    try:
        _require_permission(user)
    except PermissionError:
        return api_fail(message=i18n_text(MSG_PERMISSION_DENIED), code="PERMISSION_DENIED", http_status=403)

    account = DockerRegistryAccount.objects.filter(id=account_id).first()
    if not account:
        return api_fail(message="仓库账户不存在", code="NOT_FOUND", http_status=404)

    verify_username = account.username if account.auth_enabled else ""
    verify_password = decrypt_registry_password(account.encrypted_password) if account.auth_enabled and account.encrypted_password else ""

    try:
        route = hub_proxy_route(account)
        ok, msg = _verify_registry_connection(account.registry_url, account.protocol, verify_username, verify_password, proxy_route=route)
    except ValueError:
        ok, msg = False, "Docker Hub 专用代理配置无效"

    account.status = "active" if ok else "failed"
    account.status_message = msg if not ok else ""
    account.last_verified_at = timezone.now() if ok else None
    account.save(update_fields=["status", "status_message", "last_verified_at", "updated_at"])

    default_audit_publisher.write_audit(
        user_id,
        "验证仓库账户",
        "容器镜像",
        f"名称: {account.name} 地址: {account.registry_url} 结果: {'成功' if ok else '失败'}",
    )

    return api_success(data={
        "id": account.id,
        "success": ok,
        "message": msg,
        "status": account.status,
        "status_message": account.status_message,
        "last_verified_at": account.last_verified_at.isoformat() if account.last_verified_at else None,
    })


def resolve_registry_auth_for_node(node_uuid: str, registry_url: str) -> dict | None:
    """为节点拉取镜像解析认证信息。

    查找顺序：节点专属账户 → 全局账户 → None。

    Args:
        node_uuid: 节点 UUID。
        registry_url: 仓库地址（用于匹配账户）。

    Returns:
        Docker AuthConfig 字典或 None（无匹配账户）。
    """
    normalized = _normalize_registry_url(registry_url)

    node = None
    try:
        node = get_node_by_uuid(node_uuid)
    except Exception:
        pass
    if node:
        account = DockerRegistryAccount.objects.filter(
            scope="node", node=node, registry_url=normalized, auth_enabled=True, status="active",
        ).first()
        if account:
            return _get_registry_auth_config(account)

    account = DockerRegistryAccount.objects.filter(
        scope="global", registry_url=normalized, auth_enabled=True, status="active",
    ).first()
    if account:
        return _get_registry_auth_config(account)

    # Docker Hub 特殊处理：如果原始地址是 Docker Hub 别名，也尝试匹配
    if normalized in DOCKER_HUB_ALIASES:
        for alias in DOCKER_HUB_ALIASES:
            if alias == normalized:
                continue
            if node:
                account = DockerRegistryAccount.objects.filter(
                    scope="node", node=node, registry_url=alias, auth_enabled=True, status="active",
                ).first()
                if account:
                    return _get_registry_auth_config(account)
            account = DockerRegistryAccount.objects.filter(
                scope="global", registry_url=alias, auth_enabled=True, status="active",
            ).first()
            if account:
                return _get_registry_auth_config(account)

    return None


def resolve_registry_auth_by_account_id(account_id: int, *, node_uuid: str | None = None) -> dict | None:
    """根据账户 ID 解析认证信息。

    当传入 ``node_uuid`` 时，仅允许解析全局账户或绑定到该节点的专属账户，
    防止跨节点 IDOR 泄漏其他节点的私库明文凭据。

    Args:
        account_id: 仓库账户 ID。
        node_uuid: 可选的目标节点 UUID。

    Returns:
        Docker AuthConfig 字典或 None。
    """
    qs = DockerRegistryAccount.objects.filter(id=account_id, auth_enabled=True, status="active")
    if node_uuid is not None:
        qs = qs.filter(modelsQ(scope="global") | modelsQ(scope="node", node__uuid=str(node_uuid)))
    account = qs.first()
    if not account:
        return None
    return _get_registry_auth_config(account)


def get_registry_accounts_for_node(node_uuid: str) -> list[dict]:
    """获取节点可用的仓库账户列表（用于前端下拉选择）。

    返回全局账户 + 该节点专属账户。

    Args:
        node_uuid: 节点 UUID。

    Returns:
        账户信息列表（不含密码）。
    """
    qs = DockerRegistryAccount.objects.select_related("node").filter(status="active")
    node = get_node_by_uuid(node_uuid)
    if node:
        from django.db.models import Q
        qs = qs.filter(Q(scope="global") | Q(scope="node", node=node))
    else:
        qs = qs.filter(scope="global")
    return [_account_to_dict(a) for a in qs.order_by("-is_default", "name")]


def seed_default_docker_hub_account() -> None:
    """创建默认 Docker Hub 仓库账户（首次初始化时调用）。"""
    if DockerRegistryAccount.objects.filter(is_default=True).exists():
        return
    DockerRegistryAccount.objects.get_or_create(
        name="Docker Hub",
        defaults={
            "registry_url": "docker.io",
            "protocol": "https",
            "auth_enabled": False,
            "is_default": True,
            "is_insecure": False,
            "scope": "global",
            "status": "active",
            "status_message": "",
        },
    )
