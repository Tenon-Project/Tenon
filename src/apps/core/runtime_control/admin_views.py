"""Runtime 管理 API 视图：宿主/池清单、注册、撤销、排空与强制释放。"""

from __future__ import annotations

from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import AllowAny, BasePermission
from rest_framework.response import Response

from .config import (
    RUNTIME_ALLOWED_AGENT_DIGESTS,
    RUNTIME_CA_CERTIFICATE_FILE,
    RUNTIME_CA_PRIVATE_KEY_FILE,
    RUNTIME_FORCE_RELEASE_MINIMUM_OFFLINE_SECONDS,
    RUNTIME_GATEWAY_CERTIFICATE_SHA256,
    RUNTIME_GATEWAY_CONTROL_PORT,
    RUNTIME_GATEWAY_CONTROL_PUBLIC_HOST,
    RUNTIME_GATEWAY_CONTROL_TIMEOUT,
    RUNTIME_GATEWAY_CONTROL_URL,
    RUNTIME_GATEWAY_SERVER_NAME,
    RUNTIME_CONTROL_SECRET_FILE,
)
from .gateway_client import (
    GatewayManagementClient,
    load_control_secret,
)
from .enrollment import RuntimeEnrollmentService
from .host_recovery import (
    RuntimeHostRecoveryService,
)
from .inventory_service import (
    RuntimeInventoryConflict,
    RuntimeInventoryNotFound,
    RuntimeInventoryService,
)
from .serializers import (
    HostForceReleaseExecuteSerializer,
    HostForceReleaseRequestSerializer,
    RuntimeDrainSerializer,
    RuntimeEnrollmentTokenSerializer,
    RuntimeEnrollSerializer,
    RuntimeHostWriteSerializer,
    RuntimeHostRevokeSerializer,
    RuntimePoolWriteSerializer,
)


class HasRuntimeForceReleasePermission(BasePermission):
    """强制释放权限：超管或拥有 ``runtime.force_release`` 权限的用户。"""

    def has_permission(self, request, view) -> bool:
        """判断当前用户是否具备强制释放权限。

        Args:
            request: 当前请求对象。
            view: 目标视图。

        Returns:
            用户为超管或拥有 ``runtime.force_release`` 权限时返回 True，否则返回 False。
        """
        user = request.user
        if user is None:
            return False
        from src.apps.core.authz.service import default_authorization_service as authz

        return authz.is_superuser(user) or authz.check_user_permission(
            user,
            "runtime.force_release",
        )


class HasRuntimeManagePermission(BasePermission):
    """Runtime 管理权限：超管或拥有 ``runtime.manage`` 权限的用户。"""

    def has_permission(self, request, view) -> bool:
        """判断当前用户是否具备 Runtime 管理权限。

        Args:
            request: 当前请求对象。
            view: 目标视图。

        Returns:
            用户为超管或拥有 ``runtime.manage`` 权限时返回 True，否则返回 False。
        """
        user = request.user
        if user is None:
            return False
        from src.apps.core.authz.service import default_authorization_service as authz

        return authz.is_superuser(user) or authz.check_user_permission(
            user,
            "runtime.manage",
        )


def _service() -> RuntimeHostRecoveryService:
    """构造宿主强制释放恢复服务（注入网关客户端与最小离线秒数）。"""
    return RuntimeHostRecoveryService(
        gateway_client=GatewayManagementClient(
            base_url=RUNTIME_GATEWAY_CONTROL_URL,
            secret=load_control_secret(RUNTIME_CONTROL_SECRET_FILE),
            timeout_seconds=RUNTIME_GATEWAY_CONTROL_TIMEOUT,
        ),
        minimum_offline_seconds=RUNTIME_FORCE_RELEASE_MINIMUM_OFFLINE_SECONDS,
    )


def _inventory() -> RuntimeInventoryService:
    """构造 Runtime 清单服务（宿主/池/镜像/放置目标查询）。"""
    return RuntimeInventoryService()


def _gateway_client() -> GatewayManagementClient:
    """构造网关管理客户端（使用控制面 URL、密钥与超时配置）。"""
    return GatewayManagementClient(
        base_url=RUNTIME_GATEWAY_CONTROL_URL,
        secret=load_control_secret(RUNTIME_CONTROL_SECRET_FILE),
        timeout_seconds=RUNTIME_GATEWAY_CONTROL_TIMEOUT,
    )


def _enrollment_service() -> RuntimeEnrollmentService:
    """构造宿主注册服务（含 CA、agent digest 白名单与网关证书配置）。"""
    return RuntimeEnrollmentService(
        gateway_client=_gateway_client(),
        ca_certificate_file=RUNTIME_CA_CERTIFICATE_FILE,
        ca_private_key_file=RUNTIME_CA_PRIVATE_KEY_FILE,
        allowed_agent_digests=frozenset(RUNTIME_ALLOWED_AGENT_DIGESTS),
        gateway_server_name=RUNTIME_GATEWAY_SERVER_NAME,
        gateway_certificate_sha256=RUNTIME_GATEWAY_CERTIFICATE_SHA256,
        gateway_control_port=RUNTIME_GATEWAY_CONTROL_PORT,
        gateway_control_host=RUNTIME_GATEWAY_CONTROL_PUBLIC_HOST,
    )


def _enrollment_token_service() -> RuntimeEnrollmentService:
    """构造仅用于签发注册令牌的服务（不注入网关客户端）。"""
    return RuntimeEnrollmentService(
        gateway_client=object(),
        ca_certificate_file=RUNTIME_CA_CERTIFICATE_FILE,
        ca_private_key_file=RUNTIME_CA_PRIVATE_KEY_FILE,
        allowed_agent_digests=frozenset(RUNTIME_ALLOWED_AGENT_DIGESTS),
        gateway_server_name=RUNTIME_GATEWAY_SERVER_NAME,
        gateway_certificate_sha256=RUNTIME_GATEWAY_CERTIFICATE_SHA256,
        gateway_control_port=RUNTIME_GATEWAY_CONTROL_PORT,
        gateway_control_host=RUNTIME_GATEWAY_CONTROL_PUBLIC_HOST,
    )


def _inventory_error(error):
    """将清单服务异常映射为 HTTP 响应：NotFound 返回 404，其余返回 409。"""
    if isinstance(error, RuntimeInventoryNotFound):
        return Response({"detail": str(error)}, status=status.HTTP_404_NOT_FOUND)
    return Response({"detail": str(error)}, status=status.HTTP_409_CONFLICT)


@api_view(["GET"])
@permission_classes([HasRuntimeManagePermission])
def list_runtime_hosts(request):
    """列出所有 Runtime 宿主。"""
    return Response({"data": list(_inventory().list_hosts())})


@api_view(["GET"])
@permission_classes([HasRuntimeManagePermission])
def list_runtime_placement_targets(request):
    """列出可用的资源放置目标（节点组/固定节点/专用主机等）。"""
    return Response({"data": _inventory().list_placement_targets()})


@api_view(["GET"])
@permission_classes([HasRuntimeManagePermission])
def list_runtime_ready_images(request):
    """列出已就绪、可用于运行的镜像。"""
    return Response({"data": list(_inventory().list_ready_images())})


@api_view(["POST"])
@permission_classes([HasRuntimeManagePermission])
def create_runtime_host(request):
    """创建一个新的 Runtime 宿主。"""
    serializer = RuntimeHostWriteSerializer(data=request.data)
    serializer.is_valid(raise_exception=True)
    try:
        row = _inventory().create_host(
            serializer.validated_data,
            actor_user_id=int(request.user.id),
        )
    except (RuntimeInventoryNotFound, RuntimeInventoryConflict) as error:
        return _inventory_error(error)
    return Response({"data": row}, status=status.HTTP_201_CREATED)


@api_view(["POST"])
@permission_classes([HasRuntimeManagePermission])
def update_runtime_host(request, host_id):
    """更新指定 Runtime 宿主的配置。"""
    serializer = RuntimeHostWriteSerializer(data=request.data)
    serializer.is_valid(raise_exception=True)
    try:
        row = _inventory().update_host(
            str(host_id),
            serializer.validated_data,
            actor_user_id=int(request.user.id),
        )
    except (RuntimeInventoryNotFound, RuntimeInventoryConflict) as error:
        return _inventory_error(error)
    return Response({"data": row})


@api_view(["GET"])
@permission_classes([HasRuntimeManagePermission])
def get_runtime_host(request, host_id):
    """获取指定 Runtime 宿主的详情。"""
    try:
        row = _inventory().get_host(str(host_id))
    except RuntimeInventoryNotFound as error:
        return _inventory_error(error)
    return Response({"data": row})


@api_view(["POST"])
@permission_classes([HasRuntimeManagePermission])
def drain_runtime_host(request, host_id):
    """设置或取消指定宿主的排空状态（draining）。"""
    serializer = RuntimeDrainSerializer(data=request.data)
    serializer.is_valid(raise_exception=True)
    try:
        row = _inventory().drain_host(
            str(host_id),
            draining=serializer.validated_data["draining"],
            reason=serializer.validated_data["reason"],
            actor_user_id=int(request.user.id),
        )
    except (RuntimeInventoryNotFound, RuntimeInventoryConflict) as error:
        return _inventory_error(error)
    return Response({"data": row})


@api_view(["POST"])
@permission_classes([HasRuntimeManagePermission])
def issue_runtime_host_enrollment(request, host_id):
    """为指定宿主签发一次性注册令牌。"""
    serializer = RuntimeEnrollmentTokenSerializer(data=request.data)
    serializer.is_valid(raise_exception=True)
    try:
        row = _enrollment_token_service().issue_token(
            host_id=str(host_id),
            actor_user_id=int(request.user.id),
            ttl_seconds=serializer.validated_data["ttl_seconds"],
        )
    except ValueError as error:
        return Response({"detail": str(error)}, status=status.HTTP_400_BAD_REQUEST)
    except RuntimeError as error:
        return Response({"detail": str(error)}, status=status.HTTP_409_CONFLICT)
    return Response({"data": row}, status=status.HTTP_201_CREATED)


@api_view(["POST"])
@permission_classes([HasRuntimeManagePermission])
def revoke_runtime_host(request, host_id):
    """撤销指定宿主的凭证与证书。"""
    serializer = RuntimeHostRevokeSerializer(data=request.data)
    serializer.is_valid(raise_exception=True)
    try:
        row = _enrollment_service().revoke_host(
            host_id=str(host_id),
            actor_user_id=int(request.user.id),
            reason=serializer.validated_data["reason"],
        )
    except ValueError as error:
        return Response({"detail": str(error)}, status=status.HTTP_400_BAD_REQUEST)
    except RuntimeError:
        return Response(
            {"detail": "Runtime Host revocation failed"},
            status=status.HTTP_503_SERVICE_UNAVAILABLE,
        )
    return Response({"data": row})


@api_view(["POST"])
@permission_classes([AllowAny])
def enroll_runtime_host(request):
    """宿主注册入口：用令牌与 CSR 换取宿主证书并完成注册。"""
    serializer = RuntimeEnrollSerializer(data=request.data)
    serializer.is_valid(raise_exception=True)
    try:
        row = _enrollment_service().enroll(
            token=serializer.validated_data["token"],
            csr_pem=serializer.validated_data["csr_pem"],
            capability_value=serializer.validated_data["capability"],
        )
    except ValueError as error:
        return Response({"detail": str(error)}, status=status.HTTP_400_BAD_REQUEST)
    except RuntimeError:
        return Response(
            {"detail": "Runtime Host enrollment failed"},
            status=status.HTTP_503_SERVICE_UNAVAILABLE,
        )
    except Exception:
        return Response(
            {"detail": "Runtime Host enrollment failed"},
            status=status.HTTP_503_SERVICE_UNAVAILABLE,
        )
    return Response({"data": row})


@api_view(["GET"])
@permission_classes([HasRuntimeManagePermission])
def list_runtime_pools(request):
    """列出所有资源池。"""
    return Response({"data": list(_inventory().list_pools())})


@api_view(["POST"])
@permission_classes([HasRuntimeManagePermission])
def create_runtime_pool(request):
    """创建一个新的资源池。"""
    serializer = RuntimePoolWriteSerializer(data=request.data)
    serializer.is_valid(raise_exception=True)
    try:
        row = _inventory().create_pool(
            serializer.validated_data,
            actor_user_id=int(request.user.id),
        )
    except (RuntimeInventoryNotFound, RuntimeInventoryConflict) as error:
        return _inventory_error(error)
    return Response({"data": row}, status=status.HTTP_201_CREATED)


@api_view(["GET"])
@permission_classes([HasRuntimeManagePermission])
def get_runtime_pool(request, pool_id):
    """获取指定资源池的详情。"""
    try:
        row = _inventory().get_pool(str(pool_id))
    except RuntimeInventoryNotFound as error:
        return _inventory_error(error)
    return Response({"data": row})


@api_view(["POST"])
@permission_classes([HasRuntimeManagePermission])
def update_runtime_pool(request, pool_id):
    """更新指定资源池的配置。"""
    serializer = RuntimePoolWriteSerializer(data=request.data)
    serializer.is_valid(raise_exception=True)
    try:
        row = _inventory().update_pool(
            str(pool_id),
            serializer.validated_data,
            actor_user_id=int(request.user.id),
        )
    except (RuntimeInventoryNotFound, RuntimeInventoryConflict) as error:
        return _inventory_error(error)
    return Response({"data": row})


@api_view(["POST"])
@permission_classes([HasRuntimeManagePermission])
def drain_runtime_pool(request, pool_id):
    """设置或取消指定资源池的排空状态（draining）。"""
    serializer = RuntimeDrainSerializer(data=request.data)
    serializer.is_valid(raise_exception=True)
    try:
        row = _inventory().drain_pool(
            str(pool_id),
            draining=serializer.validated_data["draining"],
            reason=serializer.validated_data["reason"],
            actor_user_id=int(request.user.id),
        )
    except (RuntimeInventoryNotFound, RuntimeInventoryConflict) as error:
        return _inventory_error(error)
    return Response({"data": row})


def _operation(row) -> dict[str, object]:
    """将宿主恢复操作记录序列化为 API 响应字典。"""
    return {
        "id": str(row.id),
        "host_id": str(row.host_id),
        "host_instance_id": str(row.host_instance_id),
        "state": row.state,
        "approval_request_uuid": (
            str(row.approval_request_uuid)
            if row.approval_request_uuid is not None
            else None
        ),
        "released_lease_count": int(row.released_lease_count),
        "quarantined_at": (
            row.quarantined_at.isoformat() if row.quarantined_at else None
        ),
        "completed_at": row.completed_at.isoformat() if row.completed_at else None,
    }


@api_view(["POST"])
@permission_classes([HasRuntimeForceReleasePermission])
def request_host_force_release(request, host_id):
    """发起宿主强制释放请求（幂等，带原因与证据）。"""
    serializer = HostForceReleaseRequestSerializer(data=request.data)
    serializer.is_valid(raise_exception=True)
    try:
        row = _service().request_force_release(
            host_id=str(host_id),
            actor_user_id=int(request.user.id),
            idempotency_key=serializer.validated_data["idempotency_key"],
            reason=serializer.validated_data["reason"],
            evidence=dict(serializer.validated_data["evidence"]),
        )
        return Response({"data": _operation(row)}, status=status.HTTP_202_ACCEPTED)
    except ValueError as error:
        return Response({"detail": str(error)}, status=status.HTTP_400_BAD_REQUEST)
    except RuntimeError as error:
        return Response({"detail": str(error)}, status=status.HTTP_409_CONFLICT)


@api_view(["POST"])
@permission_classes([HasRuntimeForceReleasePermission])
def execute_host_force_release(request, operation_id):
    """执行已创建的宿主强制释放操作。"""
    serializer = HostForceReleaseExecuteSerializer(data=request.data)
    serializer.is_valid(raise_exception=True)
    try:
        row = _service().execute_force_release(
            operation_id=str(operation_id),
            actor_user_id=int(request.user.id),
        )
        return Response({"data": _operation(row)})
    except ValueError as error:
        return Response({"detail": str(error)}, status=status.HTTP_404_NOT_FOUND)
    except RuntimeError as error:
        return Response({"detail": str(error)}, status=status.HTTP_409_CONFLICT)


__all__ = [
    "HasRuntimeManagePermission",
    "HasRuntimeForceReleasePermission",
    "create_runtime_host",
    "create_runtime_pool",
    "drain_runtime_host",
    "drain_runtime_pool",
    "enroll_runtime_host",
    "execute_host_force_release",
    "get_runtime_host",
    "get_runtime_pool",
    "list_runtime_hosts",
    "list_runtime_placement_targets",
    "list_runtime_ready_images",
    "list_runtime_pools",
    "issue_runtime_host_enrollment",
    "request_host_force_release",
    "revoke_runtime_host",
    "update_runtime_host",
    "update_runtime_pool",
]
