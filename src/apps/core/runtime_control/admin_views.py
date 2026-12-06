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
    def has_permission(self, request, view) -> bool:
        user = request.user
        if user is None:
            return False
        from src.apps.core.authz.service import default_authorization_service as authz

        return authz.is_superuser(user) or authz.check_user_permission(
            user,
            "runtime.force_release",
        )


class HasRuntimeManagePermission(BasePermission):
    def has_permission(self, request, view) -> bool:
        user = request.user
        if user is None:
            return False
        from src.apps.core.authz.service import default_authorization_service as authz

        return authz.is_superuser(user) or authz.check_user_permission(
            user,
            "runtime.manage",
        )


def _service() -> RuntimeHostRecoveryService:
    return RuntimeHostRecoveryService(
        gateway_client=GatewayManagementClient(
            base_url=RUNTIME_GATEWAY_CONTROL_URL,
            secret=load_control_secret(RUNTIME_CONTROL_SECRET_FILE),
            timeout_seconds=RUNTIME_GATEWAY_CONTROL_TIMEOUT,
        ),
        minimum_offline_seconds=RUNTIME_FORCE_RELEASE_MINIMUM_OFFLINE_SECONDS,
    )


def _inventory() -> RuntimeInventoryService:
    return RuntimeInventoryService()


def _gateway_client() -> GatewayManagementClient:
    return GatewayManagementClient(
        base_url=RUNTIME_GATEWAY_CONTROL_URL,
        secret=load_control_secret(RUNTIME_CONTROL_SECRET_FILE),
        timeout_seconds=RUNTIME_GATEWAY_CONTROL_TIMEOUT,
    )


def _enrollment_service() -> RuntimeEnrollmentService:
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
    if isinstance(error, RuntimeInventoryNotFound):
        return Response({"detail": str(error)}, status=status.HTTP_404_NOT_FOUND)
    return Response({"detail": str(error)}, status=status.HTTP_409_CONFLICT)


@api_view(["GET"])
@permission_classes([HasRuntimeManagePermission])
def list_runtime_hosts(request):
    return Response({"data": list(_inventory().list_hosts())})


@api_view(["GET"])
@permission_classes([HasRuntimeManagePermission])
def list_runtime_placement_targets(request):
    return Response({"data": _inventory().list_placement_targets()})


@api_view(["GET"])
@permission_classes([HasRuntimeManagePermission])
def list_runtime_ready_images(request):
    return Response({"data": list(_inventory().list_ready_images())})


@api_view(["POST"])
@permission_classes([HasRuntimeManagePermission])
def create_runtime_host(request):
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
    try:
        row = _inventory().get_host(str(host_id))
    except RuntimeInventoryNotFound as error:
        return _inventory_error(error)
    return Response({"data": row})


@api_view(["POST"])
@permission_classes([HasRuntimeManagePermission])
def drain_runtime_host(request, host_id):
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
    return Response({"data": list(_inventory().list_pools())})


@api_view(["POST"])
@permission_classes([HasRuntimeManagePermission])
def create_runtime_pool(request):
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
    try:
        row = _inventory().get_pool(str(pool_id))
    except RuntimeInventoryNotFound as error:
        return _inventory_error(error)
    return Response({"data": row})


@api_view(["POST"])
@permission_classes([HasRuntimeManagePermission])
def update_runtime_pool(request, pool_id):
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
