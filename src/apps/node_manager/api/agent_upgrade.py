"""节点 Agent（客户端）升级的 HTTP API 视图：版本列表、单节点升级与批量升级。"""
import uuid
from django.http import HttpRequest, HttpResponse

from src.apps.auth.utils.otpUtils import verify_otp_for_request
from src.apps.node_manager.models import Node, NodeAgentUpgradeOperation
from src.apps.node_manager.services.agent_upgrade import AgentUpgradeError, AgentUpgradeRequest, AgentUpgradeService, operation_to_dict
from src.apps.node_manager.services.node_installer.artifacts import (
    latest_available_agent_version,
    list_available_agent_releases,
)
from src.apps.node_manager.utils.nodeUtil import is_node_available_for_user
from src.apps.user_manager.util.userUtils import get_user_by_id
from src.util.permissions import (
    PERM_EDIT_NODE,
    PERM_MANAGE_NODE_SYSTEM_MAINTENANCE,
    PERM_NODE_VIEW,
    PERM_VIEW_NODE_SYSTEM_MAINTENANCE,
)
from src.util.requestUtils import get_user_id_from_request
from src.util.response_serializers import api_fail, api_success


def list_releases(request: HttpRequest) -> HttpResponse:
    """返回可用的 Agent 版本与发布列表。"""
    user = get_user_by_id(get_user_id_from_request(request))
    if user is None:
        return api_fail(message="账户未登录", code="TOKEN_MISSING", http_status=403)
    releases = list_available_agent_releases()
    return api_success(data={
        "latest_version": latest_available_agent_version(),
        "releases": releases,
    })


def operations(request: HttpRequest, *, node_uuid: str) -> HttpResponse:
    """GET 返回节点 Agent 升级记录；POST 触发智能或手动升级。"""
    user = get_user_by_id(get_user_id_from_request(request))
    if user is None:
        return api_fail(message="账户未登录", code="TOKEN_MISSING", http_status=403)
    node = Node.objects.filter(uuid=node_uuid).first()
    if node is None:
        return api_fail(message="节点不存在", code="NODE_NOT_FOUND", http_status=404)
    if request.method == "GET":
        if not (
            is_node_available_for_user(user, node, permission_code=PERM_VIEW_NODE_SYSTEM_MAINTENANCE)
            or is_node_available_for_user(user, node, permission_code=PERM_EDIT_NODE)
            or is_node_available_for_user(user, node, permission_code=PERM_NODE_VIEW)
        ):
            return api_fail(message="没有查看 Agent 升级记录的权限", code="PERMISSION_DENIED", http_status=403)
        rows = NodeAgentUpgradeOperation.objects.filter(node=node).order_by("-created_at")[:50]
        return api_success(data={"items": [operation_to_dict(row) for row in rows]})
    if not is_node_available_for_user(user, node, permission_code=PERM_MANAGE_NODE_SYSTEM_MAINTENANCE):
        return api_fail(message="没有执行 Agent 升级的权限", code="PERMISSION_DENIED", http_status=403)
    data = request.validated_data
    mode = str(data.get("mode") or "").strip()
    channel = str(data.get("channel") or "").strip()
    if mode == "auto" or channel:
        code = str(data.get("code") or "")
        if not verify_otp_for_request(request, code):
            return api_fail(message="操作验证失败，请检查您的手机令牌", code="OTP_VERIFY_FAILED")
        idem_key = str(data.get("idempotency_key") or "").strip() or f"smart-upgrade-{uuid.uuid4().hex[:16]}"
        try:
            result = AgentUpgradeService.create_smart_upgrade(
                node_uuid=str(node.uuid),
                actor=user,
                idempotency_key=idem_key,
                target_version=str(data.get("target_version") or "").strip(),
                channel=channel or "auto",
                request=request,
            )
            return api_success(data=result, message="客户端升级任务已提交", http_status=202)
        except AgentUpgradeError as exc:
            return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)
    manual_command = AgentUpgradeRequest(
        target_version=str(data.get("target_version") or ""),
        source_url=str(data.get("source_url") or ""),
        source_sha256=str(data.get("source_sha256") or ""),
        requirements_url=str(data.get("requirements_url") or ""),
        requirements_sha256=str(data.get("requirements_sha256") or ""),
        wheelhouse_url=str(data.get("wheelhouse_url") or ""),
        wheelhouse_sha256=str(data.get("wheelhouse_sha256") or ""),
        idempotency_key=str(data.get("idempotency_key") or ""),
    )
    try:
        result = AgentUpgradeService.create(node_uuid=str(node.uuid), command=manual_command, actor=user)
        return api_success(data=operation_to_dict(result), http_status=202)
    except AgentUpgradeError as exc:
        return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)


def smart_upgrade(request: HttpRequest, *, node_uuid: str) -> HttpResponse:
    """对单个节点触发智能升级（需 OTP 校验）。"""
    user = get_user_by_id(get_user_id_from_request(request))
    if user is None:
        return api_fail(message="账户未登录", code="TOKEN_MISSING", http_status=403)
    node = Node.objects.filter(uuid=node_uuid).first()
    if node is None:
        return api_fail(message="节点不存在", code="NODE_NOT_FOUND", http_status=404)
    if not (
        is_node_available_for_user(user, node, permission_code=PERM_MANAGE_NODE_SYSTEM_MAINTENANCE)
        or is_node_available_for_user(user, node, permission_code=PERM_EDIT_NODE)
    ):
        return api_fail(message="没有执行 Agent 升级的权限", code="PERMISSION_DENIED", http_status=403)
    data = request.validated_data
    code = str(data.get("code") or "")
    if not verify_otp_for_request(request, code):
        return api_fail(message="操作验证失败，请检查您的手机令牌", code="OTP_VERIFY_FAILED")
    idem_key = str(data.get("idempotency_key") or "").strip() or f"smart-upgrade-{uuid.uuid4().hex[:16]}"
    try:
        result = AgentUpgradeService.create_smart_upgrade(
            node_uuid=str(node.uuid),
            actor=user,
            idempotency_key=idem_key,
            target_version=str(data.get("target_version") or "").strip(),
            channel=str(data.get("channel") or "auto").strip(),
            request=request,
        )
        return api_success(data=result, message="客户端升级任务已提交", http_status=202)
    except AgentUpgradeError as exc:
        return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)


def batch_upgrade(request: HttpRequest) -> HttpResponse:
    """对多个节点批量触发智能升级（需 OTP 校验），逐节点返回结果。"""
    user = get_user_by_id(get_user_id_from_request(request))
    if user is None:
        return api_fail(message="账户未登录", code="TOKEN_MISSING", http_status=403)
    data = request.validated_data
    requested_uuids = [str(raw or "").strip() for raw in (data.get("node_uuids") or []) if str(raw or "").strip()]
    target_nodes = list(Node.objects.filter(uuid__in=requested_uuids))
    if not any(
        is_node_available_for_user(user, node, permission_code=PERM_MANAGE_NODE_SYSTEM_MAINTENANCE)
        or is_node_available_for_user(user, node, permission_code=PERM_EDIT_NODE)
        for node in target_nodes
    ):
        return api_fail(message="当前无权限升级目标节点客户端", code="PERMISSION_DENIED", http_status=403)
    code = str(data.get("code") or "")
    if not verify_otp_for_request(request, code):
        return api_fail(message="操作验证失败，请检查您的手机令牌", code="OTP_VERIFY_FAILED")
    target_version = str(data.get("target_version") or "").strip()
    channel = str(data.get("channel") or "auto").strip()
    items: list[dict[str, object]] = []
    for raw_uuid in data.get("node_uuids") or []:
        node_id = str(raw_uuid or "").strip()
        node = Node.objects.filter(uuid=node_id).first()
        if node is None:
            items.append({"node_uuid": node_id, "status": "error", "error": "节点不存在"})
            continue
        if not (
            is_node_available_for_user(user, node, permission_code=PERM_MANAGE_NODE_SYSTEM_MAINTENANCE)
            or is_node_available_for_user(user, node, permission_code=PERM_EDIT_NODE)
        ):
            items.append({"node_uuid": str(node.uuid), "node_name": node.name, "status": "error", "error": "无升级权限"})
            continue
        try:
            res = AgentUpgradeService.create_smart_upgrade(
                node_uuid=str(node.uuid),
                actor=user,
                idempotency_key=f"batch-upgrade-{uuid.uuid4().hex[:16]}",
                target_version=target_version,
                channel=channel,
                request=request,
            )
            items.append({"node_uuid": str(node.uuid), "node_name": node.name, "status": "queued", **res})
        except AgentUpgradeError as exc:
            items.append({"node_uuid": str(node.uuid), "node_name": node.name, "status": "error", "error": exc.message, "code": exc.code})
    return api_success(data={"items": items}, message="批量客户端升级请求已处理", http_status=202)
