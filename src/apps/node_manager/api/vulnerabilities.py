"""节点漏洞源、扫描和发现的 HTTP 适配层。"""
from __future__ import annotations

from django.http import HttpRequest, HttpResponse

from src.apps.core.authz.service import default_authorization_service as authz
from src.apps.node_manager.models import Node, VulnerabilityFinding, VulnerabilityScan, VulnerabilitySource
from src.apps.node_manager.services.vulnerability_assessment import (
    VulnerabilityAssessmentError,
    VulnerabilityAssessmentService,
    VulnerabilityScanRequest,
    VulnerabilitySourceRequest,
    finding_to_dict,
    scan_to_dict,
    source_to_dict,
)
from src.apps.node_manager.utils.nodeUtil import is_node_available_for_user
from src.apps.user_manager.util.userUtils import get_user_by_id
from src.util.permissions import (
    PERM_EXECUTE_NODE_VULNERABILITY_SCAN,
    PERM_MANAGE_NODE_VULNERABILITY_SOURCES,
    PERM_VIEW_NODE_VULNERABILITIES,
)
from src.util.requestUtils import get_user_id_from_request
from src.util.response_serializers import api_fail, api_success


def _user(request: HttpRequest):
    """解析当前请求的操作者，未登录时抛出 VulnerabilityAssessmentError。"""
    user = get_user_by_id(get_user_id_from_request(request))
    if user is None:
        raise VulnerabilityAssessmentError("TOKEN_MISSING", "账户未登录", 403)
    return user


def _node(user, node_uuid: str, permission_code: str) -> Node:
    """解析目标节点并按指定动作权限码裁决。"""
    node = Node.objects.filter(uuid=node_uuid).first()
    if node is None:
        raise VulnerabilityAssessmentError("NODE_NOT_FOUND", "节点不存在", 404)
    if not is_node_available_for_user(user, node, permission_code=permission_code):
        raise VulnerabilityAssessmentError("PERMISSION_DENIED", "当前无权限访问该节点", 403)
    return node


def sources(request: HttpRequest) -> HttpResponse:
    """查询漏洞源列表（GET）或创建漏洞源（POST）。"""
    try:
        user = _user(request)
        if request.method == "GET":
            if not authz.check_user_permission(user, PERM_VIEW_NODE_VULNERABILITIES):
                raise VulnerabilityAssessmentError("PERMISSION_DENIED", "没有查看漏洞源的权限", 403)
            include_configuration = authz.check_user_permission(user, PERM_MANAGE_NODE_VULNERABILITY_SOURCES)
            return api_success(data={"items": [source_to_dict(item, include_configuration=include_configuration) for item in VulnerabilitySource.objects.order_by("provider_id")]})
        if not authz.check_user_permission(user, PERM_MANAGE_NODE_VULNERABILITY_SOURCES):
            raise VulnerabilityAssessmentError("PERMISSION_DENIED", "没有管理漏洞源的权限", 403)
        data = request.validated_data
        source = VulnerabilityAssessmentService.create_source(
            VulnerabilitySourceRequest(data["provider_id"], data["configuration"], data["enabled"]), actor=user,
        )
        return api_success(data=source_to_dict(source, include_configuration=True), http_status=201)
    except VulnerabilityAssessmentError as exc:
        return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)


def source_detail(request: HttpRequest, *, source_id: str) -> HttpResponse:
    """更新指定漏洞源。"""
    try:
        user = _user(request)
        if not authz.check_user_permission(user, PERM_MANAGE_NODE_VULNERABILITY_SOURCES):
            raise VulnerabilityAssessmentError("PERMISSION_DENIED", "没有管理漏洞源的权限", 403)
        data = request.validated_data
        source = VulnerabilityAssessmentService.update_source(
            source_id=source_id,
            request=VulnerabilitySourceRequest(data["provider_id"], data["configuration"], data["enabled"]),
            actor=user,
        )
        return api_success(data=source_to_dict(source, include_configuration=True))
    except VulnerabilityAssessmentError as exc:
        return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)


def scans(request: HttpRequest, *, node_uuid: str) -> HttpResponse:
    """查询节点漏洞扫描列表（GET）或发起扫描（POST）。"""
    try:
        user = _user(request)
        node = _node(user, node_uuid, PERM_VIEW_NODE_VULNERABILITIES)
        if request.method == "GET":
            rows = VulnerabilityScan.objects.filter(node=node).select_related("source").order_by("-created_at")[:100]
            return api_success(data={"items": [scan_to_dict(item) for item in rows]})
        if not is_node_available_for_user(user, node, permission_code=PERM_EXECUTE_NODE_VULNERABILITY_SCAN):
            raise VulnerabilityAssessmentError("PERMISSION_DENIED", "没有执行节点漏洞扫描的权限", 403)
        data = request.validated_data
        scan = VulnerabilityAssessmentService.request_scan(
            VulnerabilityScanRequest(str(node.uuid), str(data["source_id"]), data["idempotency_key"]), actor=user,
        )
        return api_success(data=scan_to_dict(scan), http_status=202)
    except VulnerabilityAssessmentError as exc:
        return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)


def scan_detail(request: HttpRequest, *, node_uuid: str, scan_id: str) -> HttpResponse:
    """查看漏洞扫描详情（含发现结果）。"""
    try:
        user = _user(request)
        node = _node(user, node_uuid, PERM_VIEW_NODE_VULNERABILITIES)
        scan = VulnerabilityScan.objects.select_related("source").filter(scan_id=scan_id, node=node).first()
        if scan is None:
            raise VulnerabilityAssessmentError("VULNERABILITY_SCAN_NOT_FOUND", "漏洞扫描不存在", 404)
        return api_success(data=scan_to_dict(scan, include_findings=True))
    except VulnerabilityAssessmentError as exc:
        return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)


def findings(request: HttpRequest, *, node_uuid: str) -> HttpResponse:
    """查询节点漏洞发现列表，支持按源、匹配状态与严重级别过滤。"""
    try:
        user = _user(request)
        node = _node(user, node_uuid, PERM_VIEW_NODE_VULNERABILITIES)
        data = request.validated_query_params
        rows = VulnerabilityFinding.objects.filter(node=node, scan__status=VulnerabilityScan.Status.SUCCEEDED).select_related("scan", "source")
        if data.get("source_id"):
            rows = rows.filter(source_id=data["source_id"])
        if data.get("match_status"):
            rows = rows.filter(match_status=data["match_status"])
        if data.get("severity"):
            rows = rows.filter(severity=data["severity"])
        return api_success(data={"items": [finding_to_dict(item) for item in rows.order_by("severity", "vulnerability_id", "package_name")[:500]]})
    except VulnerabilityAssessmentError as exc:
        return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)
