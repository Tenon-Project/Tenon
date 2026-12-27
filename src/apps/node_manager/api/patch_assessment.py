"""节点补丁基线与补丁评估的 REST 视图。"""
from __future__ import annotations

from django.http import HttpRequest, HttpResponse

from src.apps.core.authz.service import default_authorization_service as authz
from src.apps.node_manager.models import Node, NodePatchAssessment, PatchBaseline
from src.apps.node_manager.services.patch_assessment import PatchAssessmentError, PatchAssessmentService, PatchBaselineRequest, assessment_to_dict, baseline_to_dict
from src.apps.node_manager.utils.nodeUtil import is_node_available_for_user
from src.apps.user_manager.util.userUtils import get_user_by_id
from src.util.permissions import PERM_MANAGE_NODE_PATCH_BASELINE, PERM_VIEW_NODE_PATCH_ASSESSMENT
from src.util.requestUtils import get_user_id_from_request
from src.util.response_serializers import api_fail, api_success


def _user(request: HttpRequest):
    """解析当前请求的操作者，未登录时抛出 PatchAssessmentError。"""
    user = get_user_by_id(get_user_id_from_request(request))
    if user is None:
        raise PatchAssessmentError("TOKEN_MISSING", "账户未登录", 403)
    return user


def baselines(request: HttpRequest) -> HttpResponse:
    """查询补丁基线列表（GET）或创建补丁基线（POST）。"""
    try:
        user = _user(request)
        if request.method == "GET":
            if not authz.check_user_permission(user, PERM_VIEW_NODE_PATCH_ASSESSMENT):
                raise PatchAssessmentError("PERMISSION_DENIED", "没有查看补丁基线的权限", 403)
            return api_success(data={"items": [baseline_to_dict(item) for item in PatchBaseline.objects.order_by("name")]})
        if not authz.check_user_permission(user, PERM_MANAGE_NODE_PATCH_BASELINE):
            raise PatchAssessmentError("PERMISSION_DENIED", "没有管理补丁基线的权限", 403)
        data = request.validated_data
        baseline = PatchAssessmentService.create_baseline(PatchBaselineRequest(
            name=data["name"], description=data["description"], platform=data["platform"], package_manager=data["package_manager"],
            required_packages=tuple(data["required_packages"]), enabled=data["enabled"], prohibited_packages=tuple(data["prohibited_packages"]),
            target_group_ids=tuple(data["target_group_ids"]), required_tags=tuple(data["required_tags"]),
            minimum_kernel_version=data["minimum_kernel_version"], minimum_agent_version=data["minimum_agent_version"],
            os_support_ends_at=data["os_support_ends_at"], maintenance_grace_until=data["maintenance_grace_until"],
        ), actor=user)
        return api_success(data=baseline_to_dict(baseline), http_status=201)
    except PatchAssessmentError as exc:
        return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)


def posture(request: HttpRequest) -> HttpResponse:
    """返回当前用户可见节点的补丁态势；绝不以全局聚合绕过节点范围授权。"""
    try:
        user = _user(request)
        if not authz.check_user_permission(user, PERM_VIEW_NODE_PATCH_ASSESSMENT):
            raise PatchAssessmentError("PERMISSION_DENIED", "没有查看补丁态势的权限", 403)
        rows = NodePatchAssessment.objects.filter(package_snapshot__is_current=True).select_related("node", "node__group", "baseline", "package_snapshot").prefetch_related("node__group_memberships__group").order_by("baseline__name")
        visible = [row for row in rows if is_node_available_for_user(user, row.node, permission_code=PERM_VIEW_NODE_PATCH_ASSESSMENT)]
        totals = {"nodes": len({row.node_id for row in visible}), "assessments": len(visible), "compliant": 0, "noncompliant": 0, "unknown": 0, "reboot_required": 0, "os_support_ended": 0}
        baseline_rows: dict[str, dict[str, object]] = {}
        platform_counts: dict[str, int] = {}
        group_counts: dict[tuple[int, str], int] = {}
        finding_counts: dict[str, int] = {}
        reboot_nodes: set[str] = set()
        eol_nodes: set[str] = set()
        for row in visible:
            totals[row.status] += 1
            baseline = baseline_rows.setdefault(str(row.baseline_id), {"baseline_id": str(row.baseline_id), "name": row.baseline.name, "assessments": 0, "compliant": 0, "noncompliant": 0, "unknown": 0})
            baseline["assessments"] += 1
            baseline[row.status] += 1
            platform = row.package_snapshot.platform or "unknown"
            platform_counts[platform] = platform_counts.get(platform, 0) + 1
            group_values = {(membership.group_id, membership.group.name) for membership in row.node.group_memberships.all()}
            if row.node.group_id:
                group_values.add((row.node.group_id, row.node.group.name))
            for group_id, group_name in group_values or {(0, "未分组")}:
                key = (group_id, group_name)
                group_counts[key] = group_counts.get(key, 0) + 1
            if bool(row.summary.get("reboot_required")):
                reboot_nodes.add(str(row.node_id))
            if bool(row.summary.get("os_support_ended")):
                eol_nodes.add(str(row.node_id))
            for finding in row.findings:
                if isinstance(finding, dict) and isinstance(finding.get("status"), str):
                    status = finding["status"]
                    finding_counts[status] = finding_counts.get(status, 0) + 1
        totals["reboot_required"] = len(reboot_nodes)
        totals["os_support_ended"] = len(eol_nodes)
        totals["coverage_percent"] = round((totals["compliant"] / totals["assessments"] * 100) if totals["assessments"] else 0, 2)
        return api_success(data={"totals": totals, "baselines": list(baseline_rows.values()), "group_distribution": [{"group_id": group_id, "group_name": group_name, "count": count} for (group_id, group_name), count in sorted(group_counts.items(), key=lambda item: (item[0][1], item[0][0]))], "platform_distribution": [{"platform": key, "count": value} for key, value in sorted(platform_counts.items())], "finding_status_distribution": [{"status": key, "count": value} for key, value in sorted(finding_counts.items())]})
    except PatchAssessmentError as exc:
        return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)


def assessments(request: HttpRequest, *, node_uuid: str) -> HttpResponse:
    """查询节点补丁评估结果（GET）或按基线发起评估（POST）。"""
    try:
        user = _user(request)
        node = Node.objects.filter(uuid=node_uuid).first()
        if node is None:
            raise PatchAssessmentError("NODE_NOT_FOUND", "节点不存在", 404)
        if not is_node_available_for_user(user, node, permission_code=PERM_VIEW_NODE_PATCH_ASSESSMENT):
            raise PatchAssessmentError("PERMISSION_DENIED", "没有查看节点补丁态势的权限", 403)
        if request.method == "GET":
            rows = NodePatchAssessment.objects.filter(node=node, package_snapshot__is_current=True).order_by("baseline__name")
            return api_success(data={"items": [assessment_to_dict(row) for row in rows]})
        if not is_node_available_for_user(user, node, permission_code=PERM_MANAGE_NODE_PATCH_BASELINE):
            raise PatchAssessmentError("PERMISSION_DENIED", "没有执行补丁评估的权限", 403)
        assessment = PatchAssessmentService.assess_current(node_uuid=str(node.uuid), baseline_id=str(request.validated_data["baseline_id"]), actor=user)
        return api_success(data=assessment_to_dict(assessment), http_status=201)
    except PatchAssessmentError as exc:
        return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)
