"""配置漂移检测 API 视图。"""
from __future__ import annotations

from django.db.models import Count, Q
from drf_spectacular.utils import extend_schema

from src.util.drf_views import SerializerAPIView
from src.util.response_serializers import api_fail, api_success, i18n_text
from src.util.requestUtils import get_user_id_from_request
from src.util.pageUtils import DEFAULT_MAX_PAGE_SIZE

from src.apps.group.drift.models import (
    DriftBaseline,
    DriftFinding,
    DriftProbe,
    DriftProfile,
    DriftRun,
    DriftRunNodeStatus,
)
from src.apps.group.drift.permissions import MODULE_ID
from src.apps.group.drift.serializers import (
    BaselineRequestSerializer,
    DriftFindingListResponseSerializer,
    DriftMessageResponseSerializer,
    DriftProbeListResponseSerializer,
    DriftProfileListResponseSerializer,
    DriftProfileResponseSerializer,
    DriftRunDetailResponseSerializer,
    DriftRunListResponseSerializer,
    DriftRunResponseSerializer,
    FindingListQuerySerializer,
    ProbeCreateSerializer,
    ProbeUpdateSerializer,
    ProfileCreateSerializer,
    ProfileListQuerySerializer,
    ProfileUpdateSerializer,
    RunListQuerySerializer,
    RunTriggerSerializer,
)
from src.apps.core.authz.resource import default_resource_authz_service
from src.apps.group.drift.services.drift_service import DriftService
from src.apps.group.drift.services.probe_service import ProbeService
from src.apps.group.manager.models import Node_Group
from src.apps.node_manager.models import Node
from src.apps.permission_manager.util.api_permission import api_permission
from src.apps.user_manager.util.userUtils import get_user_by_id


def _run_visible_counts(run_ids: list[str], visible_node_qs) -> dict[str, dict[str, int]]:
    """按可见节点统计运行汇总数。

    运行列表/详情只展示调用方可见的节点明细，汇总计数必须来自同一可见范围，
    否则会出现「汇总 20 台漂移、明细只有 3 台」的自相矛盾展示。

    Args:
        run_ids: 需要统计的 DriftRun UUID 列表
        visible_node_qs: 调用方可见的节点查询集（已按节点权限过滤）

    Returns:
        以 run UUID 为键的 ``{"total_nodes", "total_findings", "drifted_nodes"}`` 映射
    """
    if not run_ids:
        return {}

    counts: dict[str, dict[str, int]] = {
        str(run_id): {"total_nodes": 0, "total_findings": 0, "drifted_nodes": 0}
        for run_id in run_ids
    }

    status_rows = (
        DriftRunNodeStatus.objects
        .filter(run_id__in=run_ids, node__in=visible_node_qs)
        .values("run_id")
        .annotate(total=Count("id"))
    )
    for row in status_rows:
        counts[str(row["run_id"])]["total_nodes"] = row["total"]

    finding_rows = (
        DriftFinding.objects
        .filter(run_id__in=run_ids, node__in=visible_node_qs)
        .values("run_id")
        .annotate(total=Count("id"), drifted=Count("node", distinct=True))
    )
    for row in finding_rows:
        bucket = counts[str(row["run_id"])]
        bucket["total_findings"] = row["total"]
        bucket["drifted_nodes"] = row["drifted"]

    return counts


def _visible_group_ids(request, perm: str = "drift.read") -> set[int]:
    user = get_user_by_id(get_user_id_from_request(request))
    if not user:
        return set()
    return set(default_resource_authz_service.filter_groups(user, perm).values_list("id", flat=True))


def _can_access_profile(request, profile: DriftProfile, perm: str = "drift.read") -> bool:
    user = get_user_by_id(get_user_id_from_request(request))
    if not user:
        return False
    if profile.group_id:
        return default_resource_authz_service.can_group(user, profile.group_id, perm)
    return profile.created_by_id == user.id or default_resource_authz_service._get_principal(user).is_superuser


class ProfileListCreateAPIView(SerializerAPIView):
    query_serializer_classes = {"get": ProfileListQuerySerializer}
    request_serializer_classes = {"post": ProfileCreateSerializer}
    response_serializer_classes = {
        "get": DriftProfileListResponseSerializer,
        "post": DriftProfileResponseSerializer,
    }

    @extend_schema(parameters=[ProfileListQuerySerializer], responses=DriftProfileListResponseSerializer)
    def get(self, request):
        """获取漂移检测配置列表"""
        params = request.validated_query_params or request.query_params
        page = int(params.get("page", 1))
        page_size = min(int(params.get("pageSize", 20)), DEFAULT_MAX_PAGE_SIZE)
        group_id = params.get("group_id")

        visible_gids = _visible_group_ids(request, "drift.read")
        qs = DriftProfile.objects.select_related("group", "created_by").prefetch_related("probes", "probes__baseline").filter(
            group_id__in=visible_gids
        ).order_by("-created_at")
        if group_id:
            if int(group_id) not in visible_gids:
                return api_fail(message="无权查看该集群的漂移配置", http_status=403)
            qs = qs.filter(group_id=group_id)
        total = qs.count()
        start = (page - 1) * page_size
        profiles = qs[start:start + page_size]

        items = []
        for p in profiles:
            items.append(_serialize_profile(p))

        return api_success(data={
            "maxPage": max(1, -(-total // page_size)),
            "currentPage": page,
            "list": items,
        })

    @extend_schema(request=ProfileCreateSerializer, responses=DriftProfileResponseSerializer)
    def post(self, request):
        """创建漂移检测配置"""
        data = request.validated_data
        name = data.get("name")
        group_id = data.get("group_id")
        enabled = data.get("enabled", True)
        interval_minutes = data.get("interval_minutes", 60)
        legacy_probes = data.get("probes") or []

        if not name or not group_id:
            return api_fail(message=i18n_text("MSG_PARAMS_INCOMPLETE", fallback="参数不完整"))

        try:
            group = Node_Group.objects.get(id=group_id)
        except Node_Group.DoesNotExist:
            return api_fail(message=i18n_text("MSG_GROUP_NOT_FOUND", fallback="集群不存在"))

        user = get_user_by_id(get_user_id_from_request(request))
        if not default_resource_authz_service.can_group(user, group.id, "drift.write"):
            return api_fail(message="无权在该集群创建漂移配置", http_status=403)
        profile = DriftProfile.objects.create(
            name=name,
            group=group,
            enabled=enabled,
            interval_minutes=interval_minutes,
            created_by=user,
        )
        _create_legacy_probes(profile, legacy_probes)

        return api_success(data=_serialize_profile(profile, include_probes=True), message="配置已创建")


class OrphanedProfileListView(SerializerAPIView):
    query_serializer_classes = {"get": ProfileListQuerySerializer}
    response_serializer_classes = {"get": DriftProfileListResponseSerializer}

    @extend_schema(parameters=[ProfileListQuerySerializer], responses=DriftProfileListResponseSerializer)
    @api_permission(f"{MODULE_ID}.read")
    def get(self, request):
        params = request.validated_query_params or request.query_params
        page = int(params.get("page", 1))
        page_size = min(int(params.get("pageSize", 20)), DEFAULT_MAX_PAGE_SIZE)
        qs = (
            DriftProfile.objects.select_related("group", "created_by")
            .prefetch_related("probes", "probes__baseline")
            .filter(Q(created_by__isnull=True) | Q(created_by__disable=True))
            .order_by("-created_at")
        )
        total = qs.count()
        start = (page - 1) * page_size
        items = [_serialize_profile(profile) for profile in qs[start:start + page_size]]
        return api_success(data={
            "maxPage": max(1, -(-total // page_size)),
            "currentPage": page,
            "list": items,
        })


class ProfileDetailAPIView(SerializerAPIView):
    request_serializer_classes = {"put": ProfileUpdateSerializer, "post": ProfileUpdateSerializer}
    response_serializer_classes = {
        "get": DriftProfileResponseSerializer,
        "put": DriftProfileResponseSerializer,
        "post": DriftProfileResponseSerializer,
        "delete": DriftMessageResponseSerializer,
    }

    @extend_schema(responses=DriftProfileResponseSerializer)
    def get(self, request, profile_uuid):
        """获取配置详情"""
        try:
            profile = DriftProfile.objects.select_related("group", "created_by").prefetch_related(
                "probes__baseline"
            ).get(uuid=profile_uuid)
        except DriftProfile.DoesNotExist:
            return api_fail(message=i18n_text("MSG_DRIFT_PROFILE_NOT_FOUND", fallback="配置不存在"))

        if not _can_access_profile(request, profile, "drift.read"):
            return api_fail(message="无权查看该漂移配置", http_status=403)
        return api_success(data=_serialize_profile(profile, include_probes=True))

    @extend_schema(request=ProfileUpdateSerializer, responses=DriftProfileResponseSerializer)
    def post(self, request, profile_uuid):
        """更新配置"""
        try:
            profile = DriftProfile.objects.get(uuid=profile_uuid)
        except DriftProfile.DoesNotExist:
            return api_fail(message=i18n_text("MSG_DRIFT_PROFILE_NOT_FOUND", fallback="配置不存在"))

        if not _can_access_profile(request, profile, "drift.write"):
            return api_fail(message="无权修改该漂移配置", http_status=403)

        data = request.data
        if "name" in data:
            profile.name = data["name"]
        if "enabled" in data:
            profile.enabled = data["enabled"]
        if "interval_minutes" in data:
            profile.interval_minutes = data["interval_minutes"]
        profile.save()

        return api_success(data=_serialize_profile(profile), message="配置已更新")

    @extend_schema(responses=DriftMessageResponseSerializer)
    def delete(self, request, profile_uuid):
        """删除配置"""
        try:
            profile = DriftProfile.objects.get(uuid=profile_uuid)
        except DriftProfile.DoesNotExist:
            return api_fail(message=i18n_text("MSG_DRIFT_PROFILE_NOT_FOUND", fallback="配置不存在"))

        if not _can_access_profile(request, profile, "drift.write"):
            return api_fail(message="无权删除该漂移配置", http_status=403)

        profile.delete()
        return api_success(message="配置已删除")


class ProbeListCreateAPIView(SerializerAPIView):
    request_serializer_classes = {"post": ProbeCreateSerializer}
    response_serializer_classes = {
        "get": DriftProbeListResponseSerializer,
        "post": DriftMessageResponseSerializer,
    }

    @extend_schema(responses=DriftProbeListResponseSerializer)
    def get(self, request, profile_uuid):
        """获取配置下的探针列表"""
        try:
            profile = DriftProfile.objects.prefetch_related("probes__baseline").get(uuid=profile_uuid)
        except DriftProfile.DoesNotExist:
            return api_fail(message=i18n_text("MSG_DRIFT_PROFILE_NOT_FOUND", fallback="配置不存在"))

        if not _can_access_profile(request, profile, "drift.read"):
            return api_fail(message="无权查看该漂移配置的探针", http_status=403)

        probes = [_serialize_probe(probe) for probe in profile.probes.all()]
        return api_success(data={
            "profile_uuid": str(profile.uuid),
            "list": probes,
        })

    @extend_schema(request=ProbeCreateSerializer, responses=DriftMessageResponseSerializer)
    def post(self, request, profile_uuid):
        """创建探针"""
        try:
            profile = DriftProfile.objects.get(uuid=profile_uuid)
        except DriftProfile.DoesNotExist:
            return api_fail(message=i18n_text("MSG_DRIFT_PROFILE_NOT_FOUND", fallback="配置不存在"))

        if not _can_access_profile(request, profile, "drift.write"):
            return api_fail(message="无权修改该漂移配置的探针", http_status=403)

        data = request.data
        try:
            probe = ProbeService.create_probe(
                profile=profile,
                name=data.get("name", ""),
                probe_type=data.get("probe_type", ""),
                config=data.get("config", {}),
                severity=data.get("severity", "warning"),
                comparator=data.get("comparator", "strict"),
            )
        except ValueError as e:
            return api_fail(message=str(e))

        return api_success(data={"uuid": str(probe.uuid)}, message="探针已创建")


class ProbeDetailAPIView(SerializerAPIView):
    request_serializer_classes = {"put": ProbeUpdateSerializer, "post": ProbeUpdateSerializer}
    response_serializer_classes = {
        "put": DriftMessageResponseSerializer,
        "post": DriftMessageResponseSerializer,
        "delete": DriftMessageResponseSerializer,
    }

    @extend_schema(request=ProbeUpdateSerializer, responses=DriftMessageResponseSerializer)
    def post(self, request, probe_uuid):
        """更新探针"""
        try:
            probe = DriftProbe.objects.select_related("profile").get(uuid=probe_uuid)
        except DriftProbe.DoesNotExist:
            return api_fail(message=i18n_text("MSG_DRIFT_PROBE_NOT_FOUND", fallback="探针不存在"))

        if not _can_access_profile(request, probe.profile, "drift.write"):
            return api_fail(message="无权修改该探针", http_status=403)

        data = request.data
        try:
            ProbeService.update_probe(
                probe,
                name=data.get("name"),
                config=data.get("config"),
                severity=data.get("severity"),
                comparator=data.get("comparator"),
            )
        except ValueError as e:
            return api_fail(message=str(e))

        return api_success(message="探针已更新")

    @extend_schema(responses=DriftMessageResponseSerializer)
    def delete(self, request, probe_uuid):
        """删除探针"""
        try:
            probe = DriftProbe.objects.select_related("profile").get(uuid=probe_uuid)
        except DriftProbe.DoesNotExist:
            return api_fail(message=i18n_text("MSG_DRIFT_PROBE_NOT_FOUND", fallback="探针不存在"))

        if not _can_access_profile(request, probe.profile, "drift.write"):
            return api_fail(message="无权删除该探针", http_status=403)

        ProbeService.delete_probe(probe)
        return api_success(message="探针已删除")


class BaselineRequestAPIView(SerializerAPIView):
    request_serializer_classes = {"post": BaselineRequestSerializer}
    response_serializer_classes = {"post": DriftMessageResponseSerializer}

    @extend_schema(request=BaselineRequestSerializer, responses=DriftMessageResponseSerializer)
    def post(self, request):
        """发起基线采集请求"""
        data = request.data
        probe_uuid = data.get("probe_uuid")
        node_uuid = data.get("node_uuid")

        if not probe_uuid or not node_uuid:
            return api_fail(message=i18n_text("MSG_PARAMS_INCOMPLETE", fallback="参数不完整"))

        try:
            probe = DriftProbe.objects.get(uuid=probe_uuid)
        except DriftProbe.DoesNotExist:
            return api_fail(message=i18n_text("MSG_DRIFT_PROBE_NOT_FOUND", fallback="探针不存在"))

        try:
            node = Node.objects.get(uuid=node_uuid)
        except Node.DoesNotExist:
            return api_fail(message=i18n_text("MSG_NODE_NOT_FOUND", fallback="节点不存在"))

        user = get_user_by_id(get_user_id_from_request(request))
        try:
            req = DriftService.set_baseline_from_node(probe=probe, node=node, actor=user)
        except PermissionError as e:
            return api_fail(message=str(e), code="PERMISSION_DENIED", http_status=403)
        except ValueError as e:
            return api_fail(message=str(e))

        return api_success(data={"request_uuid": str(req.uuid)}, message="基线采集请求已创建")


class RunListAPIView(SerializerAPIView):
    query_serializer_classes = {"get": RunListQuerySerializer}
    response_serializer_classes = {"get": DriftRunListResponseSerializer}

    @extend_schema(parameters=[RunListQuerySerializer], responses=DriftRunListResponseSerializer)
    def get(self, request):
        """获取运行列表"""
        params = request.validated_query_params or request.query_params
        page = int(params.get("page", 1))
        page_size = min(int(params.get("pageSize", 20)), DEFAULT_MAX_PAGE_SIZE)
        profile_uuid = params.get("profile_uuid")

        visible_gids = _visible_group_ids(request, "drift.read")
        qs = DriftRun.objects.select_related("profile", "triggered_by").filter(
            profile__group_id__in=visible_gids
        ).order_by("-started_at")
        if profile_uuid:
            qs = qs.filter(profile_id=profile_uuid)

        total = qs.count()
        start = (page - 1) * page_size
        runs = list(qs[start:start + page_size])

        actor = get_user_by_id(get_user_id_from_request(request))
        visible_node_qs = default_resource_authz_service.filter_nodes(actor, "node.view")
        visible_counts = _run_visible_counts([str(run.uuid) for run in runs], visible_node_qs)

        items = []
        for run in runs:
            items.append(_serialize_run(run, counts=visible_counts.get(str(run.uuid))))

        return api_success(data={
            "maxPage": max(1, -(-total // page_size)),
            "currentPage": page,
            "list": items,
        })


class RunTriggerAPIView(SerializerAPIView):
    request_serializer_classes = {"post": RunTriggerSerializer}
    response_serializer_classes = {"post": DriftRunResponseSerializer}

    @extend_schema(request=RunTriggerSerializer, responses=DriftRunResponseSerializer)
    def post(self, request):
        """触发漂移检测运行"""
        data = request.data
        profile_uuid = data.get("profile_uuid")

        if not profile_uuid:
            return api_fail(message=i18n_text("MSG_PARAMS_INCOMPLETE", fallback="参数不完整"))

        try:
            profile = DriftProfile.objects.get(uuid=profile_uuid)
        except DriftProfile.DoesNotExist:
            return api_fail(message=i18n_text("MSG_DRIFT_PROFILE_NOT_FOUND", fallback="配置不存在"))

        user = get_user_by_id(get_user_id_from_request(request))
        try:
            run = DriftService.start_run(profile=profile, actor=user)
        except PermissionError as e:
            return api_fail(message=str(e), code="PERMISSION_DENIED", http_status=403)
        except ValueError as e:
            return api_fail(message=str(e))

        return api_success(data=_serialize_run(run), message="漂移检测已触发")


class RunDetailAPIView(SerializerAPIView):
    response_serializer_classes = {"get": DriftRunDetailResponseSerializer}

    @extend_schema(responses=DriftRunDetailResponseSerializer)
    def get(self, request, run_uuid):
        """获取运行详情（含节点状态和发现）"""
        try:
            run = DriftRun.objects.select_related("profile", "triggered_by").get(uuid=run_uuid)
        except DriftRun.DoesNotExist:
            return api_fail(message=i18n_text("MSG_DRIFT_RUN_NOT_FOUND", fallback="运行记录不存在"))

        if not _can_access_profile(request, run.profile, "drift.read"):
            return api_fail(message="无权查看该漂移运行详情", http_status=403)

        actor = get_user_by_id(get_user_id_from_request(request))
        visible_node_qs = default_resource_authz_service.filter_nodes(actor, "node.view")
        visible_counts = _run_visible_counts([str(run.uuid)], visible_node_qs)

        data = _serialize_run(run, counts=visible_counts.get(str(run.uuid)))

        node_statuses = DriftRunNodeStatus.objects.filter(
            run=run, node__in=visible_node_qs
        ).select_related("node")
        data["node_statuses"] = []
        for ns in node_statuses:
            data["node_statuses"].append({
                "node_uuid": str(ns.node.uuid),
                "node_name": ns.node.name,
                "status": ns.status,
                "received_at": ns.received_at,
                "expected_at": ns.expected_at,
            })

        findings = DriftFinding.objects.filter(
            run=run, node__in=visible_node_qs
        ).select_related("node", "probe")
        data["findings"] = []
        for f in findings:
            data["findings"].append({
                "uuid": str(f.uuid),
                "node": {"uuid": str(f.node.uuid), "name": f.node.name},
                "probe": {"uuid": str(f.probe.uuid), "name": f.probe.name, "type": f.probe.probe_type},
                "baseline_value": f.baseline_value,
                "actual_value": f.actual_value,
                "severity": f.severity,
                "detected_at": f.detected_at,
            })

        return api_success(data=data)


class FindingListAPIView(SerializerAPIView):
    query_serializer_classes = {"get": FindingListQuerySerializer}
    response_serializer_classes = {"get": DriftFindingListResponseSerializer}

    @extend_schema(parameters=[FindingListQuerySerializer], responses=DriftFindingListResponseSerializer)
    def get(self, request):
        """获取漂移发现列表"""
        params = request.validated_query_params or request.query_params
        run_uuid = params.get("run_uuid")
        severity = params.get("severity")
        page = int(params.get("page", 1))
        page_size = min(int(params.get("pageSize", 20)), DEFAULT_MAX_PAGE_SIZE)

        if not run_uuid:
            return api_fail(message=i18n_text("MSG_PARAMS_INCOMPLETE", fallback="参数不完整"))

        try:
            run = DriftRun.objects.select_related("profile").get(uuid=run_uuid)
        except DriftRun.DoesNotExist:
            return api_fail(message=i18n_text("MSG_DRIFT_RUN_NOT_FOUND", fallback="运行记录不存在"))
        if not _can_access_profile(request, run.profile, "drift.read"):
            return api_fail(message="无权查看该漂移发现列表", http_status=403)

        actor = get_user_by_id(get_user_id_from_request(request))
        visible_node_qs = default_resource_authz_service.filter_nodes(actor, "node.view")
        qs = DriftFinding.objects.filter(run_id=run_uuid, node__in=visible_node_qs).select_related("node", "probe")
        if severity:
            qs = qs.filter(severity=severity)

        total = qs.count()
        start = (page - 1) * page_size
        findings = qs[start:start + page_size]

        items = []
        for f in findings:
            items.append({
                "uuid": str(f.uuid),
                "node": {"uuid": str(f.node.uuid), "name": f.node.name},
                "probe": {"uuid": str(f.probe.uuid), "name": f.probe.name, "type": f.probe.probe_type},
                "baseline_value": f.baseline_value,
                "actual_value": f.actual_value,
                "severity": f.severity,
                "detected_at": f.detected_at,
            })

        return api_success(data={
            "maxPage": max(1, -(-total // page_size)),
            "currentPage": page,
            "list": items,
        })


_LEGACY_PROBE_TYPE_MAP = {
    "config_file": "file_hash",
    "service_status": "service_status",
    "sysctl": "kernel_param",
}


def _create_legacy_probes(profile: DriftProfile, probe_names: list[str]) -> None:
    for raw_name in probe_names:
        probe_type = _LEGACY_PROBE_TYPE_MAP.get(str(raw_name), str(raw_name))
        if not probe_type:
            continue
        ProbeService.create_probe(
            profile=profile,
            name=probe_type,
            probe_type=probe_type,
            config={},
            severity="warning",
            comparator="strict",
        )

def _serialize_profile(profile: DriftProfile, include_probes: bool = False) -> dict:
    """序列化配置。"""
    creator = profile.created_by
    data = {
        "uuid": str(profile.uuid),
        "name": profile.name,
        "group": {"id": profile.group.id, "name": profile.group.name},
        "enabled": profile.enabled,
        "interval_minutes": profile.interval_minutes,
        "created_at": profile.created_at,
        "created_by": {
            "id": creator.id,
            "username": creator.userName,
            "real_name": creator.realName,
            "is_disabled": bool(creator.disable),
        } if creator else None,
        # 用 len(all()) 复用预取结果，避免额外发一次 COUNT
        "probe_count": len(profile.probes.all()),
    }
    if include_probes:
        probes = profile.probes.all()
        data["probes"] = [_serialize_probe(probe) for probe in probes]
    return data


def _serialize_probe(probe: DriftProbe) -> dict:
    probe_data = {
        "uuid": str(probe.uuid),
        "name": probe.name,
        "probe_type": probe.probe_type,
        "config": probe.config,
        "severity": probe.severity,
        "comparator": probe.comparator,
        "has_baseline": False,
    }
    # 优先读预取缓存，避免对每条探针再查一次 baseline
    prefetched = getattr(probe, "_prefetched_objects_cache", {})
    if 'baseline' in prefetched:
        baseline_list = prefetched['baseline']
        probe_data["has_baseline"] = len(baseline_list) > 0
    else:
        # 未预取时回退到单次查询
        try:
            probe_data["has_baseline"] = DriftBaseline.objects.filter(probe=probe).exists()
        except Exception:
            probe_data["has_baseline"] = False
    return probe_data


def _serialize_run(run: DriftRun, counts: dict[str, int] | None = None) -> dict:
    """序列化运行记录。

    Args:
        run: 运行记录
        counts: 可见范围统计覆盖值；为空时回落数据库中的全量计数
    """
    return {
        "uuid": str(run.uuid),
        "profile": {"uuid": str(run.profile.uuid), "name": run.profile.name},
        "status": run.status,
        "started_at": run.started_at,
        "completed_at": run.completed_at,
        "total_nodes": counts["total_nodes"] if counts else run.total_nodes,
        "total_findings": counts["total_findings"] if counts else run.total_findings,
        "drifted_nodes": counts["drifted_nodes"] if counts else run.drifted_nodes,
        "triggered_by": {
            "id": run.triggered_by.id,
            "user_name": run.triggered_by.userName,
        } if run.triggered_by else None,
    }
