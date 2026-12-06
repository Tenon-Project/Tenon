from drf_spectacular.utils import extend_schema
from django.db import transaction
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from src.util.drf_serializers import EmptySerializer
from src.util.drf_views import SerializerAPIView
from src.util.logger import Log

from src.apps.core.authz.service import default_authorization_service as authz
from src.apps.group.manager.services.group_resolver import group_resolver

from src.apps.group.manager.serializers import (
    ClusterWorkspaceOverviewResponseSerializer,
    GroupCreateSerializer,
    GroupDeleteSerializer,
    GroupDetailResponseSerializer,
    GroupListQuerySerializer,
    GroupListResponseSerializer,
    GroupMessageResponseSerializer,
    GroupResolvedNodesResponseSerializer,
    GroupRulePreviewRequestSerializer,
    GroupRuleRequestSerializer,
    GroupRuleResponseSerializer,
    GroupTagListResponseSerializer,
    GroupUpdateSerializer,
)
from src.apps.group.manager.api import node_group


def _get_group_or_404(group_id: int):
    from src.apps.group.manager.models import Node_Group

    return Node_Group.objects.filter(id=group_id).first()


def _group_not_found_response():
    return Response({"code": 404, "message": "节点组不存在"}, status=404)


def _group_forbidden_response(message: str = "当前无权限访问该节点组"):
    return Response({"code": 403, "message": message}, status=403)


def _require_group_read_access(request, group):
    try:
        group_resolver.from_group(group, user=request.user)
    except PermissionError:
        return _group_forbidden_response()
    return None


def _require_group_rule_edit_access(request, group):
    if not authz.check_user_permission(request.user, "cluster.group.rule.edit"):
        return _group_forbidden_response("当前无权限编辑动态规则")
    return _require_group_read_access(request, group)


def _enqueue_group_resolution(group_id: int) -> None:
    from src.apps.workers.task_queue import TaskQueue

    try:
        TaskQueue.enqueue(
            queue="group_task",
            task_type="group.resolve_dynamic_group",
            payload={"group_id": group_id},
            idempotency_key=f"group.resolve_dynamic_group:{group_id}",
        )
    except Exception as exc:
        Log.warning(f"节点组 {group_id} 动态解析任务入队失败: {exc}")


class GroupListCreateAPIView(SerializerAPIView):
    query_serializer_classes = {"get": GroupListQuerySerializer}
    request_serializer_classes = {"post": GroupCreateSerializer}
    response_serializer_classes = {
        "get": GroupListResponseSerializer,
        "post": GroupMessageResponseSerializer,
    }

    @extend_schema(parameters=[GroupListQuerySerializer], responses=GroupListResponseSerializer)
    def get(self, request):
        return node_group.get_group_list(request)

    @extend_schema(request=GroupCreateSerializer, responses=GroupMessageResponseSerializer)
    def post(self, request):
        return node_group.create_group(request)


class GroupWorkspaceOverviewAPIView(SerializerAPIView):
    """集群工作区的跨集群只读态势总览。"""

    response_serializer_classes = {"get": ClusterWorkspaceOverviewResponseSerializer}

    @extend_schema(responses=ClusterWorkspaceOverviewResponseSerializer)
    def get(self, request):
        return node_group.get_workspace_overview(request)


class GroupDetailAPIView(SerializerAPIView):
    request_serializer_classes = {
        "put": GroupUpdateSerializer,
        "delete": GroupDeleteSerializer,
    }
    response_serializer_classes = {
        "get": GroupDetailResponseSerializer,
        "put": GroupMessageResponseSerializer,
        "delete": GroupMessageResponseSerializer,
    }

    @extend_schema(responses=GroupDetailResponseSerializer)
    def get(self, request, group_id):
        return node_group.get_group_by_id(request, group_id=group_id)

    @extend_schema(request=GroupUpdateSerializer, responses=GroupMessageResponseSerializer)
    def put(self, request, group_id):
        return node_group.edit_node_group(request, group_id=group_id)

    @extend_schema(request=GroupDeleteSerializer, responses=GroupMessageResponseSerializer)
    def delete(self, request, group_id):
        return node_group.del_group(request, group_id=group_id)


class GroupTagAPIView(SerializerAPIView):
    """节点组标签管理"""
    permission_classes = [IsAuthenticated]
    response_serializer_classes = {
        "get": GroupTagListResponseSerializer,
    }

    @extend_schema(responses=GroupTagListResponseSerializer)
    def get(self, request, group_id: int):
        from src.apps.node_manager.models import Node_Tag

        group = _get_group_or_404(group_id)
        if not group:
            return _group_not_found_response()
        denied = _require_group_read_access(request, group)
        if denied:
            return denied

        # 仅返回该组内节点拥有的 group 作用域标签，避免跨组泄露
        group_node_ids = group.node_memberships.values_list("node_id", flat=True)
        tags = Node_Tag.objects.filter(
            scope="group",
            tags__in=group_node_ids,
        ).distinct().order_by("id")
        data = [
            {
                "id": t.id,
                "tag_name": t.tag_name or "",
                "key": t.key,
                "value": t.value,
                "scope": t.scope,
            }
            for t in tags
        ]
        return Response({"code": 200, "data": {"tags": data}})


class GroupRuleAPIView(SerializerAPIView):
    """节点组动态规则管理"""
    permission_classes = [IsAuthenticated]
    request_serializer_classes = {
        "post": GroupRuleRequestSerializer,
        "put": GroupRuleRequestSerializer,
    }
    response_serializer_classes = {
        "get": GroupRuleResponseSerializer,
    }

    @extend_schema(responses=GroupRuleResponseSerializer)
    def get(self, request, group_id: int):
        from src.apps.group.manager.models import NodeGroupRule

        group = _get_group_or_404(group_id)
        if not group:
            return _group_not_found_response()
        denied = _require_group_read_access(request, group)
        if denied:
            return denied

        try:
            rule = group.dynamic_rule
        except NodeGroupRule.DoesNotExist:
            rule = None

        if rule:
            data = {
                "id": rule.id,
                "group_id": rule.group_id,
                "kind": rule.kind,
                "expression": rule.expression,
                "last_resolved_at": rule.last_resolved_at,
                "last_resolved_count": rule.last_resolved_count,
            }
        else:
            data = {
                "id": None,
                "group_id": group_id,
                "kind": "static",
                "expression": {},
                "last_resolved_at": None,
                "last_resolved_count": 0,
            }

        return Response({"code": 200, "data": data})

    @extend_schema(request=GroupRuleRequestSerializer, responses=GroupRuleResponseSerializer)
    def post(self, request, group_id: int):
        """创建动态规则"""
        from src.apps.group.manager.models import NodeGroupRule
        from src.apps.group.manager.services.rule_evaluator import validate_expression

        group = _get_group_or_404(group_id)
        if not group:
            return _group_not_found_response()
        denied = _require_group_rule_edit_access(request, group)
        if denied:
            return denied

        kind = request.validated_data["kind"]
        expression = request.validated_data.get("expression", {})

        if kind == "dynamic":
            ok, err = validate_expression(expression)
            if not ok:
                return Response({"code": 400, "message": f"规则表达式不合法: {err}"}, status=400)

        with transaction.atomic():
            rule, created = NodeGroupRule.objects.update_or_create(
                group=group,
                defaults={"kind": kind, "expression": expression},
            )
            transaction.on_commit(lambda: _enqueue_group_resolution(group.id))

        return Response({
            "code": 200,
            "data": {
                "id": rule.id,
                "group_id": rule.group_id,
                "kind": rule.kind,
                "expression": rule.expression,
                "last_resolved_at": rule.last_resolved_at,
                "last_resolved_count": rule.last_resolved_count,
            },
            "message": "规则已创建" if created else "规则已更新",
        })

    @extend_schema(request=GroupRuleRequestSerializer, responses=GroupRuleResponseSerializer)
    def put(self, request, group_id: int):
        """更新动态规则"""
        return self.post(request, group_id)


class GroupRuleResolveAPIView(SerializerAPIView):
    """手动触发节点组动态规则解析"""
    permission_classes = [IsAuthenticated]
    request_serializer_classes = {
        "post": EmptySerializer,
    }
    response_serializer_classes = {
        "post": GroupMessageResponseSerializer,
    }

    @extend_schema(request=EmptySerializer, responses=GroupMessageResponseSerializer)
    def post(self, request, group_id: int):
        group = _get_group_or_404(group_id)
        if not group:
            return _group_not_found_response()
        denied = _require_group_rule_edit_access(request, group)
        if denied:
            return denied

        with transaction.atomic():
            transaction.on_commit(lambda: _enqueue_group_resolution(group.id))
        return Response({"code": 200, "message": "规则解析已提交"})


class GroupRulePreviewAPIView(SerializerAPIView):
    """预览动态规则匹配结果，不持久化规则或解析结果。"""
    permission_classes = [IsAuthenticated]
    request_serializer_classes = {
        "post": GroupRulePreviewRequestSerializer,
    }

    @extend_schema(request=GroupRulePreviewRequestSerializer, responses=GroupResolvedNodesResponseSerializer)
    def post(self, request, group_id: int):
        from src.apps.group.manager.services.rule_evaluator import evaluate_condition, evaluate_rule, validate_expression
        from src.apps.node_manager.models import Node

        group = _get_group_or_404(group_id)
        if not group:
            return _group_not_found_response()
        # 规则预览会针对节点清单执行任意条件匹配，属于编辑流程的一部分；
        # 只读用户只能读取已物化的解析结果，不能借预览枚举其他节点。
        denied = _require_group_rule_edit_access(request, group)
        if denied:
            return denied

        expression = (request.validated_data or {}).get("expression")
        ok, err = validate_expression(expression)
        if not ok:
            return Response({"code": 400, "message": f"规则表达式不合法: {err}"}, status=400)

        def collect_matched_conditions(node, expr, tags):
            if not isinstance(expr, dict):
                return []
            if "all" in expr:
                matched = []
                for item in expr.get("all") or []:
                    matched.extend(collect_matched_conditions(node, item, tags))
                return matched
            if "any" in expr:
                matched = []
                for item in expr.get("any") or []:
                    if evaluate_rule(node, item, tags):
                        matched.extend(collect_matched_conditions(node, item, tags))
                return matched
            if "not" in expr:
                return []
            if evaluate_condition(node, expr, tags):
                return [expr]
            return []

        nodes = []
        # 预览只取前 100 条且仅选择展示字段，避免把全部节点读进内存
        preview_limit = 100
        qs = (
            Node.objects.select_related("node_baseinfo")
            .only(
                "uuid",
                "name",
                "node_baseinfo__system",
                "node_baseinfo__system_release",
                "node_baseinfo__architecture",
                "node_baseinfo__hostname",
            )
            .prefetch_related("tags")
            .order_by("name", "uuid")
        )
        truncated = False
        for node in qs:
            if len(nodes) >= preview_limit:
                truncated = True
                break
            tags = {tag.key: tag.value for tag in node.tags.all()}
            if not evaluate_rule(node, expression, tags):
                continue
            nodes.append({
                "uuid": str(node.uuid),
                "name": node.name,
                "matched_conditions": collect_matched_conditions(node, expression, tags),
            })
        return Response({"code": 200, "data": {"total": len(nodes), "nodes": nodes, "truncated": truncated}})


class GroupResolvedNodesAPIView(SerializerAPIView):
    """节点组已解析节点列表"""
    permission_classes = [IsAuthenticated]
    response_serializer_classes = {
        "get": GroupResolvedNodesResponseSerializer,
    }

    @extend_schema(responses=GroupResolvedNodesResponseSerializer)
    def get(self, request, group_id: int):
        from src.apps.group.manager.models import Node_Group, NodeGroupResolution, NodeGroupRule

        group = _get_group_or_404(group_id)
        if not group:
            return _group_not_found_response()
        denied = _require_group_read_access(request, group)
        if denied:
            return denied

        try:
            rule = group.dynamic_rule
            kind = rule.kind
            last_resolved_at = rule.last_resolved_at
        except NodeGroupRule.DoesNotExist:
            kind = "static"
            last_resolved_at = None

        resolutions = NodeGroupResolution.objects.filter(
            group=group
        ).select_related("node").order_by("-resolved_at")

        nodes = []
        for r in resolutions:
            nodes.append({
                "uuid": str(r.node.uuid),
                "name": r.node.name,
                "resolved_at": r.resolved_at,
                "source": r.source,
            })

        return Response({
            "code": 200,
            "data": {
                "nodes": nodes,
                "total": len(nodes),
                "last_resolved_at": last_resolved_at,
                "kind": kind,
            },
        })
