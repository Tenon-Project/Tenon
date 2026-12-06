from drf_spectacular.utils import extend_schema
from django.db import transaction
from rest_framework.permissions import IsAuthenticated
from src.util.drf_views import SerializerAPIView
from src.util.response_serializers import api_fail, api_success

from src.apps.core.audit.publisher import default_audit_publisher
from src.apps.group.group_task.api import group_task
from src.apps.group.group_task.serializers import (
    GroupTaskBooleanResponseSerializer,
    GroupTaskCommandLegalSerializer,
    GroupTaskCreateSerializer,
    GroupTaskDetailResponseSerializer,
    GroupTaskDetailedResponseSerializer,
    GroupTaskEnableSerializer,
    GroupTaskListQuerySerializer,
    GroupTaskListResponseSerializer,
    GroupTaskMessageResponseSerializer,
    GroupTaskNodeResultQuerySerializer,
    GroupTaskResultDetailResponseSerializer,
    GroupTaskResultListResponseSerializer,
    GroupTaskResultDetailQuerySerializer,
    GroupTaskTreeResponseSerializer,
    GroupTaskUuidQuerySerializer,
    GroupTaskTrendQuerySerializer,
    GroupTaskTrendResponseSerializer,
    GroupTaskBatchDiffResponseSerializer,
    GroupTaskDependencySetSerializer,
    GroupTaskDependencyListResponseSerializer,
    GroupTaskDAGResponseSerializer,
)
from src.apps.group.group_task.services.aggregation_service import get_batch_diff, get_trend
from src.apps.group.group_task.services.access_service import (
    get_visible_batch,
    get_visible_task,
    visible_task_queryset,
    visible_task_uuids,
)
from src.apps.permission_manager.util.api_permission import api_permission
from src.apps.user_manager.util.userUtils import get_user_by_id
from src.util.permissions import PERM_CLUSTER_TASK
from src.util.requestUtils import get_user_id_from_request


def _request_user(request):
    return get_user_by_id(get_user_id_from_request(request))


def _task_not_found_response():
    return api_fail(
        message="任务不存在",
        code="TASK_NOT_FOUND",
        http_status=404,
    )


def _batch_not_found_response():
    return api_fail(
        message="批次不存在",
        code="BATCH_NOT_FOUND",
        http_status=404,
    )


class GroupTaskListCreateAPIView(SerializerAPIView):
    query_serializer_classes = {"get": GroupTaskListQuerySerializer}
    request_serializer_classes = {"post": GroupTaskCreateSerializer}
    response_serializer_classes = {
        "get": GroupTaskListResponseSerializer,
        "post": GroupTaskMessageResponseSerializer,
    }

    @extend_schema(parameters=[GroupTaskListQuerySerializer], responses=GroupTaskListResponseSerializer)
    def get(self, request):
        return group_task.get_list(request)

    @extend_schema(request=GroupTaskCreateSerializer, responses=GroupTaskMessageResponseSerializer)
    def post(self, request):
        return group_task.create_group_task(request)


class GroupTaskNamesAPIView(SerializerAPIView):
    response_serializer_class = GroupTaskTreeResponseSerializer

    @extend_schema(responses=GroupTaskTreeResponseSerializer)
    def get(self, request):
        return group_task.get_task_name(request)


class GroupTaskNodesAPIView(SerializerAPIView):
    query_serializer_classes = {"get": GroupTaskUuidQuerySerializer}
    response_serializer_class = GroupTaskTreeResponseSerializer

    @extend_schema(parameters=[GroupTaskUuidQuerySerializer], responses=GroupTaskTreeResponseSerializer)
    def get(self, request):
        return group_task.by_task_uuid_get_node(request)


class GroupTaskResultsAPIView(SerializerAPIView):
    query_serializer_classes = {"get": GroupTaskNodeResultQuerySerializer}
    response_serializer_class = GroupTaskResultListResponseSerializer

    @extend_schema(parameters=[GroupTaskNodeResultQuerySerializer], responses=GroupTaskResultListResponseSerializer)
    def get(self, request):
        return group_task.by_node_uuid_get_result(request)


class GroupTaskResultDetailAPIView(SerializerAPIView):
    query_serializer_classes = {"get": GroupTaskResultDetailQuerySerializer}
    response_serializer_class = GroupTaskResultDetailResponseSerializer

    @extend_schema(parameters=[GroupTaskResultDetailQuerySerializer], responses=GroupTaskResultDetailResponseSerializer)
    def get(self, request):
        return group_task.get_result_detail(request)


class GroupTaskCommandLegalAPIView(SerializerAPIView):
    request_serializer_classes = {"post": GroupTaskCommandLegalSerializer}
    response_serializer_classes = {"post": GroupTaskBooleanResponseSerializer}

    @extend_schema(request=GroupTaskCommandLegalSerializer, responses=GroupTaskBooleanResponseSerializer)
    def post(self, request):
        return group_task.command_legal(request)


class GroupTaskDetailAPIView(SerializerAPIView):
    request_serializer_classes = {"put": GroupTaskCreateSerializer}
    response_serializer_classes = {
        "get": GroupTaskDetailResponseSerializer,
        "put": GroupTaskMessageResponseSerializer,
        "delete": GroupTaskMessageResponseSerializer,
    }

    @extend_schema(responses=GroupTaskDetailResponseSerializer)
    def get(self, request, task_uuid):
        return group_task.get_task_by_uuid(request, task_uuid=task_uuid)

    @extend_schema(request=GroupTaskCreateSerializer, responses=GroupTaskMessageResponseSerializer)
    def put(self, request, task_uuid):
        return group_task.create_group_task(request, task_uuid=task_uuid)

    @extend_schema(request=None, responses=GroupTaskMessageResponseSerializer)
    def delete(self, request, task_uuid):
        return group_task.delete_by_uuid(request, task_uuid=task_uuid)


class GroupTaskDetailedAPIView(SerializerAPIView):
    response_serializer_class = GroupTaskDetailedResponseSerializer

    @extend_schema(responses=GroupTaskDetailedResponseSerializer)
    def get(self, request, task_uuid):
        return group_task.get_task_detailed(request, task_uuid=task_uuid)


class GroupTaskEnableAPIView(SerializerAPIView):
    request_serializer_classes = {"post": GroupTaskEnableSerializer}
    response_serializer_classes = {"post": GroupTaskMessageResponseSerializer}

    @extend_schema(request=GroupTaskEnableSerializer, responses=GroupTaskMessageResponseSerializer)
    def post(self, request, task_uuid):
        return group_task.change_enable(request, task_uuid=task_uuid)


class GroupTaskTrendAPIView(SerializerAPIView):
    permission_classes = [IsAuthenticated]
    query_serializer_classes = {"get": GroupTaskTrendQuerySerializer}
    response_serializer_class = GroupTaskTrendResponseSerializer

    @extend_schema(parameters=[GroupTaskTrendQuerySerializer], responses=GroupTaskTrendResponseSerializer)
    @api_permission(PERM_CLUSTER_TASK)
    def get(self, request, task_uuid):
        task = get_visible_task(_request_user(request), task_uuid)
        if not task:
            return _task_not_found_response()
        days = request.validated_query_params["days"]
        data = get_trend(str(task.uuid), days=days)
        return api_success(data=data)


class GroupTaskBatchDiffAPIView(SerializerAPIView):
    permission_classes = [IsAuthenticated]
    response_serializer_class = GroupTaskBatchDiffResponseSerializer

    @extend_schema(responses=GroupTaskBatchDiffResponseSerializer)
    @api_permission(PERM_CLUSTER_TASK)
    def get(self, request, batch_id):
        batch = get_visible_batch(_request_user(request), batch_id)
        if not batch:
            return _batch_not_found_response()
        data = get_batch_diff(batch)
        return api_success(data=data)


class TaskDependencyAPIView(SerializerAPIView):
    """任务依赖关系 CRUD"""
    permission_classes = [IsAuthenticated]
    request_serializer_classes = {"post": GroupTaskDependencySetSerializer, "put": GroupTaskDependencySetSerializer}
    response_serializer_classes = {
        "get": GroupTaskDependencyListResponseSerializer,
        "post": GroupTaskMessageResponseSerializer,
        "put": GroupTaskMessageResponseSerializer,
    }

    @extend_schema(responses=GroupTaskDependencyListResponseSerializer)
    @api_permission(PERM_CLUSTER_TASK)
    def get(self, request, task_uuid):
        from src.apps.group.group_task.services.dag_service import DAGService

        user = _request_user(request)
        task = get_visible_task(user, task_uuid)
        if not task:
            return _task_not_found_response()
        allowed_task_uuids = visible_task_uuids(user)

        upstream = DAGService.get_upstream_tasks(
            task,
            allowed_task_uuids=allowed_task_uuids,
        )
        downstream = DAGService.get_downstream_tasks(
            task,
            allowed_task_uuids=allowed_task_uuids,
        )
        return api_success(data={"upstream": upstream, "downstream": downstream})

    @extend_schema(request=GroupTaskDependencySetSerializer, responses=GroupTaskMessageResponseSerializer)
    @api_permission(PERM_CLUSTER_TASK)
    def put(self, request, task_uuid):
        """全量替换任务的上游依赖"""
        from src.apps.group.group_task.models import GroupTask, GroupTaskDependency
        from src.apps.group.group_task.services.dag_service import DAGService

        user = _request_user(request)
        actor_id = get_user_id_from_request(request)
        upstream_uuids = list(dict.fromkeys(
            str(item) for item in request.validated_data["upstream_uuids"]
        ))
        condition = request.validated_data.get("condition", "on_success")

        with transaction.atomic():
            task = get_visible_task(user, task_uuid, for_update=True)
            if not task:
                return _task_not_found_response()

            upstream_tasks = list(
                visible_task_queryset(
                    user,
                    GroupTask.objects.select_for_update(),
                ).filter(uuid__in=upstream_uuids)
            )
            existing = {str(item.uuid) for item in upstream_tasks}
            if existing != set(upstream_uuids):
                return _task_not_found_response()

            try:
                DAGService.validate_no_cycle(task, upstream_uuids)
            except ValueError as exc:
                return api_fail(
                    message=str(exc),
                    code="TASK_DEPENDENCY_CYCLE",
                    http_status=400,
                )

            GroupTaskDependency.objects.filter(downstream=task).delete()
            GroupTaskDependency.objects.bulk_create([
                GroupTaskDependency(
                    downstream=task,
                    upstream_id=upstream_uuid,
                    condition=condition,
                )
                for upstream_uuid in upstream_uuids
            ])
            transaction.on_commit(lambda: default_audit_publisher.write_audit(
                actor_id,
                "更新集群任务依赖",
                "集群任务",
                f"task：{task.uuid}",
            ))

        return api_success(message="依赖关系已更新")

    @extend_schema(request=None, responses=GroupTaskMessageResponseSerializer)
    @api_permission(PERM_CLUSTER_TASK)
    def delete(self, request, task_uuid):
        """清除任务的所有上游依赖"""
        from src.apps.group.group_task.models import GroupTaskDependency

        user = _request_user(request)
        actor_id = get_user_id_from_request(request)
        with transaction.atomic():
            task = get_visible_task(user, task_uuid, for_update=True)
            if not task:
                return _task_not_found_response()
            count, _ = GroupTaskDependency.objects.filter(downstream=task).delete()
            transaction.on_commit(lambda: default_audit_publisher.write_audit(
                actor_id,
                "清除集群任务依赖",
                "集群任务",
                f"task：{task.uuid}",
            ))
        return api_success(message=f"已清除 {count} 条上游依赖")


class TaskDAGAPIView(SerializerAPIView):
    """获取任务 DAG 拓扑"""
    permission_classes = [IsAuthenticated]
    response_serializer_class = GroupTaskDAGResponseSerializer

    @extend_schema(responses=GroupTaskDAGResponseSerializer)
    @api_permission(PERM_CLUSTER_TASK)
    def get(self, request, task_uuid):
        from src.apps.group.group_task.services.dag_service import DAGService

        user = _request_user(request)
        task = get_visible_task(user, task_uuid)
        if not task:
            return _task_not_found_response()
        return api_success(data=DAGService.get_subgraph(
            task,
            allowed_task_uuids=visible_task_uuids(user),
        ))
