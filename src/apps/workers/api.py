from __future__ import annotations

from drf_spectacular.utils import extend_schema

from src.apps.workers.dead_letter import DeadLetterQueue
from src.apps.workers.serializers import (
    WorkerDLQAckResponseSerializer,
    WorkerDLQListQuerySerializer,
    WorkerDLQListResponseSerializer,
    WorkerDLQRecordResponseSerializer,
    WorkerStatsResponseSerializer,
)
from src.apps.workers.services.monitoring import get_worker_stats
from src.apps.permission_manager.util.api_permission import api_permission
from src.util.permissions import PERM_MANAGE_PLUGINS
from src.util.drf_views import SerializerAPIView
from src.util.pageUtils import get_max_page
from src.util.response_serializers import api_fail, api_success, i18n_text


class WorkerStatsAPIView(SerializerAPIView):
    """返回 Worker 子系统运行态统计信息的 API 视图。"""

    response_serializer_class = WorkerStatsResponseSerializer

    @extend_schema(responses=WorkerStatsResponseSerializer)
    @api_permission(PERM_MANAGE_PLUGINS)
    def get(self, request):
        """返回有界的 Worker 运行态指标与队列统计。

        Args:
            request: 传入的 DRF 请求对象。

        Returns:
            包含 Worker 统计数据的 DRF 响应。
        """
        return api_success(data=get_worker_stats())


class WorkerDLQListAPIView(SerializerAPIView):
    """分页列出死信队列条目的 API 视图。"""

    query_serializer_classes = {"get": WorkerDLQListQuerySerializer}
    response_serializer_class = WorkerDLQListResponseSerializer

    @extend_schema(parameters=[WorkerDLQListQuerySerializer], responses=WorkerDLQListResponseSerializer)
    @api_permission(PERM_MANAGE_PLUGINS)
    def get(self, request):
        """分页返回死信队列中的失败任务列表。

        Args:
            request: 带有已校验 ``page`` 与 ``pageSize`` 查询参数的 DRF 请求对象。

        Returns:
            包含分页死信记录与页码元数据的 DRF 响应。
        """
        page = request.validated_query_params.get("page", 1)
        page_size = request.validated_query_params.get("pageSize", 50)
        total_count = DeadLetterQueue.count()
        max_page = get_max_page(total_count, page_size)
        current_page = page if max_page == 0 or page <= max_page else max_page
        return api_success(data={
            "list": DeadLetterQueue.list_page(current_page, page_size),
            "maxPage": max_page,
            "currentPage": current_page,
        })


class WorkerDLQDetailAPIView(SerializerAPIView):
    """查询单条死信队列记录的 API 视图。"""

    response_serializer_class = WorkerDLQRecordResponseSerializer

    @extend_schema(responses=WorkerDLQRecordResponseSerializer)
    @api_permission(PERM_MANAGE_PLUGINS)
    def get(self, request, task_id: str):
        """按任务 ID 获取单条死信记录详情。

        Args:
            request: 传入的 DRF 请求对象。
            task_id: 要查询的死信任务 ID。

        Returns:
            包含死信记录的 DRF 响应；记录不存在时返回 404 失败响应。
        """
        record = DeadLetterQueue.get(task_id)
        if not record:
            return api_fail(message=i18n_text("MSG_WORKER_DLQ_NOT_FOUND", fallback="失败任务不存在"), http_status=404)
        return api_success(data=record)


class WorkerDLQRetryAPIView(SerializerAPIView):
    """将死信队列中的失败任务重新入队的 API 视图。"""

    response_serializer_class = WorkerDLQRecordResponseSerializer

    @extend_schema(responses=WorkerDLQRecordResponseSerializer)
    @api_permission(PERM_MANAGE_PLUGINS)
    def post(self, request, task_id: str):
        """将死信任务重新入队以再次执行。

        Args:
            request: 传入的 DRF 请求对象。
            task_id: 要重放的死信任务 ID。

        Returns:
            包含更新后死信记录的 DRF 响应；记录不存在时返回 404 失败响应。
        """
        from src.apps.workers.execution import ExecutionBusy

        try:
            record = DeadLetterQueue.retry(task_id)
        except ExecutionBusy as exc:
            return api_fail(message=str(exc), http_status=409)
        if not record:
            return api_fail(message=i18n_text("MSG_WORKER_DLQ_NOT_FOUND", fallback="失败任务不存在"), http_status=404)
        return api_success(data=record, message=i18n_text("MSG_WORKER_DLQ_RETRYING", fallback="失败任务已标记为重试中"))


class WorkerDLQAckAPIView(SerializerAPIView):
    """确认并移除死信队列记录的 API 视图。"""

    response_serializer_class = WorkerDLQAckResponseSerializer

    @extend_schema(responses=WorkerDLQAckResponseSerializer)
    @api_permission(PERM_MANAGE_PLUGINS)
    def post(self, request, task_id: str):
        """确认死信任务并从死信队列移除。

        Args:
            request: 传入的 DRF 请求对象。
            task_id: 要确认的死信任务 ID。

        Returns:
            DRF 成功响应；记录不存在时返回 404 失败响应。
        """
        if not DeadLetterQueue.ack(task_id):
            return api_fail(message=i18n_text("MSG_WORKER_DLQ_NOT_FOUND", fallback="失败任务不存在"), http_status=404)
        return api_success(message=i18n_text("MSG_WORKER_DLQ_ACKED", fallback="失败任务已确认"))
