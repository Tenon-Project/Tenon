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
    response_serializer_class = WorkerStatsResponseSerializer

    @extend_schema(responses=WorkerStatsResponseSerializer)
    @api_permission(PERM_MANAGE_PLUGINS)
    def get(self, request):
        return api_success(data=get_worker_stats())


class WorkerDLQListAPIView(SerializerAPIView):
    query_serializer_classes = {"get": WorkerDLQListQuerySerializer}
    response_serializer_class = WorkerDLQListResponseSerializer

    @extend_schema(parameters=[WorkerDLQListQuerySerializer], responses=WorkerDLQListResponseSerializer)
    @api_permission(PERM_MANAGE_PLUGINS)
    def get(self, request):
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
    response_serializer_class = WorkerDLQRecordResponseSerializer

    @extend_schema(responses=WorkerDLQRecordResponseSerializer)
    @api_permission(PERM_MANAGE_PLUGINS)
    def get(self, request, task_id: str):
        record = DeadLetterQueue.get(task_id)
        if not record:
            return api_fail(message=i18n_text("MSG_WORKER_DLQ_NOT_FOUND", fallback="失败任务不存在"), http_status=404)
        return api_success(data=record)


class WorkerDLQRetryAPIView(SerializerAPIView):
    response_serializer_class = WorkerDLQRecordResponseSerializer

    @extend_schema(responses=WorkerDLQRecordResponseSerializer)
    @api_permission(PERM_MANAGE_PLUGINS)
    def post(self, request, task_id: str):
        record = DeadLetterQueue.retry(task_id)
        if not record:
            return api_fail(message=i18n_text("MSG_WORKER_DLQ_NOT_FOUND", fallback="失败任务不存在"), http_status=404)
        return api_success(data=record, message=i18n_text("MSG_WORKER_DLQ_RETRYING", fallback="失败任务已标记为重试中"))


class WorkerDLQAckAPIView(SerializerAPIView):
    response_serializer_class = WorkerDLQAckResponseSerializer

    @extend_schema(responses=WorkerDLQAckResponseSerializer)
    @api_permission(PERM_MANAGE_PLUGINS)
    def post(self, request, task_id: str):
        if not DeadLetterQueue.ack(task_id):
            return api_fail(message=i18n_text("MSG_WORKER_DLQ_NOT_FOUND", fallback="失败任务不存在"), http_status=404)
        return api_success(message=i18n_text("MSG_WORKER_DLQ_ACKED", fallback="失败任务已确认"))
