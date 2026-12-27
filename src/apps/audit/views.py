from drf_spectacular.utils import extend_schema
from src.util.drf_views import SerializerAPIView

from src.apps.audit.serializers import (
    AuditAccessPageResponseSerializer,
    AuditFileChangePageResponseSerializer,
    AuditLogQuerySerializer,
    AuditOperationPageResponseSerializer,
    AuditRegistryResponseSerializer,
    AuditSessionPageResponseSerializer,
    AuditSystemPageResponseSerializer,
)
from src.apps.audit.api import auditAndLogger
from src.apps.audit.services.registry_service import AuditRegistryService


from src.apps.audit.services import events
from src.apps.permission_manager.util.api_permission import api_permission
from src.util.api_i18n import get_request_locale
from src.util.permissions import PERM_VIEW_AUDIT
from src.util.response_serializers import api_success, api_error


@api_permission(PERM_VIEW_AUDIT)
def _events(request, event_id):
    """提供统一审计事件流分页列表或单条事件详情。

    Args:
        request: 携带已校验查询参数的已认证 HTTP 请求。
        event_id: 可选的用于详情查询的复合事件 ID。

    Returns:
        包含事件列表或详情的 API 成功响应，或 404 错误响应。
    """
    locale = get_request_locale(request)
    if event_id is None:
        return api_success(data=events.page(request.validated_query_params, locale))
    data = events.detail(event_id, locale)
    if not data:
        return api_error("审计事件不存在", http_status=404)
    return api_success(data=data)


class AuditEventsAPIView(SerializerAPIView):
    """暴露统一审计事件流与事件详情的 API 视图。"""

    query_serializer_classes = {"get": events.EventQuery}

    def get(self, request, event_id=None):
        """处理事件流或单条事件详情的 GET 请求。

        Args:
            request: 传入的 HTTP 请求。
            event_id: 可选的事件标识符路径参数。

        Returns:
            ``_events`` 返回的 API 响应。
        """
        return _events(request, event_id)


class AuditOperationsAPIView(SerializerAPIView):
    """查询操作审计记录列表的 API 视图。"""

    query_serializer_classes = {"get": AuditLogQuerySerializer}
    response_serializer_class = AuditOperationPageResponseSerializer

    @extend_schema(parameters=[AuditLogQuerySerializer], responses=AuditOperationPageResponseSerializer)
    def get(self, request):
        """处理分页查询操作审计日志的 GET 请求。

        Args:
            request: 传入的 HTTP 请求。

        Returns:
            分页操作审计 API 响应。
        """
        return auditAndLogger.getAudit(request)


class AuditRegistryAPIView(SerializerAPIView):
    """返回已注册审计分类、模块、动作与 Schema 的 API 视图。"""

    response_serializer_class = AuditRegistryResponseSerializer

    @extend_schema(responses=AuditRegistryResponseSerializer)
    def get(self, request):
        """处理获取审计注册元数据的 GET 请求。

        Args:
            request: 传入的 HTTP 请求。

        Returns:
            包含聚合审计注册元数据的 API 响应。
        """
        from src.util.response_serializers import api_success
        return api_success(data=AuditRegistryService.get_registry())


class AuditExportAPIView(SerializerAPIView):
    """将过滤后的操作审计记录导出为 CSV 的 API 视图。"""

    query_serializer_classes = {"get": AuditLogQuerySerializer}
    response_serializer_class = AuditOperationPageResponseSerializer

    @extend_schema(parameters=[AuditLogQuerySerializer])
    def get(self, request):
        """处理下载审计 CSV 导出的 GET 请求。

        Args:
            request: 传入的 HTTP 请求。

        Returns:
            CSV 流式响应或 API 错误响应。
        """
        return auditAndLogger.export_audit_csv(request)


class AuditAccessAPIView(SerializerAPIView):
    """查询访问日志记录列表的 API 视图。"""

    query_serializer_classes = {"get": AuditLogQuerySerializer}
    response_serializer_class = AuditAccessPageResponseSerializer

    @extend_schema(parameters=[AuditLogQuerySerializer], responses=AuditAccessPageResponseSerializer)
    def get(self, request):
        """处理分页查询访问日志的 GET 请求。

        Args:
            request: 传入的 HTTP 请求。

        Returns:
            分页访问日志 API 响应。
        """
        return auditAndLogger.getAccessLog(request)


class AuditFileChangesAPIView(SerializerAPIView):
    """查询文件变更日志记录列表的 API 视图。"""

    query_serializer_classes = {"get": AuditLogQuerySerializer}
    response_serializer_class = AuditFileChangePageResponseSerializer

    @extend_schema(parameters=[AuditLogQuerySerializer], responses=AuditFileChangePageResponseSerializer)
    def get(self, request):
        """处理分页查询文件变更日志的 GET 请求。

        Args:
            request: 传入的 HTTP 请求。

        Returns:
            分页文件变更日志 API 响应。
        """
        return auditAndLogger.getFileChangeLog(request)


class AuditSystemAPIView(SerializerAPIView):
    """查询系统日志记录列表的 API 视图。"""

    query_serializer_classes = {"get": AuditLogQuerySerializer}
    response_serializer_class = AuditSystemPageResponseSerializer

    @extend_schema(parameters=[AuditLogQuerySerializer], responses=AuditSystemPageResponseSerializer)
    def get(self, request):
        """处理分页查询系统日志的 GET 请求。

        Args:
            request: 传入的 HTTP 请求。

        Returns:
            分页系统日志 API 响应。
        """
        return auditAndLogger.getSystemLog(request)


class AuditUserSessionsAPIView(SerializerAPIView):
    """查询用户会话日志记录列表的 API 视图。"""

    query_serializer_classes = {"get": AuditLogQuerySerializer}
    response_serializer_class = AuditSessionPageResponseSerializer

    @extend_schema(parameters=[AuditLogQuerySerializer], responses=AuditSessionPageResponseSerializer)
    def get(self, request):
        """处理分页查询用户会话日志的 GET 请求。

        Args:
            request: 传入的 HTTP 请求。

        Returns:
            分页用户会话日志 API 响应。
        """
        return auditAndLogger.get_user_session_log(request)


class AuditNodeSessionsAPIView(SerializerAPIView):
    """查询节点会话日志记录列表的 API 视图。"""

    query_serializer_classes = {"get": AuditLogQuerySerializer}
    response_serializer_class = AuditSessionPageResponseSerializer

    @extend_schema(parameters=[AuditLogQuerySerializer], responses=AuditSessionPageResponseSerializer)
    def get(self, request):
        """处理分页查询节点会话日志的 GET 请求。

        Args:
            request: 传入的 HTTP 请求。

        Returns:
            分页节点会话日志 API 响应。
        """
        return auditAndLogger.get_node_session_log(request)
