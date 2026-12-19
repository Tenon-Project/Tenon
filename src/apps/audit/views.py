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
    locale = get_request_locale(request)
    if event_id is None:
        return api_success(data=events.page(request.validated_query_params, locale))
    data = events.detail(event_id, locale)
    if not data:
        return api_error("审计事件不存在", http_status=404)
    return api_success(data=data)


class AuditEventsAPIView(SerializerAPIView):
    query_serializer_classes = {"get": events.EventQuery}

    def get(self, request, event_id=None):
        return _events(request, event_id)


class AuditOperationsAPIView(SerializerAPIView):
    query_serializer_classes = {"get": AuditLogQuerySerializer}
    response_serializer_class = AuditOperationPageResponseSerializer

    @extend_schema(parameters=[AuditLogQuerySerializer], responses=AuditOperationPageResponseSerializer)
    def get(self, request):
        return auditAndLogger.getAudit(request)


class AuditRegistryAPIView(SerializerAPIView):
    response_serializer_class = AuditRegistryResponseSerializer

    @extend_schema(responses=AuditRegistryResponseSerializer)
    def get(self, request):
        from src.util.response_serializers import api_success
        return api_success(data=AuditRegistryService.get_registry())


class AuditExportAPIView(SerializerAPIView):
    query_serializer_classes = {"get": AuditLogQuerySerializer}
    response_serializer_class = AuditOperationPageResponseSerializer

    @extend_schema(parameters=[AuditLogQuerySerializer])
    def get(self, request):
        return auditAndLogger.export_audit_csv(request)


class AuditAccessAPIView(SerializerAPIView):
    query_serializer_classes = {"get": AuditLogQuerySerializer}
    response_serializer_class = AuditAccessPageResponseSerializer

    @extend_schema(parameters=[AuditLogQuerySerializer], responses=AuditAccessPageResponseSerializer)
    def get(self, request):
        return auditAndLogger.getAccessLog(request)


class AuditFileChangesAPIView(SerializerAPIView):
    query_serializer_classes = {"get": AuditLogQuerySerializer}
    response_serializer_class = AuditFileChangePageResponseSerializer

    @extend_schema(parameters=[AuditLogQuerySerializer], responses=AuditFileChangePageResponseSerializer)
    def get(self, request):
        return auditAndLogger.getFileChangeLog(request)


class AuditSystemAPIView(SerializerAPIView):
    query_serializer_classes = {"get": AuditLogQuerySerializer}
    response_serializer_class = AuditSystemPageResponseSerializer

    @extend_schema(parameters=[AuditLogQuerySerializer], responses=AuditSystemPageResponseSerializer)
    def get(self, request):
        return auditAndLogger.getSystemLog(request)


class AuditUserSessionsAPIView(SerializerAPIView):
    query_serializer_classes = {"get": AuditLogQuerySerializer}
    response_serializer_class = AuditSessionPageResponseSerializer

    @extend_schema(parameters=[AuditLogQuerySerializer], responses=AuditSessionPageResponseSerializer)
    def get(self, request):
        return auditAndLogger.get_user_session_log(request)


class AuditNodeSessionsAPIView(SerializerAPIView):
    query_serializer_classes = {"get": AuditLogQuerySerializer}
    response_serializer_class = AuditSessionPageResponseSerializer

    @extend_schema(parameters=[AuditLogQuerySerializer], responses=AuditSessionPageResponseSerializer)
    def get(self, request):
        return auditAndLogger.get_node_session_log(request)
