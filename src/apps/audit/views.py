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
