from drf_spectacular.utils import extend_schema
from src.util.drf_views import SerializerAPIView

from src.apps.dashboard.api import dashboard
from src.apps.dashboard.serializers import (
    DashboardConfigCreateSerializer,
    DashboardConfigResponseSerializer,
    DashboardConfigUpdateSerializer,
    DashboardCustomResponseSerializer,
    DashboardModuleDataResponseSerializer,
    DashboardNodesResponseSerializer,
    DashboardOverviewResponseSerializer,
    DashboardQuickStatsResponseSerializer,
    DashboardStatisticsResponseSerializer,
    DashboardTasksQuerySerializer,
    DashboardTasksResponseSerializer,
)
from src.apps.dashboard.modules import service as dashboard_service
from src.apps.dashboard.modules.validation import DashboardValidationError
from src.util.response_serializers import api_success, api_fail, i18n_text
from src.util.messages import MSG_DASHBOARD_OPERATION_FAILED


class DashboardOverviewAPIView(SerializerAPIView):
    response_serializer_class = DashboardOverviewResponseSerializer

    @extend_schema(responses=DashboardOverviewResponseSerializer)
    def get(self, request):
        return dashboard.get_overview(request)


class DashboardNodesAPIView(SerializerAPIView):
    response_serializer_class = DashboardNodesResponseSerializer

    @extend_schema(responses=DashboardNodesResponseSerializer)
    def get(self, request):
        return dashboard.get_node_list(request)


class DashboardStatisticsAPIView(SerializerAPIView):
    response_serializer_class = DashboardStatisticsResponseSerializer

    @extend_schema(responses=DashboardStatisticsResponseSerializer)
    def get(self, request):
        return dashboard.get_statistics(request)


class DashboardQuickStatsAPIView(SerializerAPIView):
    response_serializer_class = DashboardQuickStatsResponseSerializer

    @extend_schema(responses=DashboardQuickStatsResponseSerializer)
    def get(self, request):
        return dashboard.get_quick_stats(request)


class DashboardTasksAPIView(SerializerAPIView):
    query_serializer_classes = {"get": DashboardTasksQuerySerializer}
    response_serializer_class = DashboardTasksResponseSerializer

    @extend_schema(parameters=[DashboardTasksQuerySerializer], responses=DashboardTasksResponseSerializer)
    def get(self, request):
        return dashboard.get_tasks(request)


def _dashboard_error(exc, status=400):
    return api_fail(
        message=i18n_text(MSG_DASHBOARD_OPERATION_FAILED, fallback=str(exc), detail=str(exc)),
        http_status=status,
    )


class DashboardConfigsAPIView(SerializerAPIView):
    request_serializer_classes = {"post": DashboardConfigCreateSerializer}
    response_serializer_class = DashboardCustomResponseSerializer
    response_serializer_classes = {"post": DashboardConfigResponseSerializer}

    @extend_schema(responses=DashboardCustomResponseSerializer)
    def get(self, request):
        try:
            return api_success(data=dashboard_service.get_dashboard_payload(request))
        except DashboardValidationError as exc:
            return _dashboard_error(exc)

    @extend_schema(request=DashboardConfigCreateSerializer, responses=DashboardConfigResponseSerializer)
    def post(self, request):
        try:
            payload = request.validated_data
            config = dashboard_service.create_config(request, payload.get("name"))
            return api_success(data={
                "id": config.id,
                "name": config.name,
                "layout": config.layout,
                "isActive": config.is_active,
                "sortOrder": config.sort_order,
                "createdAt": config.created_at,
                "updatedAt": config.updated_at,
            })
        except DashboardValidationError as exc:
            return _dashboard_error(exc)


class DashboardConfigDetailAPIView(SerializerAPIView):
    request_serializer_classes = {"put": DashboardConfigUpdateSerializer}
    response_serializer_class = DashboardConfigResponseSerializer

    @extend_schema(request=DashboardConfigUpdateSerializer, responses=DashboardConfigResponseSerializer)
    def put(self, request, config_id):
        try:
            config = dashboard_service.update_config(request, config_id, request.validated_data)
            return api_success(data={
                "id": config.id,
                "name": config.name,
                "layout": config.layout,
                "isActive": config.is_active,
                "sortOrder": config.sort_order,
                "createdAt": config.created_at,
                "updatedAt": config.updated_at,
            })
        except DashboardValidationError as exc:
            return _dashboard_error(exc)

    @extend_schema(responses=DashboardCustomResponseSerializer)
    def delete(self, request, config_id):
        try:
            dashboard_service.delete_config(request, config_id)
            return api_success(data=dashboard_service.get_dashboard_payload(request))
        except DashboardValidationError as exc:
            return _dashboard_error(exc)


class DashboardConfigActivateAPIView(SerializerAPIView):
    response_serializer_class = DashboardConfigResponseSerializer

    @extend_schema(responses=DashboardConfigResponseSerializer)
    def post(self, request, config_id):
        try:
            config = dashboard_service.activate_config(request, config_id)
            return api_success(data={
                "id": config.id,
                "name": config.name,
                "layout": config.layout,
                "isActive": config.is_active,
                "sortOrder": config.sort_order,
                "createdAt": config.created_at,
                "updatedAt": config.updated_at,
            })
        except DashboardValidationError as exc:
            return _dashboard_error(exc)


class DashboardConfigDataAPIView(SerializerAPIView):
    response_serializer_class = DashboardModuleDataResponseSerializer

    @extend_schema(responses=DashboardModuleDataResponseSerializer)
    def get(self, request, config_id=None):
        try:
            return api_success(data=dashboard_service.get_config_data(request, config_id))
        except DashboardValidationError as exc:
            return _dashboard_error(exc)
