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
    """返回仪表盘节点总览统计的 API 视图。"""

    response_serializer_class = DashboardOverviewResponseSerializer

    @extend_schema(responses=DashboardOverviewResponseSerializer)
    def get(self, request):
        """返回当前用户的节点总览统计数据。

        Args:
            request: 传入的 DRF 请求。

        Returns:
            包含总览统计数据的 DRF 响应。
        """
        return dashboard.get_overview(request)


class DashboardNodesAPIView(SerializerAPIView):
    """返回仪表盘节点状态列表的 API 视图。"""

    response_serializer_class = DashboardNodesResponseSerializer

    @extend_schema(responses=DashboardNodesResponseSerializer)
    def get(self, request):
        """返回当前用户可见的精简节点列表。

        Args:
            request: 传入的 DRF 请求。

        Returns:
            包含节点列表数据的 DRF 响应。
        """
        return dashboard.get_node_list(request)


class DashboardStatisticsAPIView(SerializerAPIView):
    """返回 API 速率与告警趋势统计的 API 视图。"""

    response_serializer_class = DashboardStatisticsResponseSerializer

    @extend_schema(responses=DashboardStatisticsResponseSerializer)
    def get(self, request):
        """返回 API 调用速率与告警趋势指标。

        Args:
            request: 传入的 DRF 请求。

        Returns:
            包含统计序列数据的 DRF 响应。
        """
        return dashboard.get_statistics(request)


class DashboardQuickStatsAPIView(SerializerAPIView):
    """返回仪表盘扩展态势统计的 API 视图。"""

    response_serializer_class = DashboardQuickStatsResponseSerializer

    @extend_schema(responses=DashboardQuickStatsResponseSerializer)
    def get(self, request):
        """返回当前用户的扩展态势统计数据。

        Args:
            request: 传入的 DRF 请求。

        Returns:
            包含扩展态势摘要数据的 DRF 响应。
        """
        return dashboard.get_quick_stats(request)


class DashboardTasksAPIView(SerializerAPIView):
    """返回当前用户可见最近任务的 API 视图。"""

    query_serializer_classes = {"get": DashboardTasksQuerySerializer}
    response_serializer_class = DashboardTasksResponseSerializer

    @extend_schema(parameters=[DashboardTasksQuerySerializer], responses=DashboardTasksResponseSerializer)
    def get(self, request):
        """返回按查询参数过滤后的最近任务列表。

        Args:
            request: 传入的 DRF 请求。

        Returns:
            包含最近任务条目的 DRF 响应。
        """
        return dashboard.get_tasks(request)


def _dashboard_error(exc, status=400):
    """构造仪表盘校验异常的标准失败响应。

    Args:
        exc: 提供错误详情文本的异常对象。
        status: 返回的 HTTP 状态码。

    Returns:
        DRF 失败响应。
    """
    return api_fail(
        message=i18n_text(MSG_DASHBOARD_OPERATION_FAILED, fallback=str(exc), detail=str(exc)),
        http_status=status,
    )


class DashboardConfigsAPIView(SerializerAPIView):
    """查询和创建用户仪表盘配置的 API 视图。"""

    request_serializer_classes = {"post": DashboardConfigCreateSerializer}
    response_serializer_class = DashboardCustomResponseSerializer
    response_serializer_classes = {"post": DashboardConfigResponseSerializer}

    @extend_schema(responses=DashboardCustomResponseSerializer)
    def get(self, request):
        """返回当前用户的仪表盘配置、可用模块与数据源。

        Args:
            request: 传入的 DRF 请求。

        Returns:
            包含仪表盘配置负载或校验错误的 DRF 响应。
        """
        try:
            return api_success(data=dashboard_service.get_dashboard_payload(request))
        except DashboardValidationError as exc:
            return _dashboard_error(exc)

    @extend_schema(request=DashboardConfigCreateSerializer, responses=DashboardConfigResponseSerializer)
    def post(self, request):
        """为当前用户创建新的仪表盘配置。

        Args:
            request: 携带已校验创建数据的 DRF 请求。

        Returns:
            包含新建配置或校验错误的 DRF 响应。
        """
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
    """更新和删除指定仪表盘配置的 API 视图。"""

    request_serializer_classes = {"put": DashboardConfigUpdateSerializer}
    response_serializer_class = DashboardConfigResponseSerializer

    @extend_schema(request=DashboardConfigUpdateSerializer, responses=DashboardConfigResponseSerializer)
    def put(self, request, config_id):
        """更新现有仪表盘配置的名称或布局。

        Args:
            request: 携带已校验更新数据的 DRF 请求。
            config_id: 目标仪表盘配置 ID。

        Returns:
            包含更新后配置或校验错误的 DRF 响应。
        """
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
        """删除指定仪表盘配置并返回最新配置负载。

        Args:
            request: 传入的 DRF 请求。
            config_id: 目标仪表盘配置 ID。

        Returns:
            包含刷新后配置负载或校验错误的 DRF 响应。
        """
        try:
            dashboard_service.delete_config(request, config_id)
            return api_success(data=dashboard_service.get_dashboard_payload(request))
        except DashboardValidationError as exc:
            return _dashboard_error(exc)


class DashboardConfigActivateAPIView(SerializerAPIView):
    """切换启用指定用户仪表盘配置的 API 视图。"""

    response_serializer_class = DashboardConfigResponseSerializer

    @extend_schema(responses=DashboardConfigResponseSerializer)
    def post(self, request, config_id):
        """将指定仪表盘配置设为当前启用状态。

        Args:
            request: 传入的 DRF 请求。
            config_id: 目标仪表盘配置 ID。

        Returns:
            包含已启用配置或校验错误的 DRF 响应。
        """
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
    """获取仪表盘配置对应模块渲染数据的 API 视图。"""

    response_serializer_class = DashboardModuleDataResponseSerializer

    @extend_schema(responses=DashboardModuleDataResponseSerializer)
    def get(self, request, config_id=None):
        """返回指定配置或当前启用配置的模块数据。

        Args:
            request: 传入的 DRF 请求。
            config_id: 可选的目标仪表盘配置 ID。

        Returns:
            包含模块数据或校验错误的 DRF 响应。
        """
        try:
            return api_success(data=dashboard_service.get_config_data(request, config_id))
        except DashboardValidationError as exc:
            return _dashboard_error(exc)
