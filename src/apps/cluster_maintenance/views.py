from src.apps.cluster_maintenance import operations
from src.apps.cluster_maintenance.serializers import ClusterMaintenanceCreateSerializer, ManualReleaseSerializer
from src.apps.core.authz.service import default_authorization_service as authz
from src.apps.node_manager.models import ClusterMaintenanceRun
from src.apps.node_manager.services.cluster_maintenance import ClusterMaintenanceError
from src.apps.user_manager.util.userUtils import get_user_by_id
from src.util.drf_views import SerializerAPIView
from src.util.permissions import PERM_VIEW_CLUSTER_MAINTENANCE
from src.util.requestUtils import get_user_id_from_request
from src.util.response_serializers import api_fail, api_success


def _user(request):
    """返回请求对应的已登录用户，无法解析时抛出 ``ClusterMaintenanceError``。

    Args:
        request: 传入的 DRF/Django HTTP 请求。

    Returns:
        解析出的已认证用户实例。

    Raises:
        ClusterMaintenanceError: 无法从请求解析用户时抛出，错误码 ``TOKEN_MISSING``、HTTP 403。
    """
    user = get_user_by_id(get_user_id_from_request(request))
    if user is None:
        raise ClusterMaintenanceError("TOKEN_MISSING", "账户未登录", 403)
    return user


class RunListCreateAPIView(SerializerAPIView):
    """列出可访问滚动维护任务并创建新任务的 API 视图。"""

    request_serializer_classes = {"post": ClusterMaintenanceCreateSerializer}

    def get(self, request):
        """查询当前用户可访问的近期滚动维护任务列表。

        Args:
            request: 传入的 HTTP 请求。

        Returns:
            包含序列化任务列表的成功响应，或业务错误响应。
        """
        try:
            user = _user(request)
            if not authz.check_user_permission(user, PERM_VIEW_CLUSTER_MAINTENANCE):
                raise ClusterMaintenanceError("PERMISSION_DENIED", "没有查看集群维护的权限", 403)
            runs = (
                ClusterMaintenanceRun.objects.prefetch_related("batches__node_runs", "batches__health_gates")
                .order_by("-created_at")[:100]
            )
            return api_success(data=[operations.run_data(run) for run in runs if operations.can_access_run(user, run)])
        except ClusterMaintenanceError as exc:
            return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)

    def post(self, request):
        """创建并提交新的滚动维护任务。

        Args:
            request: 携带已校验维护请求载荷的 HTTP 请求。

        Returns:
            包含新建任务数据的成功响应（HTTP 202），或业务错误响应。
        """
        try:
            return api_success(data=operations.submit_run(_user(request), request.validated_data), http_status=202)
        except ClusterMaintenanceError as exc:
            return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)


class RunDetailAPIView(SerializerAPIView):
    """返回单个滚动维护任务完整详情的 API 视图。"""

    def get(self, request, run_id):
        """获取指定滚动维护任务的详细状态。

        Args:
            request: 传入的 HTTP 请求。
            run_id: 滚动维护任务 UUID。

        Returns:
            包含任务序列化详情的成功响应，或业务错误响应。
        """
        try:
            return api_success(data=operations.detail(_user(request), run_id))
        except ClusterMaintenanceError as exc:
            return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)


class RunTimelineAPIView(SerializerAPIView):
    """按集群维护节点范围读取对应审计记录，不借用全局审计查看权限。"""

    def get(self, request, run_id):
        """按时间顺序返回指定滚动维护任务的审计时间线。

        Args:
            request: 传入的 HTTP 请求。
            run_id: 滚动维护任务 UUID。

        Returns:
            最多包含 200 条时间线记录的成功响应，或业务错误响应。
        """
        try:
            return api_success(data=operations.timeline(_user(request), run_id))
        except ClusterMaintenanceError as exc:
            return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)


class RunCancelAPIView(SerializerAPIView):
    """取消活跃滚动维护任务的 API 视图。"""

    def post(self, request, run_id):
        """取消指定的滚动维护任务。

        Args:
            request: 传入的 HTTP 请求。
            run_id: 滚动维护任务 UUID。

        Returns:
            包含更新后任务状态的成功响应（HTTP 202），或业务错误响应。
        """
        try:
            return api_success(data=operations.cancel_run(_user(request), run_id), http_status=202)
        except ClusterMaintenanceError as exc:
            return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)


class BatchManualReleaseAPIView(SerializerAPIView):
    """人工放行滚动维护任务中已暂停批次的 API 视图。"""

    request_serializer_classes = {"post": ManualReleaseSerializer}

    def post(self, request, run_id, batch_id):
        """附带审计原因人工放行指定维护批次。

        Args:
            request: 携带已校验放行原因的 HTTP 请求。
            run_id: 所属滚动维护任务 UUID。
            batch_id: 待放行维护批次 UUID。

        Returns:
            包含批次 ID 与状态的成功响应（HTTP 202），或业务错误响应。
        """
        try:
            return api_success(data=operations.release_batch(_user(request), run_id, batch_id, request.validated_data["reason"]), http_status=202)
        except ClusterMaintenanceError as exc:
            return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)
