from __future__ import annotations

from drf_spectacular.utils import extend_schema
from rest_framework import serializers

from src.apps.permission_manager.util.api_permission import api_permission
from src.apps.scheduler.services.monitoring import get_scheduler_overview
from src.util.drf_views import SerializerAPIView
from src.util.permissions import PERM_MANAGE_PLUGINS
from src.util.response_serializers import api_success


class SchedulerJobSerializer(serializers.Serializer):
    """描述总览响应中单个调度任务的序列化器。

    标识任务（``job_id``、``owner``、``source``）、触发方式（``kind``、``schedule``）
    以及运行状态 ``running``；``task_type``、``payload``、``single_instance`` 为可选明细字段。
    """

    job_id = serializers.CharField()
    owner = serializers.CharField()
    source = serializers.CharField()
    kind = serializers.CharField()
    schedule = serializers.CharField()
    description = serializers.CharField()
    running = serializers.BooleanField()
    task_type = serializers.CharField(required=False)
    payload = serializers.DictField(required=False)
    single_instance = serializers.BooleanField(required=False)


class SchedulerOverviewResponseSerializer(serializers.Serializer):
    """描述调度器总览载荷的响应序列化器。

    ``runner_active`` 表示调度器是否持锁运行；``total`` 与 ``running`` 统计全部任务，
    ``builtin_count`` 与 ``plugin_count`` 分别统计内置与插件任务数量，``jobs`` 存放明细列表。
    """

    runner_active = serializers.BooleanField()
    total = serializers.IntegerField()
    running = serializers.IntegerField()
    builtin_count = serializers.IntegerField()
    plugin_count = serializers.IntegerField()
    jobs = SchedulerJobSerializer(many=True)


class SchedulerOverviewAPIView(SerializerAPIView):
    """调度任务总览接口：列出内置与插件声明的调度任务及其运行态。"""

    response_serializer_class = SchedulerOverviewResponseSerializer

    @extend_schema(responses=SchedulerOverviewResponseSerializer)
    @api_permission(PERM_MANAGE_PLUGINS)
    def get(self, request):
        """返回聚合后的调度器总览载荷。

        Args:
            request: 已认证的 DRF 请求对象。

        Returns:
            Response: 包含调度器总览字典的成功响应。
        """
        return api_success(data=get_scheduler_overview())
