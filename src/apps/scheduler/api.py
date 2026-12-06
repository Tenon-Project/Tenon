from __future__ import annotations

from drf_spectacular.utils import extend_schema
from rest_framework import serializers

from src.apps.permission_manager.util.api_permission import api_permission
from src.apps.scheduler.services.monitoring import get_scheduler_overview
from src.util.drf_views import SerializerAPIView
from src.util.permissions import PERM_MANAGE_PLUGINS
from src.util.response_serializers import api_success


class SchedulerJobSerializer(serializers.Serializer):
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
    runner_active = serializers.BooleanField()
    total = serializers.IntegerField()
    running = serializers.IntegerField()
    builtin_count = serializers.IntegerField()
    plugin_count = serializers.IntegerField()
    jobs = SchedulerJobSerializer(many=True)


class SchedulerOverviewAPIView(SerializerAPIView):
    """调度任务总览：列出内置与插件声明的调度任务及其运行态。"""

    response_serializer_class = SchedulerOverviewResponseSerializer

    @extend_schema(responses=SchedulerOverviewResponseSerializer)
    @api_permission(PERM_MANAGE_PLUGINS)
    def get(self, request):
        return api_success(data=get_scheduler_overview())
