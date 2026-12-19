from drf_spectacular.utils import OpenApiTypes, extend_schema
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.request import Request
from src.util.drf_views import SerializerAPIView

from src.apps.plugin.api import plugin_api
from src.apps.plugin.serializers import (
    PluginCommandOutputQuerySerializer,
    PluginAgreementsAcceptSerializer,
    PluginAgreementApprovalResponseSerializer,
    PluginConfigUpdateSerializer,
    PluginConfirmSandboxSerializer,
    PluginCommandInfoResponseSerializer,
    PluginCommandOutputResponseSerializer,
    PluginCommandResultsResponseSerializer,
    PluginCreateNodeEventSerializer,
    PluginDistributionTaskDetailResponseSerializer,
    PluginDistributionTaskCreateSerializer,
    PluginDistributionTasksQuerySerializer,
    PluginDistributionTasksResponseSerializer,
    PluginExecuteCommandSerializer,
    PluginGroupDeleteSerializer,
    PluginGroupIdQuerySerializer,
    PluginGroupsQuerySerializer,
    PluginGroupsResponseSerializer,
    PluginGroupSerializer,
    PluginGroupUpdateSerializer,
    PluginInstallGitSerializer,
    PluginGitUpdateResponseSerializer,
    PluginGitUpgradeSerializer,
    PluginInstallSerializer,
    PluginKillProcessSerializer,
    PluginLogsQuerySerializer,
    PluginLogsResponseSerializer,
    PluginEmptyPayloadSerializer,
    PluginDumpsQuerySerializer,
    PluginDumpDetailQuerySerializer,
    PluginDumpsResponseSerializer,
    PluginDumpDetailResponseSerializer,
    PluginDumpDeleteResponseSerializer,
    PluginApiProbeSerializer,
    PluginActionProbeSerializer,
    PluginNodeEventsQuerySerializer,
    PluginNodePerformanceQuerySerializer,
    PluginNodeUuidQuerySerializer,
    PluginDeleteConfirmSerializer,
    PluginDevtoolsResponseSerializer,
    PluginDevtoolsPageQuerySerializer,
    PluginDevtoolsTestSerializer,
    PluginDevtoolsValidateSerializer,
    PluginHookProbeSerializer,
    PluginPackageSerializer,
    PluginPermissionsApproveSerializer,
    PluginRoutePayloadSerializer,
    PluginSetNodeAlarmSerializer,
    PluginStacktraceSymbolicateSerializer,
    PluginStorageProbeSerializer,
    PluginStreamProbeSerializer,
    PluginTraceQuerySerializer,
    PluginTraceSessionCreateSerializer,
    PluginTaskUuidQuerySerializer,
    PluginUploadSerializer,
    PluginConfigEntriesResponseSerializer,
    PluginConfigResponseSerializer,
    PluginDashboardResponseSerializer,
    PluginDashboardLayoutUpdateSerializer,
    PluginDetailResponseSerializer,
    PluginEventIdResponseSerializer,
    PluginEventsResponseSerializer,
    PluginFrontendComponentsResponseSerializer,
    PluginGroupDetailResponseSerializer,
    PluginGroupIdResponseSerializer,
    PluginGroupNodesResponseSerializer,
    PluginEnableResponseSerializer,
    PluginInstallResponseSerializer,
    PluginListResponseSerializer,
    PluginMessageResponseSerializer,
    PluginNodeAlarmResponseSerializer,
    PluginNodeEventsResponseSerializer,
    PluginNodePerformanceResponseSerializer,
    PluginNodeProcessesResponseSerializer,
    PluginNodeUsageResponseSerializer,
    PluginPackagesResponseSerializer,
    PluginPermissionApprovalResponseSerializer,
    PluginPermissionRisksResponseSerializer,
    PluginPermissionsInfoResponseSerializer,
    PluginRouteResponseSerializer,
    PluginTaskUuidResponseSerializer,
    PluginUninstallProgressResponseSerializer,
    PluginUserPreferenceDeleteSerializer,
    PluginUserPreferenceQuerySerializer,
    PluginUserPreferenceResponseSerializer,
    PluginUserPreferenceUpsertSerializer,
)


class PluginListAPIView(SerializerAPIView):
    response_serializer_class = PluginListResponseSerializer

    @extend_schema(responses=PluginListResponseSerializer)
    def get(self, request):
        return plugin_api.list_plugins(request)


class PluginInstallAPIView(SerializerAPIView):
    request_serializer_classes = {"post": PluginInstallSerializer}
    response_serializer_classes = {"post": PluginInstallResponseSerializer}

    @extend_schema(request=PluginInstallSerializer, responses=PluginInstallResponseSerializer)
    def post(self, request):
        return plugin_api.install_plugin(request)


class PluginUploadAPIView(SerializerAPIView):
    request_serializer_classes = {"post": PluginUploadSerializer}
    response_serializer_classes = {"post": PluginInstallResponseSerializer}

    @extend_schema(request=PluginUploadSerializer, responses=PluginInstallResponseSerializer)
    def post(self, request):
        return plugin_api.upload_plugin(request)


class PluginInstallGitAPIView(SerializerAPIView):
    request_serializer_classes = {"post": PluginInstallGitSerializer}
    response_serializer_classes = {"post": PluginInstallResponseSerializer}

    @extend_schema(request=PluginInstallGitSerializer, responses=PluginInstallResponseSerializer)
    def post(self, request):
        return plugin_api.install_git_plugin(request)


class PluginGitTaskAPIView(SerializerAPIView):
    """查询 Git 安装/升级/更新检查后台任务的状态与结论。"""

    response_serializer_class = PluginInstallResponseSerializer

    @extend_schema(responses=PluginInstallResponseSerializer)
    def get(self, request, task_id):
        return plugin_api.get_git_task(request, task_id=str(task_id))


class PluginEventsAPIView(SerializerAPIView):
    response_serializer_class = PluginEventsResponseSerializer

    @extend_schema(responses=PluginEventsResponseSerializer)
    def get(self, request):
        return plugin_api.get_available_events(request)


class PluginLoginMethodsAPIView(SerializerAPIView):
    authentication_classes = []
    permission_classes = [AllowAny]
    response_serializer_class = PluginRouteResponseSerializer

    @extend_schema(responses=PluginRouteResponseSerializer)
    def get(self, request):
        return plugin_api.get_login_methods(request)


class PluginComponentsAPIView(SerializerAPIView):
    response_serializer_class = PluginFrontendComponentsResponseSerializer

    @extend_schema(responses=PluginFrontendComponentsResponseSerializer)
    def get(self, request):
        return plugin_api.get_frontend_components(request)


class PluginHostSlotAPIView(SerializerAPIView):
    response_serializer_class = PluginRouteResponseSerializer

    @extend_schema(responses=PluginRouteResponseSerializer)
    def get(self, request, slot_id):
        return plugin_api.get_host_slot_contributions(request, slot_id=slot_id)


class PluginConfigEntriesAPIView(SerializerAPIView):
    response_serializer_class = PluginConfigEntriesResponseSerializer

    @extend_schema(responses=PluginConfigEntriesResponseSerializer)
    def get(self, request):
        return plugin_api.get_config_entries(request)


class PluginDashboardModulesAPIView(SerializerAPIView):
    response_serializer_class = PluginDashboardResponseSerializer

    @extend_schema(responses=PluginDashboardResponseSerializer)
    def get(self, request):
        return plugin_api.get_dashboard_modules(request)


class PluginDashboardLayoutAPIView(SerializerAPIView):
    request_serializer_classes = {"put": PluginDashboardLayoutUpdateSerializer}
    response_serializer_class = PluginDashboardResponseSerializer

    @extend_schema(responses=PluginDashboardResponseSerializer)
    def get(self, request):
        return plugin_api.get_dashboard_layout(request)

    @extend_schema(request=PluginDashboardLayoutUpdateSerializer, responses=PluginDashboardResponseSerializer)
    def put(self, request):
        return plugin_api.save_dashboard_layout(request)


class PluginPermissionsAPIView(SerializerAPIView):
    response_serializer_class = PluginPermissionsInfoResponseSerializer

    @extend_schema(responses=PluginPermissionsInfoResponseSerializer)
    def get(self, request):
        return plugin_api.get_permissions_info(request)


class PluginPermissionRisksAPIView(SerializerAPIView):
    response_serializer_class = PluginPermissionRisksResponseSerializer

    @extend_schema(responses=PluginPermissionRisksResponseSerializer)
    def get(self, request):
        return plugin_api.get_permission_risks(request)


class PluginDetailAPIView(SerializerAPIView):
    response_serializer_class = PluginDetailResponseSerializer

    @extend_schema(responses=PluginDetailResponseSerializer)
    def get(self, request, plugin_id):
        return plugin_api.get_plugin_detail(request, plugin_id=plugin_id)


class PluginEnableAPIView(SerializerAPIView):
    request_serializer_classes = {"post": PluginConfirmSandboxSerializer}
    response_serializer_classes = {"post": PluginEnableResponseSerializer}

    @extend_schema(request=PluginConfirmSandboxSerializer, responses=PluginEnableResponseSerializer)
    def post(self, request, plugin_id):
        return plugin_api.enable_plugin(request, plugin_id=plugin_id)


class PluginEnableResultAPIView(SerializerAPIView):
    response_serializer_class = PluginEnableResponseSerializer

    def get(self, request, plugin_id, task_id):
        return plugin_api.enable_result(request, plugin_id, task_id)


class PluginDisableAPIView(SerializerAPIView):
    request_serializer_classes = {"post": PluginEmptyPayloadSerializer}
    response_serializer_class = PluginMessageResponseSerializer

    @extend_schema(request=PluginEmptyPayloadSerializer, responses=PluginMessageResponseSerializer)
    def post(self, request, plugin_id):
        return plugin_api.disable_plugin(request, plugin_id=plugin_id)


class PluginReloadAPIView(SerializerAPIView):
    request_serializer_classes = {"post": PluginConfirmSandboxSerializer}
    response_serializer_classes = {"post": PluginInstallResponseSerializer}

    @extend_schema(request=PluginConfirmSandboxSerializer, responses=PluginInstallResponseSerializer)
    def post(self, request, plugin_id):
        return plugin_api.reload_plugin(request, plugin_id=plugin_id)


class PluginUnloadAPIView(SerializerAPIView):
    request_serializer_classes = {"post": PluginEmptyPayloadSerializer}
    response_serializer_class = PluginMessageResponseSerializer

    @extend_schema(request=PluginEmptyPayloadSerializer, responses=PluginMessageResponseSerializer)
    def post(self, request, plugin_id):
        return plugin_api.unload_plugin(request, plugin_id=plugin_id)


class PluginDeleteAPIView(SerializerAPIView):
    request_serializer_classes = {"post": PluginDeleteConfirmSerializer}
    response_serializer_class = PluginUninstallProgressResponseSerializer

    @extend_schema(request=PluginDeleteConfirmSerializer, responses=PluginUninstallProgressResponseSerializer)
    def post(self, request, plugin_id):
        return plugin_api.delete_plugin(request, plugin_id=plugin_id)


class PluginGitUpdateCheckAPIView(SerializerAPIView):
    request_serializer_classes = {"post": PluginEmptyPayloadSerializer}
    response_serializer_class = PluginGitUpdateResponseSerializer

    # 更新检查会触发后台 git clone，必须是显式 POST（GET 不得产生副作用）。
    @extend_schema(request=PluginEmptyPayloadSerializer, responses=PluginGitUpdateResponseSerializer)
    def post(self, request, plugin_id):
        return plugin_api.check_git_update(request, plugin_id=plugin_id)


class PluginGitUpgradeAPIView(SerializerAPIView):
    request_serializer_classes = {"post": PluginGitUpgradeSerializer}
    response_serializer_classes = {"post": PluginInstallResponseSerializer}

    @extend_schema(request=PluginGitUpgradeSerializer, responses=PluginInstallResponseSerializer)
    def post(self, request, plugin_id):
        return plugin_api.upgrade_git_plugin(request, plugin_id=plugin_id)


class PluginUninstallProgressAPIView(SerializerAPIView):
    response_serializer_class = PluginUninstallProgressResponseSerializer

    @extend_schema(responses=PluginUninstallProgressResponseSerializer)
    def get(self, request, plugin_id):
        return plugin_api.get_uninstall_progress(request, plugin_id=plugin_id)


class PluginDataPurgeAPIView(SerializerAPIView):
    """内置插件数据清理入口：保留源码目录与插件身份，仅清运行数据。"""

    request_serializer_classes = {"post": PluginDeleteConfirmSerializer}
    response_serializer_class = PluginUninstallProgressResponseSerializer

    @extend_schema(request=PluginDeleteConfirmSerializer, responses=PluginUninstallProgressResponseSerializer)
    def post(self, request, plugin_id):
        return plugin_api.purge_plugin_data(request, plugin_id=plugin_id)


class PluginDataPurgeProgressAPIView(SerializerAPIView):
    response_serializer_class = PluginUninstallProgressResponseSerializer

    @extend_schema(responses=PluginUninstallProgressResponseSerializer)
    def get(self, request, plugin_id):
        return plugin_api.get_purge_progress(request, plugin_id=plugin_id)


class PluginFrontendAPIView(SerializerAPIView):
    response_serializer_class = PluginFrontendComponentsResponseSerializer

    @extend_schema(responses=PluginFrontendComponentsResponseSerializer)
    def get(self, request, plugin_id):
        return plugin_api.get_plugin_frontend(request, plugin_id=plugin_id)


class PluginConfigAPIView(SerializerAPIView):
    request_serializer_classes = {"put": PluginConfigUpdateSerializer}
    response_serializer_class = PluginConfigResponseSerializer

    @extend_schema(responses=PluginConfigResponseSerializer)
    def get(self, request, plugin_id):
        return plugin_api.get_plugin_config(request, plugin_id=plugin_id)

    @extend_schema(request=PluginConfigUpdateSerializer, responses=PluginConfigResponseSerializer)
    def put(self, request, plugin_id):
        return plugin_api.update_plugin_config(request, plugin_id=plugin_id)


class PluginStaticAPIView(SerializerAPIView):
    authentication_classes = []
    permission_classes = []

    @extend_schema(responses=OpenApiTypes.BINARY)
    def get(self, request, plugin_id, file_path):
        return plugin_api.get_plugin_static(request, plugin_id=plugin_id, file_path=file_path)


class PluginPackagesAPIView(SerializerAPIView):
    response_serializer_class = PluginPackagesResponseSerializer

    @extend_schema(responses=PluginPackagesResponseSerializer)
    def get(self, request, plugin_id):
        return plugin_api.list_packages(request, plugin_id=plugin_id)


class PluginLogsAPIView(SerializerAPIView):
    query_serializer_classes = {"get": PluginLogsQuerySerializer}
    response_serializer_class = PluginLogsResponseSerializer

    @extend_schema(parameters=[PluginLogsQuerySerializer], responses=PluginLogsResponseSerializer)
    def get(self, request, plugin_id):
        return plugin_api.get_plugin_logs(request, plugin_id=plugin_id)


class PluginDumpsAPIView(SerializerAPIView):
    query_serializer_classes = {"get": PluginDumpsQuerySerializer}
    response_serializer_classes = {
        "get": PluginDumpsResponseSerializer,
        "delete": PluginDumpDeleteResponseSerializer,
    }

    @extend_schema(parameters=[PluginDumpsQuerySerializer], responses=PluginDumpsResponseSerializer)
    def get(self, request, plugin_id):
        return plugin_api.list_plugin_dumps(request, plugin_id=plugin_id)

    @extend_schema(responses=PluginDumpDeleteResponseSerializer)
    def delete(self, request, plugin_id):
        return plugin_api.clear_plugin_dumps(request, plugin_id=plugin_id)


class PluginDumpDetailAPIView(SerializerAPIView):
    query_serializer_classes = {"get": PluginDumpDetailQuerySerializer}
    response_serializer_classes = {
        "get": PluginDumpDetailResponseSerializer,
        "delete": PluginDumpDeleteResponseSerializer,
    }

    @extend_schema(parameters=[PluginDumpDetailQuerySerializer], responses=PluginDumpDetailResponseSerializer)
    def get(self, request, plugin_id, dump_id):
        return plugin_api.get_plugin_dump_detail(request, plugin_id=plugin_id, dump_id=dump_id)

    @extend_schema(responses=PluginDumpDeleteResponseSerializer)
    def delete(self, request, plugin_id, dump_id):
        return plugin_api.delete_plugin_dump(request, plugin_id=plugin_id, dump_id=dump_id)


class PluginDevtoolsCatalogAPIView(SerializerAPIView):
    response_serializer_class = PluginDevtoolsResponseSerializer

    @extend_schema(responses=PluginDevtoolsResponseSerializer)
    def get(self, request):
        return plugin_api.get_devtools_catalog(request)


class PluginDevtoolsValidateAPIView(SerializerAPIView):
    request_serializer_classes = {"post": PluginDevtoolsValidateSerializer}
    response_serializer_classes = {"post": PluginDevtoolsResponseSerializer}

    @extend_schema(request=PluginDevtoolsValidateSerializer, responses=PluginDevtoolsResponseSerializer)
    def post(self, request):
        return plugin_api.validate_devtools(request)


class PluginDevtoolsTestAPIView(SerializerAPIView):
    request_serializer_classes = {"post": PluginDevtoolsTestSerializer}
    response_serializer_classes = {"post": PluginDevtoolsResponseSerializer}

    @extend_schema(request=PluginDevtoolsTestSerializer, responses=PluginDevtoolsResponseSerializer)
    def post(self, request):
        return plugin_api.test_devtools(request)


class PluginDevtoolsAnalyzeAPIView(SerializerAPIView):
    request_serializer_classes = {"post": PluginDevtoolsValidateSerializer}
    response_serializer_classes = {"post": PluginDevtoolsResponseSerializer}

    @extend_schema(request=PluginDevtoolsValidateSerializer, responses=PluginDevtoolsResponseSerializer)
    def post(self, request):
        return plugin_api.analyze_devtools(request)


class PluginDevtoolsProfileAPIView(SerializerAPIView):
    request_serializer_classes = {"post": PluginDevtoolsValidateSerializer}
    response_serializer_classes = {"post": PluginDevtoolsResponseSerializer}

    @extend_schema(request=PluginDevtoolsValidateSerializer, responses=PluginDevtoolsResponseSerializer)
    def post(self, request):
        return plugin_api.profile_devtools(request)


class PluginDevtoolsJobAPIView(SerializerAPIView):
    response_serializer_class = PluginDevtoolsResponseSerializer

    @extend_schema(responses=PluginDevtoolsResponseSerializer)
    def get(self, request, job_id):
        return plugin_api.get_devtools_job(request, job_id=job_id)


class PluginTraceSessionsAPIView(SerializerAPIView):
    request_serializer_classes = {"post": PluginTraceSessionCreateSerializer}
    response_serializer_classes = {"post": PluginDevtoolsResponseSerializer}

    @extend_schema(request=PluginTraceSessionCreateSerializer, responses=PluginDevtoolsResponseSerializer)
    def post(self, request, plugin_id):
        return plugin_api.create_trace_session(request, plugin_id=plugin_id)


class PluginTraceSessionDetailAPIView(SerializerAPIView):
    response_serializer_class = PluginDevtoolsResponseSerializer

    @extend_schema(request=None, responses=PluginDevtoolsResponseSerializer)
    def delete(self, request, plugin_id, session_id):
        return plugin_api.close_trace_session(request, plugin_id=plugin_id, session_id=session_id)


class PluginTraceEventsAPIView(SerializerAPIView):
    query_serializer_classes = {"get": PluginTraceQuerySerializer}
    response_serializer_class = PluginDevtoolsResponseSerializer

    @extend_schema(parameters=[PluginTraceQuerySerializer], responses=PluginDevtoolsResponseSerializer)
    def get(self, request, plugin_id):
        return plugin_api.get_trace_events(request, plugin_id=plugin_id)


class PluginDevtoolsDiagnosticsAPIView(SerializerAPIView):
    response_serializer_class = PluginDevtoolsResponseSerializer

    @extend_schema(responses=PluginDevtoolsResponseSerializer)
    def get(self, request, plugin_id):
        return plugin_api.get_devtools_diagnostics(request, plugin_id=plugin_id)


class PluginDevtoolsModelRowsAPIView(SerializerAPIView):
    query_serializer_classes = {"get": PluginDevtoolsPageQuerySerializer}
    response_serializer_class = PluginDevtoolsResponseSerializer

    @extend_schema(parameters=[PluginDevtoolsPageQuerySerializer], responses=PluginDevtoolsResponseSerializer)
    def get(self, request, plugin_id, model_name):
        return plugin_api.get_devtools_model_rows(request, plugin_id=plugin_id, model_name=model_name)


class PluginDevtoolsAuditAPIView(SerializerAPIView):
    query_serializer_classes = {"get": PluginDevtoolsPageQuerySerializer}
    response_serializer_class = PluginDevtoolsResponseSerializer

    @extend_schema(parameters=[PluginDevtoolsPageQuerySerializer], responses=PluginDevtoolsResponseSerializer)
    def get(self, request, plugin_id):
        return plugin_api.get_devtools_audit(request, plugin_id=plugin_id)


class PluginDevtoolsHookProbeAPIView(SerializerAPIView):
    request_serializer_classes = {"post": PluginHookProbeSerializer}
    response_serializer_classes = {"post": PluginDevtoolsResponseSerializer}

    @extend_schema(request=PluginHookProbeSerializer, responses=PluginDevtoolsResponseSerializer)
    def post(self, request, plugin_id):
        return plugin_api.probe_plugin_hook(request, plugin_id=plugin_id)


class PluginDevtoolsActionProbeAPIView(SerializerAPIView):
    request_serializer_classes = {"post": PluginActionProbeSerializer}
    response_serializer_classes = {"post": PluginDevtoolsResponseSerializer}

    @extend_schema(request=PluginActionProbeSerializer, responses=PluginDevtoolsResponseSerializer)
    def post(self, request, plugin_id):
        return plugin_api.probe_node_action(request, plugin_id=plugin_id)


class PluginDevtoolsApiProbeAPIView(SerializerAPIView):
    request_serializer_classes = {"post": PluginApiProbeSerializer}
    response_serializer_classes = {"post": PluginDevtoolsResponseSerializer}

    @extend_schema(request=PluginApiProbeSerializer, responses=PluginDevtoolsResponseSerializer)
    def post(self, request, plugin_id):
        def _dispatch(probe_request, *, plugin_id, route_path, method):
            route_view = PluginRouteAPIView()
            route_methods = {
                "get": route_view.get,
                "post": route_view.post,
                "put": route_view.put,
                "patch": route_view.patch,
                "delete": route_view.delete,
            }
            route_method = route_methods.get(str(method or "GET").lower())
            if route_method is None:
                raise ValueError("不支持的插件探测 HTTP 方法")
            return route_method(probe_request, plugin_id=plugin_id, route_path=route_path)

        return plugin_api.probe_plugin_api(request, plugin_id=plugin_id, route_dispatcher=_dispatch)


class PluginDevtoolsStreamProbeAPIView(SerializerAPIView):
    request_serializer_classes = {"post": PluginStreamProbeSerializer}
    response_serializer_classes = {"post": PluginDevtoolsResponseSerializer}

    @extend_schema(request=PluginStreamProbeSerializer, responses=PluginDevtoolsResponseSerializer)
    def post(self, request, plugin_id):
        return plugin_api.probe_plugin_stream(request, plugin_id=plugin_id)


class PluginDevtoolsStorageProbeAPIView(SerializerAPIView):
    request_serializer_classes = {"post": PluginStorageProbeSerializer}
    response_serializer_classes = {"post": PluginDevtoolsResponseSerializer}

    @extend_schema(request=PluginStorageProbeSerializer, responses=PluginDevtoolsResponseSerializer)
    def post(self, request, plugin_id):
        return plugin_api.probe_plugin_storage(request, plugin_id=plugin_id)


class PluginUserPreferencesAPIView(SerializerAPIView):
    permission_classes = [IsAuthenticated]
    query_serializer_classes = {"get": PluginUserPreferenceQuerySerializer}
    request_serializer_classes = {
        "put": PluginUserPreferenceUpsertSerializer,
        "delete": PluginUserPreferenceDeleteSerializer,
    }
    response_serializer_classes = {
        "get": PluginUserPreferenceResponseSerializer,
        "put": PluginUserPreferenceResponseSerializer,
        "delete": PluginUserPreferenceResponseSerializer,
    }
    response_serializer_class = PluginUserPreferenceResponseSerializer

    @extend_schema(parameters=[PluginUserPreferenceQuerySerializer], responses=PluginUserPreferenceResponseSerializer)
    def get(self, request, plugin_id):
        return plugin_api.get_user_preferences(request, plugin_id=plugin_id)

    @extend_schema(request=PluginUserPreferenceUpsertSerializer, responses=PluginUserPreferenceResponseSerializer)
    def put(self, request, plugin_id):
        return plugin_api.put_user_preferences(request, plugin_id=plugin_id)

    @extend_schema(request=PluginUserPreferenceDeleteSerializer, responses=PluginUserPreferenceResponseSerializer)
    def delete(self, request, plugin_id):
        return plugin_api.delete_user_preferences(request, plugin_id=plugin_id)


class PluginSourceMapAPIView(SerializerAPIView):
    response_serializer_class = PluginDevtoolsResponseSerializer

    @extend_schema(responses=PluginDevtoolsResponseSerializer)
    def get(self, request, plugin_id):
        return plugin_api.get_plugin_source_map(request, plugin_id=plugin_id)


class PluginStacktraceSymbolicateAPIView(SerializerAPIView):
    request_serializer_classes = {"post": PluginStacktraceSymbolicateSerializer}
    response_serializer_classes = {"post": PluginDevtoolsResponseSerializer}

    @extend_schema(request=PluginStacktraceSymbolicateSerializer, responses=PluginDevtoolsResponseSerializer)
    def post(self, request, plugin_id):
        return plugin_api.symbolicate_plugin_stacktrace(request, plugin_id=plugin_id)


class PluginPackageInstallAPIView(SerializerAPIView):
    request_serializer_classes = {"post": PluginPackageSerializer}
    response_serializer_classes = {"post": PluginMessageResponseSerializer}

    @extend_schema(request=PluginPackageSerializer, responses=PluginMessageResponseSerializer)
    def post(self, request, plugin_id):
        return plugin_api.install_package(request, plugin_id=plugin_id)


class PluginPackageUninstallAPIView(SerializerAPIView):
    request_serializer_classes = {"post": PluginPackageSerializer}
    response_serializer_classes = {"post": PluginMessageResponseSerializer}

    @extend_schema(request=PluginPackageSerializer, responses=PluginMessageResponseSerializer)
    def post(self, request, plugin_id):
        return plugin_api.uninstall_package(request, plugin_id=plugin_id)


class PluginPermissionsApproveAPIView(SerializerAPIView):
    request_serializer_classes = {"post": PluginPermissionsApproveSerializer}
    response_serializer_classes = {"post": PluginPermissionApprovalResponseSerializer}

    @extend_schema(request=PluginPermissionsApproveSerializer, responses=PluginPermissionApprovalResponseSerializer)
    def post(self, request, plugin_id):
        return plugin_api.approve_permissions(request, plugin_id=plugin_id)


class PluginAgreementsAcceptAPIView(SerializerAPIView):
    request_serializer_classes = {"post": PluginAgreementsAcceptSerializer}
    response_serializer_classes = {"post": PluginAgreementApprovalResponseSerializer}

    @extend_schema(request=PluginAgreementsAcceptSerializer, responses=PluginAgreementApprovalResponseSerializer)
    def post(self, request, plugin_id):
        return plugin_api.accept_agreements(request, plugin_id=plugin_id)


class PluginNodeUsageAPIView(SerializerAPIView):
    query_serializer_classes = {"get": PluginNodeUuidQuerySerializer}
    response_serializer_class = PluginNodeUsageResponseSerializer

    @extend_schema(parameters=[PluginNodeUuidQuerySerializer], responses=PluginNodeUsageResponseSerializer)
    def get(self, request, plugin_id):
        return plugin_api.plugin_node_usage(request, plugin_id=plugin_id)


class PluginNodeEventsAPIView(SerializerAPIView):
    query_serializer_classes = {"get": PluginNodeEventsQuerySerializer}
    response_serializer_class = PluginNodeEventsResponseSerializer

    @extend_schema(parameters=[PluginNodeEventsQuerySerializer], responses=PluginNodeEventsResponseSerializer)
    def get(self, request, plugin_id):
        return plugin_api.plugin_node_events(request, plugin_id=plugin_id)


class PluginCreateNodeEventAPIView(SerializerAPIView):
    request_serializer_classes = {"post": PluginCreateNodeEventSerializer}
    response_serializer_classes = {"post": PluginEventIdResponseSerializer}

    @extend_schema(request=PluginCreateNodeEventSerializer, responses=PluginEventIdResponseSerializer)
    def post(self, request, plugin_id):
        return plugin_api.plugin_create_node_event(request, plugin_id=plugin_id)


class PluginNodeAlarmAPIView(SerializerAPIView):
    query_serializer_classes = {"get": PluginNodeUuidQuerySerializer}
    response_serializer_class = PluginNodeAlarmResponseSerializer

    @extend_schema(parameters=[PluginNodeUuidQuerySerializer], responses=PluginNodeAlarmResponseSerializer)
    def get(self, request, plugin_id):
        return plugin_api.plugin_node_alarm(request, plugin_id=plugin_id)


class PluginSetNodeAlarmAPIView(SerializerAPIView):
    request_serializer_classes = {"post": PluginSetNodeAlarmSerializer}
    response_serializer_classes = {"post": PluginMessageResponseSerializer}

    @extend_schema(request=PluginSetNodeAlarmSerializer, responses=PluginMessageResponseSerializer)
    def post(self, request, plugin_id):
        return plugin_api.plugin_set_node_alarm(request, plugin_id=plugin_id)


class PluginNodePerformanceAPIView(SerializerAPIView):
    query_serializer_classes = {"get": PluginNodePerformanceQuerySerializer}
    response_serializer_class = PluginNodePerformanceResponseSerializer

    @extend_schema(parameters=[PluginNodePerformanceQuerySerializer], responses=PluginNodePerformanceResponseSerializer)
    def get(self, request, plugin_id):
        return plugin_api.plugin_node_performance(request, plugin_id=plugin_id)


class PluginNodeProcessesAPIView(SerializerAPIView):
    query_serializer_classes = {"get": PluginNodeUuidQuerySerializer}
    response_serializer_class = PluginNodeProcessesResponseSerializer

    @extend_schema(parameters=[PluginNodeUuidQuerySerializer], responses=PluginNodeProcessesResponseSerializer)
    def get(self, request, plugin_id):
        return plugin_api.plugin_node_processes(request, plugin_id=plugin_id)


class PluginKillProcessAPIView(SerializerAPIView):
    request_serializer_classes = {"post": PluginKillProcessSerializer}
    response_serializer_classes = {"post": PluginMessageResponseSerializer}

    @extend_schema(request=PluginKillProcessSerializer, responses=PluginMessageResponseSerializer)
    def post(self, request, plugin_id):
        return plugin_api.plugin_kill_process(request, plugin_id=plugin_id)


class PluginGroupsAPIView(SerializerAPIView):
    query_serializer_classes = {"get": PluginGroupsQuerySerializer}
    response_serializer_class = PluginGroupsResponseSerializer

    @extend_schema(parameters=[PluginGroupsQuerySerializer], responses=PluginGroupsResponseSerializer)
    def get(self, request, plugin_id):
        return plugin_api.plugin_groups(request, plugin_id=plugin_id)


class PluginGroupDetailAPIView(SerializerAPIView):
    query_serializer_classes = {"get": PluginGroupIdQuerySerializer}
    response_serializer_class = PluginGroupDetailResponseSerializer

    @extend_schema(parameters=[PluginGroupIdQuerySerializer], responses=PluginGroupDetailResponseSerializer)
    def get(self, request, plugin_id):
        return plugin_api.plugin_group_detail(request, plugin_id=plugin_id)


class PluginGroupNodesAPIView(SerializerAPIView):
    query_serializer_classes = {"get": PluginGroupIdQuerySerializer}
    response_serializer_class = PluginGroupNodesResponseSerializer

    @extend_schema(parameters=[PluginGroupIdQuerySerializer], responses=PluginGroupNodesResponseSerializer)
    def get(self, request, plugin_id):
        return plugin_api.plugin_group_nodes(request, plugin_id=plugin_id)


class PluginCreateGroupAPIView(SerializerAPIView):
    request_serializer_classes = {"post": PluginGroupSerializer}
    response_serializer_classes = {"post": PluginGroupIdResponseSerializer}

    @extend_schema(request=PluginGroupSerializer, responses=PluginGroupIdResponseSerializer)
    def post(self, request, plugin_id):
        return plugin_api.plugin_create_group(request, plugin_id=plugin_id)


class PluginUpdateGroupAPIView(SerializerAPIView):
    request_serializer_classes = {"post": PluginGroupUpdateSerializer}
    response_serializer_classes = {"post": PluginGroupIdResponseSerializer}

    @extend_schema(request=PluginGroupUpdateSerializer, responses=PluginGroupIdResponseSerializer)
    def post(self, request, plugin_id):
        return plugin_api.plugin_update_group(request, plugin_id=plugin_id)


class PluginDeleteGroupAPIView(SerializerAPIView):
    request_serializer_classes = {"post": PluginGroupDeleteSerializer}
    response_serializer_classes = {"post": PluginMessageResponseSerializer}

    @extend_schema(request=PluginGroupDeleteSerializer, responses=PluginMessageResponseSerializer)
    def post(self, request, plugin_id):
        return plugin_api.plugin_delete_group(request, plugin_id=plugin_id)


class PluginExecuteCommandAPIView(SerializerAPIView):
    request_serializer_classes = {"post": PluginExecuteCommandSerializer}
    response_serializer_classes = {"post": PluginTaskUuidResponseSerializer}

    @extend_schema(request=PluginExecuteCommandSerializer, responses=PluginTaskUuidResponseSerializer)
    def post(self, request, plugin_id):
        return plugin_api.plugin_execute_command(request, plugin_id=plugin_id)


class PluginCommandInfoAPIView(SerializerAPIView):
    query_serializer_classes = {"get": PluginTaskUuidQuerySerializer}
    response_serializer_class = PluginCommandInfoResponseSerializer

    @extend_schema(parameters=[PluginTaskUuidQuerySerializer], responses=PluginCommandInfoResponseSerializer)
    def get(self, request, plugin_id):
        return plugin_api.plugin_command_info(request, plugin_id=plugin_id)


class PluginCommandResultsAPIView(SerializerAPIView):
    query_serializer_classes = {"get": PluginTaskUuidQuerySerializer}
    response_serializer_class = PluginCommandResultsResponseSerializer

    @extend_schema(parameters=[PluginTaskUuidQuerySerializer], responses=PluginCommandResultsResponseSerializer)
    def get(self, request, plugin_id):
        return plugin_api.plugin_command_results(request, plugin_id=plugin_id)


class PluginCommandOutputAPIView(SerializerAPIView):
    query_serializer_classes = {"get": PluginCommandOutputQuerySerializer}
    response_serializer_class = PluginCommandOutputResponseSerializer

    @extend_schema(parameters=[PluginCommandOutputQuerySerializer], responses=PluginCommandOutputResponseSerializer)
    def get(self, request, plugin_id):
        return plugin_api.plugin_command_output(request, plugin_id=plugin_id)


class PluginCreateDistributionTaskAPIView(SerializerAPIView):
    request_serializer_classes = {"post": PluginDistributionTaskCreateSerializer}
    response_serializer_classes = {"post": PluginTaskUuidResponseSerializer}

    @extend_schema(request=PluginDistributionTaskCreateSerializer, responses=PluginTaskUuidResponseSerializer)
    def post(self, request, plugin_id):
        return plugin_api.plugin_create_distribution_task(request, plugin_id=plugin_id)


class PluginDistributionTasksAPIView(SerializerAPIView):
    query_serializer_classes = {"get": PluginDistributionTasksQuerySerializer}
    response_serializer_class = PluginDistributionTasksResponseSerializer

    @extend_schema(parameters=[PluginDistributionTasksQuerySerializer], responses=PluginDistributionTasksResponseSerializer)
    def get(self, request, plugin_id):
        return plugin_api.plugin_distribution_tasks(request, plugin_id=plugin_id)


class PluginDistributionTaskDetailAPIView(SerializerAPIView):
    query_serializer_classes = {"get": PluginTaskUuidQuerySerializer}
    response_serializer_class = PluginDistributionTaskDetailResponseSerializer

    @extend_schema(parameters=[PluginTaskUuidQuerySerializer], responses=PluginDistributionTaskDetailResponseSerializer)
    def get(self, request, plugin_id):
        return plugin_api.plugin_distribution_task_detail(request, plugin_id=plugin_id)


class PluginRouteAPIView(SerializerAPIView):
    # AuthMiddleware 负责 JWT 或显式 allowAny 路由判定；实际用户权限仍由
    # plugin_route_handler 按每条路由 required_permission 做纵深校验。
    authentication_classes = []
    permission_classes = []
    response_serializer_class = PluginRouteResponseSerializer
    request_serializer_classes = {
        "post": PluginRoutePayloadSerializer,
        "put": PluginRoutePayloadSerializer,
        "patch": PluginRoutePayloadSerializer,
        "delete": PluginRoutePayloadSerializer,
    }

    def initial(self, request: Request, *args: object, **kwargs: object) -> None:
        """在 DRF 解析前缓存原始请求体，供受控代理类插件路由读取。"""
        if request.method.lower() in self.request_serializer_classes:
            request.body
        return super().initial(request, *args, **kwargs)

    @extend_schema(responses=PluginRouteResponseSerializer)
    def get(self, request, plugin_id, route_path):
        return plugin_api.plugin_route_handler(request, plugin_id=plugin_id, route_path=route_path)

    @extend_schema(request=PluginRoutePayloadSerializer, responses=PluginRouteResponseSerializer)
    def post(self, request, plugin_id, route_path):
        return plugin_api.plugin_route_handler(request, plugin_id=plugin_id, route_path=route_path)

    @extend_schema(request=PluginRoutePayloadSerializer, responses=PluginRouteResponseSerializer)
    def put(self, request, plugin_id, route_path):
        return plugin_api.plugin_route_handler(request, plugin_id=plugin_id, route_path=route_path)

    @extend_schema(request=PluginRoutePayloadSerializer, responses=PluginRouteResponseSerializer)
    def patch(self, request, plugin_id, route_path):
        return plugin_api.plugin_route_handler(request, plugin_id=plugin_id, route_path=route_path)

    @extend_schema(request=PluginRoutePayloadSerializer, responses=PluginRouteResponseSerializer)
    def delete(self, request, plugin_id, route_path):
        return plugin_api.plugin_route_handler(request, plugin_id=plugin_id, route_path=route_path)
