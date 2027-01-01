"""插件管理 REST API 视图：插件安装、启停、配置、日志与开发工具等 HTTP 入口。"""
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
    """插件列表接口：返回当前用户可见的插件清单。"""

    response_serializer_class = PluginListResponseSerializer

    @extend_schema(responses=PluginListResponseSerializer)
    def get(self, request):
        """处理插件列表查询的 GET 请求。"""
        return plugin_api.list_plugins(request)


class PluginInstallAPIView(SerializerAPIView):
    """插件安装接口：从内置源或本地源安装插件。"""

    request_serializer_classes = {"post": PluginInstallSerializer}
    response_serializer_classes = {"post": PluginInstallResponseSerializer}

    @extend_schema(request=PluginInstallSerializer, responses=PluginInstallResponseSerializer)
    def post(self, request):
        """处理插件安装的 POST 请求。"""
        return plugin_api.install_plugin(request)


class PluginUploadAPIView(SerializerAPIView):
    """插件上传安装接口：接收上传的插件包并安装。"""

    request_serializer_classes = {"post": PluginUploadSerializer}
    response_serializer_classes = {"post": PluginInstallResponseSerializer}

    @extend_schema(request=PluginUploadSerializer, responses=PluginInstallResponseSerializer)
    def post(self, request):
        """处理插件包上传安装的 POST 请求。"""
        return plugin_api.upload_plugin(request)


class PluginInstallGitAPIView(SerializerAPIView):
    """插件 Git 安装接口：从 Git 仓库安装插件。"""

    request_serializer_classes = {"post": PluginInstallGitSerializer}
    response_serializer_classes = {"post": PluginInstallResponseSerializer}

    @extend_schema(request=PluginInstallGitSerializer, responses=PluginInstallResponseSerializer)
    def post(self, request):
        """处理从 Git 仓库安装插件的 POST 请求。"""
        return plugin_api.install_git_plugin(request)


class PluginGitTaskAPIView(SerializerAPIView):
    """查询 Git 安装/升级/更新检查后台任务的状态与结论。"""

    response_serializer_class = PluginInstallResponseSerializer

    @extend_schema(responses=PluginInstallResponseSerializer)
    def get(self, request, task_id):
        """处理 Git 后台任务状态查询的 GET 请求。"""
        return plugin_api.get_git_task(request, task_id=str(task_id))


class PluginEventsAPIView(SerializerAPIView):
    """查询系统当前可用的插件事件清单。"""

    response_serializer_class = PluginEventsResponseSerializer

    @extend_schema(responses=PluginEventsResponseSerializer)
    def get(self, request):
        """处理可用插件事件清单查询的 GET 请求。"""
        return plugin_api.get_available_events(request)


class PluginLoginMethodsAPIView(SerializerAPIView):
    """登录方式接口（免认证）：返回各插件贡献的登录方式列表。"""

    authentication_classes = []
    permission_classes = [AllowAny]
    response_serializer_class = PluginRouteResponseSerializer

    @extend_schema(responses=PluginRouteResponseSerializer)
    def get(self, request):
        """处理登录方式查询的 GET 请求（免认证）。"""
        return plugin_api.get_login_methods(request)


class PluginComponentsAPIView(SerializerAPIView):
    """前端组件接口：返回全部已注册插件的前端组件清单。"""

    response_serializer_class = PluginFrontendComponentsResponseSerializer

    @extend_schema(responses=PluginFrontendComponentsResponseSerializer)
    def get(self, request):
        """处理前端组件清单查询的 GET 请求。"""
        return plugin_api.get_frontend_components(request)


class PluginHostSlotAPIView(SerializerAPIView):
    """宿主槽位接口：返回指定宿主插槽上各插件的贡献内容。"""

    response_serializer_class = PluginRouteResponseSerializer

    @extend_schema(responses=PluginRouteResponseSerializer)
    def get(self, request, slot_id):
        """处理宿主槽位贡献查询的 GET 请求。"""
        return plugin_api.get_host_slot_contributions(request, slot_id=slot_id)


class PluginConfigEntriesAPIView(SerializerAPIView):
    """配置项接口：返回全部插件声明的配置项定义。"""

    response_serializer_class = PluginConfigEntriesResponseSerializer

    @extend_schema(responses=PluginConfigEntriesResponseSerializer)
    def get(self, request):
        """处理插件配置项定义查询的 GET 请求。"""
        return plugin_api.get_config_entries(request)


class PluginDashboardModulesAPIView(SerializerAPIView):
    """仪表盘模块接口：返回各插件注册的仪表盘模块清单。"""

    response_serializer_class = PluginDashboardResponseSerializer

    @extend_schema(responses=PluginDashboardResponseSerializer)
    def get(self, request):
        """处理仪表盘模块清单查询的 GET 请求。"""
        return plugin_api.get_dashboard_modules(request)


class PluginDashboardLayoutAPIView(SerializerAPIView):
    """仪表盘布局接口：读取与保存用户级仪表盘布局。"""

    request_serializer_classes = {"put": PluginDashboardLayoutUpdateSerializer}
    response_serializer_class = PluginDashboardResponseSerializer

    @extend_schema(responses=PluginDashboardResponseSerializer)
    def get(self, request):
        """处理仪表盘布局读取的 GET 请求。"""
        return plugin_api.get_dashboard_layout(request)

    @extend_schema(request=PluginDashboardLayoutUpdateSerializer, responses=PluginDashboardResponseSerializer)
    def put(self, request):
        """处理仪表盘布局保存的 PUT 请求。"""
        return plugin_api.save_dashboard_layout(request)


class PluginPermissionsAPIView(SerializerAPIView):
    """权限信息接口：返回各插件声明的权限项清单。"""

    response_serializer_class = PluginPermissionsInfoResponseSerializer

    @extend_schema(responses=PluginPermissionsInfoResponseSerializer)
    def get(self, request):
        """处理权限信息清单查询的 GET 请求。"""
        return plugin_api.get_permissions_info(request)


class PluginPermissionRisksAPIView(SerializerAPIView):
    """权限风险接口：返回插件权限的风险分析结果。"""

    response_serializer_class = PluginPermissionRisksResponseSerializer

    @extend_schema(responses=PluginPermissionRisksResponseSerializer)
    def get(self, request):
        """处理权限风险分析查询的 GET 请求。"""
        return plugin_api.get_permission_risks(request)


class PluginDetailAPIView(SerializerAPIView):
    """插件详情接口：返回指定插件的完整信息与状态。"""

    response_serializer_class = PluginDetailResponseSerializer

    @extend_schema(responses=PluginDetailResponseSerializer)
    def get(self, request, plugin_id):
        """处理插件详情查询的 GET 请求。"""
        return plugin_api.get_plugin_detail(request, plugin_id=plugin_id)


class PluginEnableAPIView(SerializerAPIView):
    """插件启用接口：确认沙箱模式后异步启用指定插件。"""

    request_serializer_classes = {"post": PluginConfirmSandboxSerializer}
    response_serializer_classes = {"post": PluginEnableResponseSerializer}

    @extend_schema(request=PluginConfirmSandboxSerializer, responses=PluginEnableResponseSerializer)
    def post(self, request, plugin_id):
        """处理插件启用的 POST 请求。"""
        return plugin_api.enable_plugin(request, plugin_id=plugin_id)


class PluginEnableResultAPIView(SerializerAPIView):
    """插件启用结果接口：查询异步启用任务的执行结果。"""

    response_serializer_class = PluginEnableResponseSerializer

    def get(self, request, plugin_id, task_id):
        """处理插件启用结果查询的 GET 请求。"""
        return plugin_api.enable_result(request, plugin_id, task_id)


class PluginDisableAPIView(SerializerAPIView):
    """插件禁用接口：停止并卸载指定插件的运行时。"""

    request_serializer_classes = {"post": PluginEmptyPayloadSerializer}
    response_serializer_class = PluginMessageResponseSerializer

    @extend_schema(request=PluginEmptyPayloadSerializer, responses=PluginMessageResponseSerializer)
    def post(self, request, plugin_id):
        """处理插件禁用的 POST 请求。"""
        return plugin_api.disable_plugin(request, plugin_id=plugin_id)


class PluginReloadAPIView(SerializerAPIView):
    """插件重载接口：确认沙箱模式后重新加载插件运行时。"""

    request_serializer_classes = {"post": PluginConfirmSandboxSerializer}
    response_serializer_classes = {"post": PluginInstallResponseSerializer}

    @extend_schema(request=PluginConfirmSandboxSerializer, responses=PluginInstallResponseSerializer)
    def post(self, request, plugin_id):
        """处理插件重载的 POST 请求。"""
        return plugin_api.reload_plugin(request, plugin_id=plugin_id)


class PluginUnloadAPIView(SerializerAPIView):
    """插件卸载接口：从运行时卸载插件但保留安装记录。"""

    request_serializer_classes = {"post": PluginEmptyPayloadSerializer}
    response_serializer_class = PluginMessageResponseSerializer

    @extend_schema(request=PluginEmptyPayloadSerializer, responses=PluginMessageResponseSerializer)
    def post(self, request, plugin_id):
        """处理插件卸载的 POST 请求。"""
        return plugin_api.unload_plugin(request, plugin_id=plugin_id)


class PluginDeleteAPIView(SerializerAPIView):
    """插件删除接口：卸载并清理插件，返回异步卸载进度。"""

    request_serializer_classes = {"post": PluginDeleteConfirmSerializer}
    response_serializer_class = PluginUninstallProgressResponseSerializer

    @extend_schema(request=PluginDeleteConfirmSerializer, responses=PluginUninstallProgressResponseSerializer)
    def post(self, request, plugin_id):
        """处理插件删除的 POST 请求。"""
        return plugin_api.delete_plugin(request, plugin_id=plugin_id)


class PluginGitUpdateCheckAPIView(SerializerAPIView):
    """Git 更新检查接口：检查指定插件的上游版本更新。"""

    request_serializer_classes = {"post": PluginEmptyPayloadSerializer}
    response_serializer_class = PluginGitUpdateResponseSerializer

    # 更新检查会触发后台 git clone，必须是显式 POST（GET 不得产生副作用）。
    @extend_schema(request=PluginEmptyPayloadSerializer, responses=PluginGitUpdateResponseSerializer)
    def post(self, request, plugin_id):
        """处理 Git 更新检查的 POST 请求。"""
        return plugin_api.check_git_update(request, plugin_id=plugin_id)


class PluginGitUpgradeAPIView(SerializerAPIView):
    """Git 升级接口：将指定插件升级到上游最新版本。"""

    request_serializer_classes = {"post": PluginGitUpgradeSerializer}
    response_serializer_classes = {"post": PluginInstallResponseSerializer}

    @extend_schema(request=PluginGitUpgradeSerializer, responses=PluginInstallResponseSerializer)
    def post(self, request, plugin_id):
        """处理 Git 升级的 POST 请求。"""
        return plugin_api.upgrade_git_plugin(request, plugin_id=plugin_id)


class PluginUninstallProgressAPIView(SerializerAPIView):
    """卸载进度接口：查询插件异步卸载任务的执行进度。"""

    response_serializer_class = PluginUninstallProgressResponseSerializer

    @extend_schema(responses=PluginUninstallProgressResponseSerializer)
    def get(self, request, plugin_id):
        """处理卸载进度查询的 GET 请求。"""
        return plugin_api.get_uninstall_progress(request, plugin_id=plugin_id)


class PluginDataPurgeAPIView(SerializerAPIView):
    """内置插件数据清理入口：保留源码目录与插件身份，仅清运行数据。"""

    request_serializer_classes = {"post": PluginDeleteConfirmSerializer}
    response_serializer_class = PluginUninstallProgressResponseSerializer

    @extend_schema(request=PluginDeleteConfirmSerializer, responses=PluginUninstallProgressResponseSerializer)
    def post(self, request, plugin_id):
        """处理插件数据清理的 POST 请求。"""
        return plugin_api.purge_plugin_data(request, plugin_id=plugin_id)


class PluginDataPurgeProgressAPIView(SerializerAPIView):
    """数据清理进度接口：查询插件数据清理任务的执行进度。"""

    response_serializer_class = PluginUninstallProgressResponseSerializer

    @extend_schema(responses=PluginUninstallProgressResponseSerializer)
    def get(self, request, plugin_id):
        """处理数据清理进度查询的 GET 请求。"""
        return plugin_api.get_purge_progress(request, plugin_id=plugin_id)


class PluginFrontendAPIView(SerializerAPIView):
    """插件前端接口：返回单个插件的前端组件与资源清单。"""

    response_serializer_class = PluginFrontendComponentsResponseSerializer

    @extend_schema(responses=PluginFrontendComponentsResponseSerializer)
    def get(self, request, plugin_id):
        """处理插件前端资源清单查询的 GET 请求。"""
        return plugin_api.get_plugin_frontend(request, plugin_id=plugin_id)


class PluginFrontendManifestAPIView(SerializerAPIView):
    """插件预编译前端产物清单接口：返回经哈希校验的 manifest 与构建状态。"""

    def get(self, request, plugin_id):
        return plugin_api.get_plugin_frontend_manifest(request, plugin_id=plugin_id)


class PluginRuntimeStateAPIView(SerializerAPIView):
    """插件运行时版本指纹与权限修订号接口：供前端重连/切回可见/导航复核。"""

    def get(self, request):
        return plugin_api.get_plugin_runtime_state(request)


class PluginRuntimeEventsTicketAPIView(SerializerAPIView):
    """插件运行时事件 SSE 票据签发接口。"""

    def post(self, request):
        return plugin_api.issue_plugin_runtime_events_ticket(request)


class PluginConfigAPIView(SerializerAPIView):
    """插件配置接口：读取与更新单个插件的配置值。"""

    request_serializer_classes = {"put": PluginConfigUpdateSerializer}
    response_serializer_class = PluginConfigResponseSerializer

    @extend_schema(responses=PluginConfigResponseSerializer)
    def get(self, request, plugin_id):
        """处理插件配置读取的 GET 请求。"""
        return plugin_api.get_plugin_config(request, plugin_id=plugin_id)

    @extend_schema(request=PluginConfigUpdateSerializer, responses=PluginConfigResponseSerializer)
    def put(self, request, plugin_id):
        """处理插件配置更新的 PUT 请求。"""
        return plugin_api.update_plugin_config(request, plugin_id=plugin_id)


class PluginStaticAPIView(SerializerAPIView):
    """插件静态资源接口：返回插件目录内的静态文件（免认证）。"""

    authentication_classes = []
    permission_classes = []

    @extend_schema(responses=OpenApiTypes.BINARY)
    def get(self, request, plugin_id, file_path):
        """处理插件静态文件读取的 GET 请求（免认证）。"""
        return plugin_api.get_plugin_static(request, plugin_id=plugin_id, file_path=file_path)


class PluginPackagesAPIView(SerializerAPIView):
    """插件依赖包接口：列出插件声明的 Python 依赖包。"""

    response_serializer_class = PluginPackagesResponseSerializer

    @extend_schema(responses=PluginPackagesResponseSerializer)
    def get(self, request, plugin_id):
        """处理插件依赖包清单查询的 GET 请求。"""
        return plugin_api.list_packages(request, plugin_id=plugin_id)


class PluginLogsAPIView(SerializerAPIView):
    """插件日志接口：分页查询插件运行日志。"""

    query_serializer_classes = {"get": PluginLogsQuerySerializer}
    response_serializer_class = PluginLogsResponseSerializer

    @extend_schema(parameters=[PluginLogsQuerySerializer], responses=PluginLogsResponseSerializer)
    def get(self, request, plugin_id):
        """处理插件日志分页查询的 GET 请求。"""
        return plugin_api.get_plugin_logs(request, plugin_id=plugin_id)


class PluginDumpsAPIView(SerializerAPIView):
    """插件调试转储接口：列出与清空插件崩溃转储记录。"""

    query_serializer_classes = {"get": PluginDumpsQuerySerializer}
    response_serializer_classes = {
        "get": PluginDumpsResponseSerializer,
        "delete": PluginDumpDeleteResponseSerializer,
    }

    @extend_schema(parameters=[PluginDumpsQuerySerializer], responses=PluginDumpsResponseSerializer)
    def get(self, request, plugin_id):
        """处理插件崩溃转储清单查询的 GET 请求。"""
        return plugin_api.list_plugin_dumps(request, plugin_id=plugin_id)

    @extend_schema(responses=PluginDumpDeleteResponseSerializer)
    def delete(self, request, plugin_id):
        """处理插件崩溃转储清空的 DELETE 请求。"""
        return plugin_api.clear_plugin_dumps(request, plugin_id=plugin_id)


class PluginDumpDetailAPIView(SerializerAPIView):
    """插件转储详情接口：查看与删除单条插件崩溃转储记录。"""

    query_serializer_classes = {"get": PluginDumpDetailQuerySerializer}
    response_serializer_classes = {
        "get": PluginDumpDetailResponseSerializer,
        "delete": PluginDumpDeleteResponseSerializer,
    }

    @extend_schema(parameters=[PluginDumpDetailQuerySerializer], responses=PluginDumpDetailResponseSerializer)
    def get(self, request, plugin_id, dump_id):
        """处理单条插件转储详情查询的 GET 请求。"""
        return plugin_api.get_plugin_dump_detail(request, plugin_id=plugin_id, dump_id=dump_id)

    @extend_schema(responses=PluginDumpDeleteResponseSerializer)
    def delete(self, request, plugin_id, dump_id):
        """处理单条插件转储删除的 DELETE 请求。"""
        return plugin_api.delete_plugin_dump(request, plugin_id=plugin_id, dump_id=dump_id)


class PluginDevtoolsCatalogAPIView(SerializerAPIView):
    """开发者工具目录接口：返回全部可用的开发调试工具。"""

    response_serializer_class = PluginDevtoolsResponseSerializer

    @extend_schema(responses=PluginDevtoolsResponseSerializer)
    def get(self, request):
        """处理开发者工具目录查询的 GET 请求。"""
        return plugin_api.get_devtools_catalog(request)


class PluginDevtoolsValidateAPIView(SerializerAPIView):
    """开发者工具校验接口：校验插件代码或配置的正确性。"""

    request_serializer_classes = {"post": PluginDevtoolsValidateSerializer}
    response_serializer_classes = {"post": PluginDevtoolsResponseSerializer}

    @extend_schema(request=PluginDevtoolsValidateSerializer, responses=PluginDevtoolsResponseSerializer)
    def post(self, request):
        """处理开发者工具校验的 POST 请求。"""
        return plugin_api.validate_devtools(request)


class PluginDevtoolsTestAPIView(SerializerAPIView):
    """开发者工具测试接口：对插件代码或功能执行测试。"""

    request_serializer_classes = {"post": PluginDevtoolsTestSerializer}
    response_serializer_classes = {"post": PluginDevtoolsResponseSerializer}

    @extend_schema(request=PluginDevtoolsTestSerializer, responses=PluginDevtoolsResponseSerializer)
    def post(self, request):
        """处理开发者工具测试的 POST 请求。"""
        return plugin_api.test_devtools(request)


class PluginDevtoolsAnalyzeAPIView(SerializerAPIView):
    """开发者工具分析接口：对插件代码或结构执行分析。"""

    request_serializer_classes = {"post": PluginDevtoolsValidateSerializer}
    response_serializer_classes = {"post": PluginDevtoolsResponseSerializer}

    @extend_schema(request=PluginDevtoolsValidateSerializer, responses=PluginDevtoolsResponseSerializer)
    def post(self, request):
        """处理开发者工具分析的 POST 请求。"""
        return plugin_api.analyze_devtools(request)


class PluginDevtoolsProfileAPIView(SerializerAPIView):
    """开发者工具性能分析接口：对插件执行性能剖析。"""

    request_serializer_classes = {"post": PluginDevtoolsValidateSerializer}
    response_serializer_classes = {"post": PluginDevtoolsResponseSerializer}

    @extend_schema(request=PluginDevtoolsValidateSerializer, responses=PluginDevtoolsResponseSerializer)
    def post(self, request):
        """处理开发者工具性能剖析的 POST 请求。"""
        return plugin_api.profile_devtools(request)


class PluginDevtoolsJobAPIView(SerializerAPIView):
    """开发者工具任务接口：查询异步分析/测试任务的执行结果。"""

    response_serializer_class = PluginDevtoolsResponseSerializer

    @extend_schema(responses=PluginDevtoolsResponseSerializer)
    def get(self, request, job_id):
        """处理开发者工具任务结果查询的 GET 请求。"""
        return plugin_api.get_devtools_job(request, job_id=job_id)


class PluginTraceSessionsAPIView(SerializerAPIView):
    """插件跟踪会话接口：创建新的插件调试跟踪会话。"""

    request_serializer_classes = {"post": PluginTraceSessionCreateSerializer}
    response_serializer_classes = {"post": PluginDevtoolsResponseSerializer}

    @extend_schema(request=PluginTraceSessionCreateSerializer, responses=PluginDevtoolsResponseSerializer)
    def post(self, request, plugin_id):
        """处理插件跟踪会话创建的 POST 请求。"""
        return plugin_api.create_trace_session(request, plugin_id=plugin_id)


class PluginTraceSessionDetailAPIView(SerializerAPIView):
    """插件跟踪会话详情接口：关闭指定的调试跟踪会话。"""

    response_serializer_class = PluginDevtoolsResponseSerializer

    @extend_schema(request=None, responses=PluginDevtoolsResponseSerializer)
    def delete(self, request, plugin_id, session_id):
        """处理插件跟踪会话关闭的 DELETE 请求。"""
        return plugin_api.close_trace_session(request, plugin_id=plugin_id, session_id=session_id)


class PluginTraceEventsAPIView(SerializerAPIView):
    """插件跟踪事件接口：查询调试跟踪会话产生的事件。"""

    query_serializer_classes = {"get": PluginTraceQuerySerializer}
    response_serializer_class = PluginDevtoolsResponseSerializer

    @extend_schema(parameters=[PluginTraceQuerySerializer], responses=PluginDevtoolsResponseSerializer)
    def get(self, request, plugin_id):
        """处理插件跟踪事件查询的 GET 请求。"""
        return plugin_api.get_trace_events(request, plugin_id=plugin_id)


class PluginDevtoolsDiagnosticsAPIView(SerializerAPIView):
    """插件诊断接口：返回插件的运行时诊断信息。"""

    response_serializer_class = PluginDevtoolsResponseSerializer

    @extend_schema(responses=PluginDevtoolsResponseSerializer)
    def get(self, request, plugin_id):
        """处理插件诊断信息查询的 GET 请求。"""
        return plugin_api.get_devtools_diagnostics(request, plugin_id=plugin_id)


class PluginDevtoolsModelRowsAPIView(SerializerAPIView):
    """插件模型数据接口：分页查看插件数据模型的行记录。"""

    query_serializer_classes = {"get": PluginDevtoolsPageQuerySerializer}
    response_serializer_class = PluginDevtoolsResponseSerializer

    @extend_schema(parameters=[PluginDevtoolsPageQuerySerializer], responses=PluginDevtoolsResponseSerializer)
    def get(self, request, plugin_id, model_name):
        """处理插件模型数据分页查询的 GET 请求。"""
        return plugin_api.get_devtools_model_rows(request, plugin_id=plugin_id, model_name=model_name)


class PluginDevtoolsAuditAPIView(SerializerAPIView):
    """插件审计接口：分页查看插件的操作审计记录。"""

    query_serializer_classes = {"get": PluginDevtoolsPageQuerySerializer}
    response_serializer_class = PluginDevtoolsResponseSerializer

    @extend_schema(parameters=[PluginDevtoolsPageQuerySerializer], responses=PluginDevtoolsResponseSerializer)
    def get(self, request, plugin_id):
        """处理插件审计记录分页查询的 GET 请求。"""
        return plugin_api.get_devtools_audit(request, plugin_id=plugin_id)


class PluginDevtoolsHookProbeAPIView(SerializerAPIView):
    """插件 Hook 探测接口：探测插件注册的 Hook 及其行为。"""

    request_serializer_classes = {"post": PluginHookProbeSerializer}
    response_serializer_classes = {"post": PluginDevtoolsResponseSerializer}

    @extend_schema(request=PluginHookProbeSerializer, responses=PluginDevtoolsResponseSerializer)
    def post(self, request, plugin_id):
        """处理插件 Hook 探测的 POST 请求。"""
        return plugin_api.probe_plugin_hook(request, plugin_id=plugin_id)


class PluginDevtoolsActionProbeAPIView(SerializerAPIView):
    """插件动作探测接口：探测插件向节点注册的 action。"""

    request_serializer_classes = {"post": PluginActionProbeSerializer}
    response_serializer_classes = {"post": PluginDevtoolsResponseSerializer}

    @extend_schema(request=PluginActionProbeSerializer, responses=PluginDevtoolsResponseSerializer)
    def post(self, request, plugin_id):
        """处理插件节点 action 探测的 POST 请求。"""
        return plugin_api.probe_node_action(request, plugin_id=plugin_id)


class PluginDevtoolsApiProbeAPIView(SerializerAPIView):
    """插件 API 探测接口：经统一路由分发器探测插件自定义 HTTP 路由。"""

    request_serializer_classes = {"post": PluginApiProbeSerializer}
    response_serializer_classes = {"post": PluginDevtoolsResponseSerializer}

    @extend_schema(request=PluginApiProbeSerializer, responses=PluginDevtoolsResponseSerializer)
    def post(self, request, plugin_id):
        """处理插件自定义 HTTP 路由探测的 POST 请求。"""
        def _dispatch(probe_request, *, plugin_id, route_path, method):
            """把探测请求按指定 HTTP 方法转发给插件路由视图执行。"""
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
    """插件流探测接口：探测插件的流式通道行为。"""

    request_serializer_classes = {"post": PluginStreamProbeSerializer}
    response_serializer_classes = {"post": PluginDevtoolsResponseSerializer}

    @extend_schema(request=PluginStreamProbeSerializer, responses=PluginDevtoolsResponseSerializer)
    def post(self, request, plugin_id):
        """处理插件流通道探测的 POST 请求。"""
        return plugin_api.probe_plugin_stream(request, plugin_id=plugin_id)


class PluginDevtoolsStorageProbeAPIView(SerializerAPIView):
    """插件存储探测接口：探测插件对宿主对象存储的访问行为。"""

    request_serializer_classes = {"post": PluginStorageProbeSerializer}
    response_serializer_classes = {"post": PluginDevtoolsResponseSerializer}

    @extend_schema(request=PluginStorageProbeSerializer, responses=PluginDevtoolsResponseSerializer)
    def post(self, request, plugin_id):
        """处理插件对象存储探测的 POST 请求。"""
        return plugin_api.probe_plugin_storage(request, plugin_id=plugin_id)


class PluginUserPreferencesAPIView(SerializerAPIView):
    """插件用户偏好接口：读取、更新与删除当前用户在插件下的偏好设置。"""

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
        """处理插件用户偏好读取的 GET 请求。"""
        return plugin_api.get_user_preferences(request, plugin_id=plugin_id)

    @extend_schema(request=PluginUserPreferenceUpsertSerializer, responses=PluginUserPreferenceResponseSerializer)
    def put(self, request, plugin_id):
        """处理插件用户偏好更新的 PUT 请求。"""
        return plugin_api.put_user_preferences(request, plugin_id=plugin_id)

    @extend_schema(request=PluginUserPreferenceDeleteSerializer, responses=PluginUserPreferenceResponseSerializer)
    def delete(self, request, plugin_id):
        """处理插件用户偏好删除的 DELETE 请求。"""
        return plugin_api.delete_user_preferences(request, plugin_id=plugin_id)


class PluginSourceMapAPIView(SerializerAPIView):
    """插件源码映射接口：返回插件前端 sourcemap 资源。"""

    response_serializer_class = PluginDevtoolsResponseSerializer

    @extend_schema(responses=PluginDevtoolsResponseSerializer)
    def get(self, request, plugin_id):
        """处理插件前端 sourcemap 读取的 GET 请求。"""
        return plugin_api.get_plugin_source_map(request, plugin_id=plugin_id)


class PluginStacktraceSymbolicateAPIView(SerializerAPIView):
    """堆栈符号化接口：将插件崩溃堆栈还原为可读的函数与行号。"""

    request_serializer_classes = {"post": PluginStacktraceSymbolicateSerializer}
    response_serializer_classes = {"post": PluginDevtoolsResponseSerializer}

    @extend_schema(request=PluginStacktraceSymbolicateSerializer, responses=PluginDevtoolsResponseSerializer)
    def post(self, request, plugin_id):
        """处理插件堆栈符号化的 POST 请求。"""
        return plugin_api.symbolicate_plugin_stacktrace(request, plugin_id=plugin_id)


class PluginPackageInstallAPIView(SerializerAPIView):
    """插件依赖安装接口：为插件安装声明的 Python 依赖包。"""

    request_serializer_classes = {"post": PluginPackageSerializer}
    response_serializer_classes = {"post": PluginMessageResponseSerializer}

    @extend_schema(request=PluginPackageSerializer, responses=PluginMessageResponseSerializer)
    def post(self, request, plugin_id):
        """处理插件依赖安装的 POST 请求。"""
        return plugin_api.install_package(request, plugin_id=plugin_id)


class PluginPackageUninstallAPIView(SerializerAPIView):
    """插件依赖卸载接口：卸载插件的 Python 依赖包。"""

    request_serializer_classes = {"post": PluginPackageSerializer}
    response_serializer_classes = {"post": PluginMessageResponseSerializer}

    @extend_schema(request=PluginPackageSerializer, responses=PluginMessageResponseSerializer)
    def post(self, request, plugin_id):
        """处理插件依赖卸载的 POST 请求。"""
        return plugin_api.uninstall_package(request, plugin_id=plugin_id)


class PluginPermissionsApproveAPIView(SerializerAPIView):
    """插件权限审批接口：审批插件声明的高风险权限。"""

    request_serializer_classes = {"post": PluginPermissionsApproveSerializer}
    response_serializer_classes = {"post": PluginPermissionApprovalResponseSerializer}

    @extend_schema(request=PluginPermissionsApproveSerializer, responses=PluginPermissionApprovalResponseSerializer)
    def post(self, request, plugin_id):
        """处理插件权限审批的 POST 请求。"""
        return plugin_api.approve_permissions(request, plugin_id=plugin_id)


class PluginAgreementsAcceptAPIView(SerializerAPIView):
    """插件协议接受接口：接受插件要求用户签署的协议条款。"""

    request_serializer_classes = {"post": PluginAgreementsAcceptSerializer}
    response_serializer_classes = {"post": PluginAgreementApprovalResponseSerializer}

    @extend_schema(request=PluginAgreementsAcceptSerializer, responses=PluginAgreementApprovalResponseSerializer)
    def post(self, request, plugin_id):
        """处理插件协议接受的 POST 请求。"""
        return plugin_api.accept_agreements(request, plugin_id=plugin_id)


class PluginNodeUsageAPIView(SerializerAPIView):
    """插件节点用量接口：为插件提供指定节点的资源用量数据。"""

    query_serializer_classes = {"get": PluginNodeUuidQuerySerializer}
    response_serializer_class = PluginNodeUsageResponseSerializer

    @extend_schema(parameters=[PluginNodeUuidQuerySerializer], responses=PluginNodeUsageResponseSerializer)
    def get(self, request, plugin_id):
        """处理插件节点用量查询的 GET 请求。"""
        return plugin_api.plugin_node_usage(request, plugin_id=plugin_id)


class PluginNodeEventsAPIView(SerializerAPIView):
    """插件节点事件接口：为插件查询节点事件列表。"""

    query_serializer_classes = {"get": PluginNodeEventsQuerySerializer}
    response_serializer_class = PluginNodeEventsResponseSerializer

    @extend_schema(parameters=[PluginNodeEventsQuerySerializer], responses=PluginNodeEventsResponseSerializer)
    def get(self, request, plugin_id):
        """处理插件节点事件查询的 GET 请求。"""
        return plugin_api.plugin_node_events(request, plugin_id=plugin_id)


class PluginCreateNodeEventAPIView(SerializerAPIView):
    """插件创建节点事件接口：允许插件创建节点事件记录。"""

    request_serializer_classes = {"post": PluginCreateNodeEventSerializer}
    response_serializer_classes = {"post": PluginEventIdResponseSerializer}

    @extend_schema(request=PluginCreateNodeEventSerializer, responses=PluginEventIdResponseSerializer)
    def post(self, request, plugin_id):
        """处理插件创建节点事件的 POST 请求。"""
        return plugin_api.plugin_create_node_event(request, plugin_id=plugin_id)


class PluginNodeAlarmAPIView(SerializerAPIView):
    """插件节点告警接口：为插件查询节点告警状态。"""

    query_serializer_classes = {"get": PluginNodeUuidQuerySerializer}
    response_serializer_class = PluginNodeAlarmResponseSerializer

    @extend_schema(parameters=[PluginNodeUuidQuerySerializer], responses=PluginNodeAlarmResponseSerializer)
    def get(self, request, plugin_id):
        """处理插件节点告警查询的 GET 请求。"""
        return plugin_api.plugin_node_alarm(request, plugin_id=plugin_id)


class PluginSetNodeAlarmAPIView(SerializerAPIView):
    """插件设置节点告警接口：允许插件为节点设置告警标记。"""

    request_serializer_classes = {"post": PluginSetNodeAlarmSerializer}
    response_serializer_classes = {"post": PluginMessageResponseSerializer}

    @extend_schema(request=PluginSetNodeAlarmSerializer, responses=PluginMessageResponseSerializer)
    def post(self, request, plugin_id):
        """处理插件设置节点告警的 POST 请求。"""
        return plugin_api.plugin_set_node_alarm(request, plugin_id=plugin_id)


class PluginNodePerformanceAPIView(SerializerAPIView):
    """插件节点性能接口：为插件查询节点性能监控数据。"""

    query_serializer_classes = {"get": PluginNodePerformanceQuerySerializer}
    response_serializer_class = PluginNodePerformanceResponseSerializer

    @extend_schema(parameters=[PluginNodePerformanceQuerySerializer], responses=PluginNodePerformanceResponseSerializer)
    def get(self, request, plugin_id):
        """处理插件节点性能查询的 GET 请求。"""
        return plugin_api.plugin_node_performance(request, plugin_id=plugin_id)


class PluginNodeProcessesAPIView(SerializerAPIView):
    """插件节点进程接口：为插件查询节点上的进程列表。"""

    query_serializer_classes = {"get": PluginNodeUuidQuerySerializer}
    response_serializer_class = PluginNodeProcessesResponseSerializer

    @extend_schema(parameters=[PluginNodeUuidQuerySerializer], responses=PluginNodeProcessesResponseSerializer)
    def get(self, request, plugin_id):
        """处理插件节点进程查询的 GET 请求。"""
        return plugin_api.plugin_node_processes(request, plugin_id=plugin_id)


class PluginKillProcessAPIView(SerializerAPIView):
    """插件终止进程接口：允许插件终止节点上的指定进程。"""

    request_serializer_classes = {"post": PluginKillProcessSerializer}
    response_serializer_classes = {"post": PluginMessageResponseSerializer}

    @extend_schema(request=PluginKillProcessSerializer, responses=PluginMessageResponseSerializer)
    def post(self, request, plugin_id):
        """处理插件终止进程的 POST 请求。"""
        return plugin_api.plugin_kill_process(request, plugin_id=plugin_id)


class PluginGroupsAPIView(SerializerAPIView):
    """插件节点分组接口：为插件查询节点分组列表。"""

    query_serializer_classes = {"get": PluginGroupsQuerySerializer}
    response_serializer_class = PluginGroupsResponseSerializer

    @extend_schema(parameters=[PluginGroupsQuerySerializer], responses=PluginGroupsResponseSerializer)
    def get(self, request, plugin_id):
        """处理插件节点分组列表查询的 GET 请求。"""
        return plugin_api.plugin_groups(request, plugin_id=plugin_id)


class PluginGroupDetailAPIView(SerializerAPIView):
    """插件分组详情接口：为插件查询单个节点分组的详情。"""

    query_serializer_classes = {"get": PluginGroupIdQuerySerializer}
    response_serializer_class = PluginGroupDetailResponseSerializer

    @extend_schema(parameters=[PluginGroupIdQuerySerializer], responses=PluginGroupDetailResponseSerializer)
    def get(self, request, plugin_id):
        """处理插件分组详情查询的 GET 请求。"""
        return plugin_api.plugin_group_detail(request, plugin_id=plugin_id)


class PluginGroupNodesAPIView(SerializerAPIView):
    """插件分组节点接口：为插件查询指定分组下的节点列表。"""

    query_serializer_classes = {"get": PluginGroupIdQuerySerializer}
    response_serializer_class = PluginGroupNodesResponseSerializer

    @extend_schema(parameters=[PluginGroupIdQuerySerializer], responses=PluginGroupNodesResponseSerializer)
    def get(self, request, plugin_id):
        """处理插件分组节点列表查询的 GET 请求。"""
        return plugin_api.plugin_group_nodes(request, plugin_id=plugin_id)


class PluginCreateGroupAPIView(SerializerAPIView):
    """插件创建分组接口：允许插件创建节点分组。"""

    request_serializer_classes = {"post": PluginGroupSerializer}
    response_serializer_classes = {"post": PluginGroupIdResponseSerializer}

    @extend_schema(request=PluginGroupSerializer, responses=PluginGroupIdResponseSerializer)
    def post(self, request, plugin_id):
        """处理插件创建分组的 POST 请求。"""
        return plugin_api.plugin_create_group(request, plugin_id=plugin_id)


class PluginUpdateGroupAPIView(SerializerAPIView):
    """插件更新分组接口：允许插件修改节点分组信息。"""

    request_serializer_classes = {"post": PluginGroupUpdateSerializer}
    response_serializer_classes = {"post": PluginGroupIdResponseSerializer}

    @extend_schema(request=PluginGroupUpdateSerializer, responses=PluginGroupIdResponseSerializer)
    def post(self, request, plugin_id):
        """处理插件更新分组的 POST 请求。"""
        return plugin_api.plugin_update_group(request, plugin_id=plugin_id)


class PluginDeleteGroupAPIView(SerializerAPIView):
    """插件删除分组接口：允许插件删除节点分组。"""

    request_serializer_classes = {"post": PluginGroupDeleteSerializer}
    response_serializer_classes = {"post": PluginMessageResponseSerializer}

    @extend_schema(request=PluginGroupDeleteSerializer, responses=PluginMessageResponseSerializer)
    def post(self, request, plugin_id):
        """处理插件删除分组的 POST 请求。"""
        return plugin_api.plugin_delete_group(request, plugin_id=plugin_id)


class PluginExecuteCommandAPIView(SerializerAPIView):
    """插件执行命令接口：经审批门控向节点集群下发命令。"""

    request_serializer_classes = {"post": PluginExecuteCommandSerializer}
    response_serializer_classes = {"post": PluginTaskUuidResponseSerializer}

    @extend_schema(request=PluginExecuteCommandSerializer, responses=PluginTaskUuidResponseSerializer)
    def post(self, request, plugin_id):
        """处理插件执行命令的 POST 请求。"""
        return plugin_api.plugin_execute_command(request, plugin_id=plugin_id)


class PluginCommandInfoAPIView(SerializerAPIView):
    """插件命令信息接口：查询命令任务的执行信息与状态。"""

    query_serializer_classes = {"get": PluginTaskUuidQuerySerializer}
    response_serializer_class = PluginCommandInfoResponseSerializer

    @extend_schema(parameters=[PluginTaskUuidQuerySerializer], responses=PluginCommandInfoResponseSerializer)
    def get(self, request, plugin_id):
        """处理插件命令信息查询的 GET 请求。"""
        return plugin_api.plugin_command_info(request, plugin_id=plugin_id)


class PluginCommandResultsAPIView(SerializerAPIView):
    """插件命令结果接口：查询命令任务在各节点的执行结果。"""

    query_serializer_classes = {"get": PluginTaskUuidQuerySerializer}
    response_serializer_class = PluginCommandResultsResponseSerializer

    @extend_schema(parameters=[PluginTaskUuidQuerySerializer], responses=PluginCommandResultsResponseSerializer)
    def get(self, request, plugin_id):
        """处理插件命令结果查询的 GET 请求。"""
        return plugin_api.plugin_command_results(request, plugin_id=plugin_id)


class PluginCommandOutputAPIView(SerializerAPIView):
    """插件命令输出接口：查询命令任务产生的输出内容。"""

    query_serializer_classes = {"get": PluginCommandOutputQuerySerializer}
    response_serializer_class = PluginCommandOutputResponseSerializer

    @extend_schema(parameters=[PluginCommandOutputQuerySerializer], responses=PluginCommandOutputResponseSerializer)
    def get(self, request, plugin_id):
        """处理插件命令输出查询的 GET 请求。"""
        return plugin_api.plugin_command_output(request, plugin_id=plugin_id)


class PluginCreateDistributionTaskAPIView(SerializerAPIView):
    """插件文件分发任务接口：创建集群文件分发任务。"""

    request_serializer_classes = {"post": PluginDistributionTaskCreateSerializer}
    response_serializer_classes = {"post": PluginTaskUuidResponseSerializer}

    @extend_schema(request=PluginDistributionTaskCreateSerializer, responses=PluginTaskUuidResponseSerializer)
    def post(self, request, plugin_id):
        """处理插件创建文件分发任务的 POST 请求。"""
        return plugin_api.plugin_create_distribution_task(request, plugin_id=plugin_id)


class PluginDistributionTasksAPIView(SerializerAPIView):
    """插件分发任务列表接口：查询文件分发任务清单。"""

    query_serializer_classes = {"get": PluginDistributionTasksQuerySerializer}
    response_serializer_class = PluginDistributionTasksResponseSerializer

    @extend_schema(parameters=[PluginDistributionTasksQuerySerializer], responses=PluginDistributionTasksResponseSerializer)
    def get(self, request, plugin_id):
        """处理插件分发任务清单查询的 GET 请求。"""
        return plugin_api.plugin_distribution_tasks(request, plugin_id=plugin_id)


class PluginDistributionTaskDetailAPIView(SerializerAPIView):
    """插件分发任务详情接口：查询单个文件分发任务的执行详情。"""

    query_serializer_classes = {"get": PluginTaskUuidQuerySerializer}
    response_serializer_class = PluginDistributionTaskDetailResponseSerializer

    @extend_schema(parameters=[PluginTaskUuidQuerySerializer], responses=PluginDistributionTaskDetailResponseSerializer)
    def get(self, request, plugin_id):
        """处理插件分发任务详情查询的 GET 请求。"""
        return plugin_api.plugin_distribution_task_detail(request, plugin_id=plugin_id)


class PluginRouteAPIView(SerializerAPIView):
    """插件自定义路由接口：统一承接插件注册的自定义 HTTP 路由。"""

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

    def perform_content_negotiation(self, request, force=False):
        """Only the exact host-owned execution search SSE route bypasses JSON Accept negotiation."""
        path = str(self.kwargs.get("route_path", "")).strip("/")
        from src.apps.core.business_logs.execution_binding import is_event_path
        if (request.method == "GET"
                and is_event_path(self.kwargs.get("plugin_id"), path)
                and "text/event-stream" in request.headers.get("Accept", "")):
            # The host constructs StreamingHttpResponse, which DRF does not render.
            # Ordinary errors still use the normal JSON renderer.
            return super().perform_content_negotiation(request, force=True)
        return super().perform_content_negotiation(request, force=force)

    def initial(self, request: Request, *args: object, **kwargs: object) -> None:
        """在 DRF 解析前缓存原始请求体，供受控代理类插件路由读取。"""
        if request.method.lower() in self.request_serializer_classes:
            request.body
        return super().initial(request, *args, **kwargs)

    @extend_schema(responses=PluginRouteResponseSerializer)
    def get(self, request, plugin_id, route_path):
        """处理插件自定义路由 GET 请求。"""
        return plugin_api.plugin_route_handler(request, plugin_id=plugin_id, route_path=route_path)

    @extend_schema(request=PluginRoutePayloadSerializer, responses=PluginRouteResponseSerializer)
    def post(self, request, plugin_id, route_path):
        """处理插件自定义路由 POST 请求。"""
        return plugin_api.plugin_route_handler(request, plugin_id=plugin_id, route_path=route_path)

    @extend_schema(request=PluginRoutePayloadSerializer, responses=PluginRouteResponseSerializer)
    def put(self, request, plugin_id, route_path):
        """处理插件自定义路由 PUT 请求。"""
        return plugin_api.plugin_route_handler(request, plugin_id=plugin_id, route_path=route_path)

    @extend_schema(request=PluginRoutePayloadSerializer, responses=PluginRouteResponseSerializer)
    def patch(self, request, plugin_id, route_path):
        """处理插件自定义路由 PATCH 请求。"""
        return plugin_api.plugin_route_handler(request, plugin_id=plugin_id, route_path=route_path)

    @extend_schema(request=PluginRoutePayloadSerializer, responses=PluginRouteResponseSerializer)
    def delete(self, request, plugin_id, route_path):
        """处理插件自定义路由 DELETE 请求。"""
        return plugin_api.plugin_route_handler(request, plugin_id=plugin_id, route_path=route_path)
