"""插件 SDK 基类：定义 BasePlugin 生命周期、事件与宿主能力注册契约，以及 PluginContext 运行上下文。

内置与外置插件均继承 BasePlugin 获取宿主能力；每个能力入口内部先做权限
校验再委托注册表/Port，插件不得绕过基类直接触达宿主内部对象。
"""

from abc import ABC, abstractmethod
from typing import Any, Callable, Optional, List, TYPE_CHECKING
import os

from src.apps.node_manager.rpc import default_plugin_rpc, default_process_rpc
from src.apps.plugin.permissions import is_scoped_plugin_permission, scoped_plugin_permission_matches
from src.apps.plugin.core.capabilities import RuntimeCapabilitySet
from src.apps.plugin.core.file_paths import check_data_dir, child_path
from src.util.datetime_utils import parse_datetime_as_aware
from src.util.logger import Log

if TYPE_CHECKING:
    from src.apps.plugin.core.event_bus import EventBus
    from src.apps.plugin.core.registry import PluginRegistry


def _trusted_internal_imports():
    """进入可信内部导入上下文，允许在沙箱内临时读取宿主内部模块。"""
    from src.apps.plugin.core.sandbox import trusted_internal_imports
    return trusted_internal_imports()


def _is_path_inside(base_path: str, candidate_path: str) -> bool:
    """判断 candidate_path 是否位于 base_path 之内（按 realpath 解析软链后比较）。"""
    import os
    base_real = os.path.realpath(base_path)
    candidate_real = os.path.realpath(candidate_path)
    try:
        return os.path.commonpath([base_real, candidate_real]) == base_real
    except ValueError:
        return False


def _is_read_mode(mode: str) -> bool:
    """判断打开模式是否为只读模式。"""
    return mode in ('r', 'rt', 'rb')


def _is_write_mode(mode: str) -> bool:
    """判断打开模式是否为写入模式。"""
    return mode in ('w', 'wt', 'wb', 'a', 'at', 'ab', 'x', 'xt', 'xb')


def _iso_datetime(value) -> str | None:
    """将宿主能力暴露的时间统一为含偏移的 ISO 8601 字符串。"""
    parsed = parse_datetime_as_aware(value)
    return parsed.isoformat() if parsed is not None else None


def _context_permissions(context: 'PluginContext') -> list:
    """返回插件上下文权限列表的副本。"""
    return list(context._permissions)

HOOK_EVENT_MAP = {
    'on_node_online': 'node.online',
    'on_node_offline': 'node.offline',
    'on_node_alarm': 'node.alarm',
    'on_node_alarm_resolved': 'node.alarm_resolved',
    'on_node_info_updated': 'node.info_updated',
    'on_node_usage_updated': 'node.usage_updated',
    'on_user_login': 'user.login',
    'on_user_logout': 'user.logout',
    'on_setting_changed': 'system.setting_changed',
    'on_plugin_loaded': 'system.plugin_loaded',
    'on_plugin_unloaded': 'system.plugin_unloaded',
    'on_group_created': 'group.created',
    'on_group_updated': 'group.updated',
    'on_group_deleted': 'group.deleted',
    # 命令开始执行：桥接方 CLUSTER_COMMAND_START→command.executed（plugin_bridge._EVENT_MAP），
    # 历史别名 command.start 不在 _builtin_events 内，已替换
    'on_command_start': 'command.executed',
    'on_command_output': 'command.output',
    # 命令完成：宿主经域事件 CLUSTER_COMMAND_COMPLETED → command.completed
    # 桥接发布（插件总线）。注意不要改回历史名 command.complete（无任何宿主
    # 发布方、已从内置事件契约移除）；订阅命令完成的插件事件名用 command.completed。
    'on_command_complete': 'command.completed',
    'on_file_distribution_created': 'file_distribution.created',
    # canonical 名对齐 _builtin_events（docs 声明 file_download.success 为历史别名）
    'on_file_download_success': 'file.download_success',
    'on_file_download_failure': 'file.download_failure',
}


class BasePlugin(ABC):
    """插件基类：定义生命周期钩子、事件订阅/发布与宿主能力注册契约。

    子类实现 on_load 等生命周期方法；所有宿主能力调用先经
    ``_require_permission`` 权限校验，再委托 context 中的注册表或 Port。
    """

    plugin_id: str = ''
    plugin_name: str = ''
    version: str = '1.0.0'
    author: str = ''
    description: str = ''
    #: 插件源码根目录。由加载器写入；未经过加载流程的替代实现取空串。
    #: 网关与存储适配器直接读取该属性，因此必须是基类契约而不是可选属性。
    plugin_dir: str = ''

    _context: 'PluginContext' = None
    event_handlers: dict[str, Callable] = {}

    def set_context(self, context: 'PluginContext'):
        """注入插件运行上下文（由插件加载器调用）。"""
        self._context = context

    @property
    def context(self) -> 'PluginContext':
        """返回当前插件运行上下文。"""
        return self._context

    @abstractmethod
    def on_load(self):
        """插件加载时调用 — 初始化资源、注册事件、注册路由"""

    def on_unload(self):
        """插件卸载时调用 — 清理资源、取消订阅"""

    def on_enable(self):
        """插件启用时调用 — 启动功能"""

    def on_disable(self):
        """插件禁用时调用 — 停止功能"""

    def on_node_online(self, event):
        """节点上线时触发 — event.data = {uuid, name}"""

    def on_node_offline(self, event):
        """节点下线时触发 — event.data = {uuid, name}"""

    def on_node_alarm(self, event):
        """节点告警时触发 — event.data = 告警详情"""

    def on_node_alarm_resolved(self, event):
        """告警解除时触发"""

    def on_node_info_updated(self, event):
        """节点信息更新时触发"""

    def on_node_usage_updated(self, event):
        """节点使用率更新时触发"""

    def on_user_login(self, event):
        """用户登录时触发"""

    def on_user_logout(self, event):
        """用户注销时触发"""

    def on_setting_changed(self, event):
        """系统设置变更时触发"""

    def on_plugin_loaded(self, event):
        """其他插件加载时触发"""

    def on_plugin_unloaded(self, event):
        """其他插件卸载时触发"""

    def on_group_created(self, event):
        """集群创建时触发 — event.data = {group_id, name, leader, nodes}"""

    def on_group_updated(self, event):
        """集群更新时触发 — event.data = {group_id, changes}"""

    def on_group_deleted(self, event):
        """集群删除时触发 — event.data = {group_id, name}"""

    def on_command_start(self, event):
        """集群命令开始执行 — event.data = {task_uuid, group_id, shell, user}"""

    def on_command_output(self, event):
        """集群命令输出 — event.data = {task_uuid, node_uuid, line}"""

    def on_command_complete(self, event):
        """集群命令完成（订阅事件名 command.completed）— event.data = {task_uuid, node_uuid, code, error}"""

    def on_file_distribution_created(self, event):
        """文件分发任务创建 — event.data = {task_uuid, group_id, files}"""

    def on_file_download_success(self, event):
        """节点文件下载成功 — event.data = {task_uuid, node_uuid, file}"""

    def on_file_download_failure(self, event):
        """节点文件下载失败 — event.data = {task_uuid, node_uuid, file, error}"""

    def search_help(
        self,
        user_id: int,
        query: str,
        *,
        language: str = "zh-CN",
        limit: int = 5,
    ) -> dict[str, object]:
        """通过宿主注册表检索当前用户可见的系统与插件文档。"""

        self._require_permission(self, "help.search")
        normalized_query = str(query or "").strip()
        if len(normalized_query) < 2 or len(normalized_query) > 200:
            raise ValueError("帮助查询长度必须为 2 到 200 个字符")
        with _trusted_internal_imports():
            from src.apps.core.help.service import search_help_for_user

            results = search_help_for_user(
                int(user_id),
                normalized_query,
                language=str(language or "zh-CN")[:24],
                limit=max(1, min(int(limit), 5)),
            )
        return {
            "query": normalized_query,
            "results": [result.to_dict() for result in results],
            "count": len(results),
        }

    def subscribe_event(self, event_name: str, handler=None, _bypass_allowlist: bool = False):
        """订阅事件（需要 event.subscribe 权限 + manifest 事件白名单校验）。

        Args:
            event_name (str): 事件名（格式 ``namespace:name`` 或 ``namespace.name``）
            handler: 事件处理器，为空时使用 ``_default_event_handler``
            _bypass_allowlist (bool): 历史兼容参数，现不再跳过 manifest 白名单

        Raises:
            PermissionError: 当 manifest 未声明事件白名单或 ``event_name`` 不在内
            ValueError: 当 ``event_name`` 不是非空字符串
        """
        BasePlugin._require_permission(self, 'event.subscribe')
        if not isinstance(event_name, str) or not event_name.strip():
            raise ValueError('event_name 必须为非空字符串')
        allowed_events = self._get_allowed_events()
        if not allowed_events or event_name not in allowed_events:
            raise PermissionError(f"插件 manifest 未声明订阅事件: {event_name}")
        if handler is None:
            handler = self._default_event_handler

        async def invoke_subscriber(event):
            """经插件注册表调用本插件事件处理器并返回结果。"""
            return await self.context.registry.invoke_plugin_event(
                event.source_plugin,
                self.plugin_id,
                event.name,
                handler,
                event,
            )

        self.context.event_bus.subscribe(
            event_name,
            self.plugin_id,
            invoke_subscriber,
            timeout_seconds=self._manifest_event_timeout_seconds(),
        )

    def _manifest_event_timeout_seconds(self) -> int | None:
        """读取插件 manifest 声明的事件处理执行预算。

        事件处理器可能同步等待跨节点长任务（如 Runner 准备环境），默认
        30 秒超时会中断仍在进行的准备。声明了
        ``runtime.execution_timeout_seconds`` 的插件按该预算执行。
        """
        manifest = self._get_plugin_manifest()
        if not manifest:
            return None
        from src.apps.plugin.core.loader import manifest_execution_timeout_seconds

        return manifest_execution_timeout_seconds(manifest)

    def _get_allowed_events(self) -> tuple[str, ...]:
        """从 manifest 获取允许订阅的事件名列表。

        支持以下 manifest 字段（按优先级解析）：

        - ``subscribed_events``：事件名字符串列表
        - ``events.subscribe``：事件名字符串列表
        - ``events``：加载器解析的事件订阅条目（dict 含 ``name`` 或纯字符串）

        未声明任何事件订阅时返回空 tuple，调用方必须拒绝。
        """
        manifest = self._get_plugin_manifest()
        if not manifest:
            return ()
        events = manifest.get('subscribed_events')
        if events is None:
            events_nested = manifest.get('events')
            if isinstance(events_nested, dict):
                events = events_nested.get('subscribe') or events_nested.get('subscribed') or []
            else:
                events = events_nested
        if not events:
            return ()
        names: list[str] = []
        for entry in events:
            if isinstance(entry, dict):
                name = str(entry.get('name') or '').strip()
            else:
                name = str(entry or '').strip()
            if name:
                names.append(name)
        return tuple(names)

    def _get_plugin_manifest(self) -> dict | None:
        """获取当前插件的 manifest（通过加载器查询，找不到时回退到 context.manifest）。"""
        if not self.plugin_id:
            return self.context.manifest
        try:
            from src.apps.plugin.core.loader import PluginLoader
            loaded = PluginLoader().get_loaded_plugin(self.plugin_id)
            if loaded:
                return loaded.get('manifest') or None
        except Exception as exc:
            Log.warning(f"[BasePlugin] 插件 {self.plugin_id} 读取 manifest 失败: {exc}")
        return self.context.manifest

    def publish_event(self, event_name: str, data: Any = None):
        """向插件事件总线发布事件（需要 event.publish 权限）。"""
        BasePlugin._require_permission(self, 'event.publish')
        self._publish_internal_event(event_name, data)

    def publish_event_strict(self, event_name: str, data: Any = None):
        """严格模式发布事件：同步等待订阅者完成并汇总异常（需要 event.publish 权限）。"""
        BasePlugin._require_permission(self, 'event.publish')
        self.context.event_bus.publish_sync_strict(
            event_name, data, source_plugin=self.plugin_id
        )

    def _publish_internal_event(self, event_name: str, data: Any = None):
        """内部事件发布入口：不做公开权限校验，仅供宿主能力实现自身调用。"""
        self.context.event_bus.publish_sync(event_name, data, source_plugin=self.plugin_id)

    def register_node_action(
        self,
        action_name: str,
        handler=None,
        needs_signature: bool = False,
        direction: str = 'node_to_panel',
        timeout_seconds: int = 30,
        protocol_version: int = 1,
        guarded_input: dict | None = None,
    ):
        """注册当前插件拥有的节点 action 契约。"""
        BasePlugin._require_permission(self, 'node.action.critical' if needs_signature else 'node.action')
        if guarded_input is not None:
            BasePlugin._require_permission(self,'node.action.guarded_input')
        self.context.registry.register_node_action(
            self.plugin_id,
            action_name,
            handler,
            needs_signature,
            direction,
            timeout_seconds,
            protocol_version,
            **({'guarded_input':guarded_input} if guarded_input is not None else {}),
        )

    def unregister_node_action(self, action_name: str):
        """注销本插件先前注册的节点 action。"""
        self.context.registry.unregister_node_action(self.plugin_id, action_name)

    async def send_to_node(self, node_uuid: str, action: str, data: dict = None):
        """向指定节点发送动作（需要 node.command 权限）"""
        from asgiref.sync import sync_to_async

        BasePlugin._require_permission(self, 'node.command')
        full_action = f'plugin:{self.plugin_id}:{action}'
        action_info = self.context.registry.get_node_action(full_action)
        if not action_info or action_info.get('direction') not in {'panel_to_node', 'bidirectional'}:
            raise PermissionError(f"插件 {self.plugin_id} 未声明 Panel 下发 action: {action}")
        if action_info.get('guarded_input') is not None:
            raise PermissionError('declared guarded input requires protected host delivery')
        return await sync_to_async(default_plugin_rpc.invoke, thread_sensitive=False)(
            node_uuid,
            plugin_id=self.plugin_id,
            action=full_action,
            payload=data or {},
        )

    def send_to_node_sync(self, node_uuid: str, action: str, data: dict = None):
        """同步向指定节点发送动作（需要 node.command 权限）"""
        BasePlugin._require_permission(self, 'node.command')
        full_action = f'plugin:{self.plugin_id}:{action}'
        return default_plugin_rpc.invoke(
            node_uuid,
            plugin_id=self.plugin_id,
            action=full_action,
            payload=data or {},
        )

    def register_ws_route(
        self,
        path: str,
        consumer_class: type,
        required_permission: str = None,
        *,
        resource_scope: str = '',
        resource_param: str = '',
    ):
        """注册插件 WebSocket 路由（需要 ws.route 权限）。

        路由路径格式：/api/plugins/{plugin_id}/ws/{path}

        Args:
            path: 路由路径（相对于 /api/plugins/{plugin_id}/ws/）
            consumer_class: WebSocket Consumer 类
            required_permission: 所需权限
            resource_scope: 可选宿主前置资源作用域（"" | "node" | "node_group"）
            resource_param: 可选资源参数名
        """
        BasePlugin._require_permission(self, 'ws.route')
        self.context.registry.register_ws_route(
            self.plugin_id,
            path,
            consumer_class,
            required_permission,
            resource_scope=resource_scope,
            resource_param=resource_param,
        )

    def unregister_ws_route(self, path: str = None):
        """注销插件 WebSocket 路由。

        Args:
            path: 路由路径（为None时注销该插件所有路由）
        """
        self.context.registry.unregister_ws_route(self.plugin_id, path)

    def register_api_route(
        self,
        path: str,
        handler,
        methods: list = None,
        required_permission: str = 'plugin.manage',
        *,
        authentication: str = 'user',
        max_body_bytes: int | None = None,
        webhook_verifier=None,
        resource_scope: str = '',
        resource_param: str = '',
        download_stream: bool = False,
        admission_class: str = 'standard',
    ):
        """注册插件 HTTP API 路由（需要 api.route 权限；signed_webhook 需显式声明 api.route.signed_webhook）。"""
        BasePlugin._require_permission(self, 'api.route')
        if download_stream:
            BasePlugin._require_permission(self,'api.route.download_stream')
        if authentication == 'signed_webhook':
            permissions = set(_context_permissions(self.context))
            if 'api.route.signed_webhook' not in permissions:
                raise PermissionError(
                    f"插件 {self.plugin_id} 缺少显式权限: api.route.signed_webhook"
                )
        self.context.registry.register_api_route(
            self.plugin_id,
            path,
            handler,
            methods,
            required_permission,
            authentication=authentication,
            max_body_bytes=max_body_bytes,
            webhook_verifier=webhook_verifier,
            resource_scope=resource_scope,
            resource_param=resource_param,
            admission_class=admission_class,
            **({'download_stream':True} if download_stream else {}),
        )

    def register_plugin_api(self, name: str, handler, description: str = ''):
        """注册插件间 API（需要 plugin.api 权限）。"""
        BasePlugin._require_permission(self, 'plugin.api')
        self.context.registry.register_plugin_api(self.plugin_id, name, handler, description)

    def unregister_plugin_api(self, name: str):
        """注销本插件先前注册的插件间 API。"""
        self.context.registry.unregister_plugin_api(self.plugin_id, name)

    def _has_declared_private_bulk(self, plugin_id: str, api_name: str) -> bool:
        """Only the host registry's declared private-bulk check can waive plugin.api."""
        try:
            check = self.context.registry._private_bulk_declared
        except AttributeError:
            return False
        return bool(check(plugin_id, api_name))

    def _explicit_plugin_capabilities(self):
        """Preserve the empty capability default for an unbound plugin instance."""
        try:
            return self._permissions
        except AttributeError:
            return ()

    def call_plugin_api(self, plugin_id: str, api_name: str, *args, **kwargs):
        """调用依赖插件暴露的 API（需要 plugin.api 权限，且 manifest.dependencies 已声明目标插件）。"""
        if not BasePlugin._has_declared_private_bulk(self, plugin_id, api_name):
            BasePlugin._require_permission(self, 'plugin.api')
        return self.context.registry.call_plugin_api(self.plugin_id, plugin_id, api_name, *args, **kwargs)

    def call_plugin_api_delegated(
        self,
        plugin_id: str,
        api_name: str,
        delegation_reference: str,
        expected_purpose: str,
        *args,
        **kwargs,
    ):
        """携带委托引用调用依赖插件 API：注册表校验委托关系与预期用途后放行。"""
        if not BasePlugin._has_declared_private_bulk(self, plugin_id, api_name):
            BasePlugin._require_permission(self, 'plugin.api')
        return self.context.registry.call_plugin_api_delegated(
            self.plugin_id,
            plugin_id,
            api_name,
            delegation_reference,
            expected_purpose,
            *args,
            **kwargs,
        )

    async def call_plugin_api_async(self, plugin_id: str, api_name: str, *args, **kwargs):
        """异步调用依赖插件暴露的 API（需要 plugin.api 权限）。"""
        if not BasePlugin._has_declared_private_bulk(self, plugin_id, api_name):
            BasePlugin._require_permission(self, 'plugin.api')
        return await self.context.registry.call_plugin_api_async(
            self.plugin_id,
            plugin_id,
            api_name,
            *args,
            **kwargs,
        )

    def register_plugin_hook(self, name: str, handler, description: str = ''):
        """注册插件间 Hook（需要 plugin.hook 权限）。"""
        BasePlugin._require_permission(self, 'plugin.hook')
        self.context.registry.register_plugin_hook(self.plugin_id, name, handler, description)

    def unregister_plugin_hook(self, name: str):
        """注销本插件先前注册的插件间 Hook。"""
        self.context.registry.unregister_plugin_hook(self.plugin_id, name)

    def trigger_plugin_hook(self, plugin_id: str, hook_name: str, *args, **kwargs):
        """触发依赖插件暴露的 Hook（需要 plugin.hook 权限，且 manifest.dependencies 已声明目标插件）。"""
        BasePlugin._require_permission(self, 'plugin.hook')
        return self.context.registry.trigger_plugin_hook(self.plugin_id, plugin_id, hook_name, *args, **kwargs)

    async def trigger_plugin_hook_async(self, plugin_id: str, hook_name: str, *args, **kwargs):
        """异步触发依赖插件暴露的 Hook（需要 plugin.hook 权限）。"""
        BasePlugin._require_permission(self, 'plugin.hook')
        return await self.context.registry.trigger_plugin_hook_async(
            self.plugin_id,
            plugin_id,
            hook_name,
            *args,
            **kwargs,
        )

    def register_frontend_component(self, component_name: str, component_type: str,
                                       entry_file: str, route_path: str = '',
                                       menu_title: str = '', menu_icon: str = '',
                                       menu_order: int = 0, props: dict = None,
                                       title: str = '', icon: str = '',
                                       required_permission=None, dashboard: dict = None,
                                       frontend_dependencies: list = None,
                                       styles: list = None, scripts: list = None,
                                       menu_section: str = '',
                                       menu_parent: str = '',
                                       menu_title_key: str = '',
                                       menu_parent_title: str = '',
                                       menu_parent_title_key: str = '',
                                       menu_parent_icon: str = '',
                                       menu_parent_order: int | None = None,
                                       menu_active_route: str = ''):
        """注册前端组件（页面/部件/仪表盘/菜单项），按组件类型映射所需权限。"""
        permission_map = {
            'page': 'frontend.page',
            'widget': 'frontend.widget',
            'dashboard': 'frontend.dashboard',
            'menu_item': 'frontend.page',
        }
        BasePlugin._require_permission(self, permission_map.get(component_type, 'frontend.component'))
        self.context.registry.register_frontend_component(
            self.plugin_id, component_name, component_type, entry_file,
            route_path, menu_title, menu_icon, menu_order, props or {},
            title=title,
            icon=icon,
            required_permission=required_permission,
            dashboard=dashboard or {},
            frontend_dependencies=frontend_dependencies or [],
            styles=styles or [],
            scripts=scripts or [],
            menu_section=menu_section,
            menu_parent=menu_parent,
            menu_title_key=menu_title_key,
            menu_parent_title=menu_parent_title,
            menu_parent_title_key=menu_parent_title_key,
            menu_parent_icon=menu_parent_icon,
            menu_parent_order=menu_parent_order,
            menu_active_route=menu_active_route,
        )

    def register_dashboard_module(self, module_type: str, component_name: str,
                                  entry_file: str, title: str = '', icon: str = '',
                                  color: str = 'primary', category: str = 'plugin',
                                  required_permission=None, props: dict = None,
                                  dashboard: dict = None):
        """注册自定义仪表盘模块能力（需要 frontend.dashboard 权限）。"""
        BasePlugin._require_permission(self, 'frontend.dashboard')
        self.context.registry.register_dashboard_module(
            self.plugin_id,
            module_type,
            component_name,
            entry_file,
            title=title,
            icon=icon,
            color=color,
            category=category,
            required_permission=required_permission,
            props=props or {},
            dashboard=dashboard or {},
        )

    def register_config_entry(self, component_name: str = 'PluginConfig',
                              entry_file: str = 'PluginConfig.vue',
                              title: str = '', icon: str = 'setting',
                              props: dict = None,
                              required_permission='setting.manage',
                              frontend_dependencies: list = None,
                              title_key: str = ''):
        """注册插件统一配置页面入口（需要 frontend.component 权限）。"""
        BasePlugin._require_permission(self, 'frontend.component')
        self.context.registry.register_config_entry(
            self.plugin_id,
            component_name,
            entry_file,
            title or f"{self.plugin_name or self.plugin_id}配置",
            icon,
            props or {},
            required_permission,
            frontend_dependencies=frontend_dependencies or [],
            title_key=title_key,
        )

    def register_screen_hook(self, hook_type: str, config: dict):
        """注册大屏 Hook（需要 screen.hook 权限）"""
        BasePlugin._require_permission(self, 'screen.hook')

        permission_map = {
            'transform_data': 'screen.transform_data',
            'inject_panel': 'screen.inject_panel',
            'inject_stat': 'screen.inject_stat',
        }
        if hook_type in permission_map:
            BasePlugin._require_permission(self, permission_map[hook_type])

        config.setdefault('priority', 0)
        self.context.registry.register_screen_hook(self.plugin_id, hook_type, config)

    def get_nodes(self, online_only: bool = False):
        """获取节点列表（需要 node.info 权限）"""
        BasePlugin._require_permission(self, 'node.info')
        with _trusted_internal_imports():
            from src.apps.node_manager.models import Node, Node_BaseInfo
        if online_only:
            return list(Node_BaseInfo.objects.filter(online=True).select_related('node'))
        return list(Node.objects.all().select_related('nodebaseinfo'))

    def get_node(self, uuid: str):
        """获取单个节点信息（需要 node.info 权限）"""
        BasePlugin._require_permission(self, 'node.info')
        with _trusted_internal_imports():
            from src.apps.node_manager.models import Node
        return Node.objects.filter(uuid=uuid).first()

    def get_setting(self, key: str, default=None):
        """读取插件设置（需要 setting.read 权限，限制在 plugin.<plugin_id> 命名空间）"""
        BasePlugin._require_permission(self, 'setting.read')
        with _trusted_internal_imports():
            from src.apps.plugin.core.definitions import read_plugin_setting
            try:
                return read_plugin_setting(self.plugin_id, key, default, _context_permissions(self.context))
            except Exception:
                return default

    def set_setting(self, key: str, value: str):
        """写入插件设置（需要 setting.write 权限，限制在 plugin.<plugin_id> 命名空间）"""
        BasePlugin._require_permission(self, 'setting.write')
        with _trusted_internal_imports():
            from src.apps.plugin.core.definitions import set_plugin_setting
            return set_plugin_setting(self.plugin_id, key, value, _context_permissions(self.context))

    def initialize_setting_if_empty(self, key: str, value: str):
        """原子初始化空配置，并返回最终生效值（需要 setting.write 权限）。"""
        BasePlugin._require_permission(self, 'setting.write')
        with _trusted_internal_imports():
            from src.apps.plugin.core.definitions import initialize_plugin_setting_if_empty
            return initialize_plugin_setting_if_empty(
                self.plugin_id,
                key,
                value,
                _context_permissions(self.context),
            )

    def register_setting(self, key: str, default=None, data_type: str = 'str',
                         label: str = '', description: str = '', verify: str = '',
                         use_verify: bool = False, ui: dict = None, order: int = 0):
        """注册插件设置项（需要 setting.define 权限）"""
        BasePlugin._require_permission(self, 'setting.define')
        definition = {
            'key': key,
            'data_type': data_type,
            'label': label,
            'description': description,
            'verify': verify,
            'use_verify': use_verify,
            'ui': ui or {},
            'order': order,
        }
        if default is not None:
            definition['default'] = default
        with _trusted_internal_imports():
            from src.apps.plugin.core.definitions import register_plugin_setting
            return register_plugin_setting(self.plugin_id, definition, _context_permissions(self.context))

    def register_permission(self, permission: str, translate: str, description: str = ''):
        """注册插件用户权限项（需要 permission.define 权限）"""
        BasePlugin._require_permission(self, 'permission.define')
        with _trusted_internal_imports():
            from src.apps.plugin.core.definitions import register_plugin_permission
            return register_plugin_permission(
                self.plugin_id,
                {
                    'permission': permission,
                    'translate': translate,
                    'description': description or translate,
                },
                _context_permissions(self.context),
            )

    def register_audit_action(self, action: str, module: str = '', description: str = ''):
        """注册插件审计项（需要 audit.define 权限）"""
        BasePlugin._require_permission(self, 'audit.define')
        with _trusted_internal_imports():
            from src.apps.plugin.core.definitions import register_plugin_audit_action
            return register_plugin_audit_action(
                self.plugin_id,
                {
                    'action': action,
                    'module': module,
                    'description': description,
                },
                _context_permissions(self.context),
            )

    def write_audit(self, user, action: str, module: str = '', content: str = ''):
        """写入插件审计日志（需要 audit.write 权限，且 action/module 必须先注册）"""
        BasePlugin._require_permission(self, 'audit.write')
        with _trusted_internal_imports():
            from src.apps.plugin.core.definitions import write_plugin_audit
            return write_plugin_audit(self.plugin_id, user, action, module, content, _context_permissions(self.context))

    def issue_user_tokens(self, user_id: int, username: str) -> dict:
        """为本地用户签发系统 JWT（需要 auth.token 权限）"""
        BasePlugin._require_permission(self, 'auth.token')
        with _trusted_internal_imports():
            from src.util.jwtUtils import generate_access_token, generate_refresh_token
        return {
            'access': generate_access_token(user_id, username),
            'refresh': generate_refresh_token(user_id, username),
        }

    def user_has_two_factor(self, user_id: int) -> bool:
        """检查用户是否已绑定二次验证（需要 auth.two_factor 权限）。"""
        BasePlugin._require_permission(self, 'auth.two_factor')
        with _trusted_internal_imports():
            from src.apps.auth.services.two_factor import user_has_two_factor
            from src.apps.user_manager.models import User
        user = User.objects.filter(id=int(user_id)).first()
        return bool(user and user_has_two_factor(user))

    def get_two_factor_state(self, user_id: int, purpose: str = 'operation') -> dict:
        """读取用户二次验证状态（需要 auth.two_factor 权限）。"""
        BasePlugin._require_permission(self, 'auth.two_factor')
        with _trusted_internal_imports():
            from src.apps.auth.services.two_factor import get_two_factor_state
            from src.apps.user_manager.models import User
        user = User.objects.filter(id=int(user_id)).first()
        if not user:
            return {
                'enabled': False,
                'bound': False,
                'required': False,
                'methods': [],
                'available_methods': [],
            }
        return get_two_factor_state(user, purpose=purpose)

    def verify_user_two_factor(
        self,
        user_id: int,
        code: str,
        *,
        purpose: str = 'operation',
        method: str = '',
    ) -> bool:
        """校验用户二次验证码（需要 auth.two_factor 权限）。"""
        BasePlugin._require_permission(self, 'auth.two_factor')
        with _trusted_internal_imports():
            from src.apps.auth.services.two_factor import verify_two_factor
            from src.apps.user_manager.models import User
        user = User.objects.filter(id=int(user_id)).first()
        if not user:
            return False
        return bool(verify_two_factor(user, code, purpose=purpose, method=method))

    def system_message_external_available(self) -> bool:
        """检查是否有外部消息渠道可用（邮件/短信/飞书等）。"""
        try:
            from src.apps.message.channels import get_registered_message_channels
            return any(
                channel.plugin_id and channel.enabled and channel.configured
                for channel in get_registered_message_channels(include_unconfigured=False)
            )
        except Exception:
            return False

    def send_system_message(self, message: dict) -> bool:
        """通过系统通知服务发送消息（需要 notification.send 权限）。

        Args:
            message (dict): 包含 title, content, recipient 字典的消息

        Returns:
            是否发送成功
        """
        # 权限必须在实际发送之前校验，插件不得凭内部调用绕过 notification.send
        BasePlugin._require_permission(self, 'notification.send')
        try:
            recipient = message.get('recipient', {})
            recipient_id = recipient.get('id') if isinstance(recipient, dict) else None
            if not recipient_id:
                return False
            title = message.get('title', '')
            content = message.get('content', '')
            result = self.send_notification(
                [recipient_id],
                title,
                content,
            )
            return bool(result.delivered_count)
        except Exception as exc:
            import logging
            logging.getLogger(__name__).warning(f"send_system_message 失败: {exc}")
            return False

    def data_path(self, filename: str = '') -> str:
        """返回插件数据目录内的安全路径。"""
        from pathlib import Path
        return str(child_path(Path(self.context.get_plugin_data_dir()), filename))

    def ensure_data_dir(self, dirname: str = '') -> str:
        """创建并返回插件数据目录下的子目录（需要 file.write 权限）。"""
        BasePlugin._require_permission(self, 'file.write')
        import os
        path = self.data_path(dirname)
        os.makedirs(path, exist_ok=True)
        return path

    def save_uploaded_file(self, uploaded_file, filename: str) -> str:
        """保存上传文件到插件数据目录（需要 file.write 权限）。"""
        BasePlugin._require_permission(self, 'file.write')
        import os
        filepath = self.data_path(filename)
        os.makedirs(os.path.dirname(filepath), exist_ok=True)
        with open(filepath, 'wb') as output:
            chunks = uploaded_file.chunks()
            for chunk in chunks:
                output.write(chunk)
        return filepath

    def remove_data_file(self, filename: str) -> bool:
        """删除插件数据目录内的文件（需要 file.write 权限）。"""
        BasePlugin._require_permission(self, 'file.write')
        import os
        filepath = self.data_path(filename)
        if os.path.exists(filepath):
            os.remove(filepath)
            return True
        return False

    def data_file_exists(self, filename: str) -> bool:
        """检查插件数据目录内文件是否存在（需要 file.read 权限）。"""
        BasePlugin._require_permission(self, 'file.read')
        import os
        return os.path.exists(self.data_path(filename))

    def data_file_response(self, filename: str, file_name: str = None, chunk_size: int = 8192,
                           content_type: str = None, as_attachment: bool = True):
        """返回插件数据目录内文件响应（需要 file.read 权限）。"""
        BasePlugin._require_permission(self, 'file.read')
        from src.util.asgi_file import get_file_response
        return get_file_response(
            self.data_path(filename),
            file_name=file_name,
            chunk_size=chunk_size,
            content_type=content_type,
            as_attachment=as_attachment,
        )

    def file_response_path(self, filepath: str, file_name: str = None, chunk_size: int = 8192,
                           content_type: str = None, as_attachment: bool = True):
        """返回已通过 file.path 权限授权路径的文件响应。"""
        self._require_file_path_permission(filepath)
        from src.util.asgi_file import get_file_response
        return get_file_response(
            filepath,
            file_name=file_name,
            chunk_size=chunk_size,
            content_type=content_type,
            as_attachment=as_attachment,
        )

    def public_file_response(self, filename: str, file_name: str = None, chunk_size: int = 8192,
                             content_type: str = None, as_attachment: bool = True):
        """返回系统 public 目录中的静态占位文件。"""
        from src.util.asgi_file import get_file_response
        filepath = os.path.join(self.context.base_dir, 'public', os.path.basename(str(filename or '')))
        return get_file_response(
            filepath,
            file_name=file_name,
            chunk_size=chunk_size,
            content_type=content_type,
            as_attachment=as_attachment,
        )

    def calculate_data_file_hash(self, filename: str) -> str:
        """计算插件数据目录内文件 SHA256（需要 file.read 权限）。"""
        BasePlugin._require_permission(self, 'file.read')
        import hashlib
        sha256 = hashlib.sha256()
        with open(self.data_path(filename), 'rb') as fh:
            while True:
                chunk = fh.read(1024 * 1024)
                if not chunk:
                    break
                sha256.update(chunk)
        return sha256.hexdigest()

    def calculate_uploaded_file_hash(self, uploaded_file) -> str:
        """计算上传文件 SHA256，不落盘。"""
        import hashlib
        sha256 = hashlib.sha256()
        chunks = uploaded_file.chunks()
        for chunk in chunks:
            sha256.update(chunk)
        try:
            uploaded_file.seek(0)
        except Exception:
            pass
        return sha256.hexdigest()

    def read_file(self, filename: str, mode: str = 'r'):
        """读取插件数据目录中的文件（需要 file.read 权限）"""
        BasePlugin._require_permission(self, 'file.read')
        if not _is_read_mode(mode):
            raise PermissionError(f"读取文件不允许使用写入模式: {mode}")
        import os
        filepath = BasePlugin.data_path(self, filename)
        with open(filepath, mode) as f:
            return f.read()

    def write_file(self, filename: str, content, mode: str = 'w'):
        """写入插件数据目录中的文件（需要 file.write 权限）"""
        BasePlugin._require_permission(self, 'file.write')
        if not _is_write_mode(mode):
            raise PermissionError(f"写入文件不允许使用读取模式: {mode}")
        import os
        filepath = BasePlugin.data_path(self, filename)
        os.makedirs(os.path.dirname(filepath), exist_ok=True)
        with open(filepath, mode) as f:
            f.write(content)

    def read_path(self, filepath: str):
        """读取指定路径的文件（需要 file.path:路径 权限）"""
        self._require_file_path_permission(filepath)
        with open(filepath, 'r') as f:
            return f.read()

    def write_path(self, filepath: str, content, mode: str = 'w'):
        """写入指定路径的文件（需要 file.path:路径 权限）"""
        self._require_file_path_permission(filepath)
        if not _is_write_mode(mode):
            raise PermissionError(f"写入文件不允许使用读取模式: {mode}")
        with open(filepath, mode) as f:
            f.write(content)

    def http_get(self, url: str, **kwargs):
        """发起 HTTP GET 请求（兼容层，委托受控 NetworkPort）"""
        BasePlugin._require_permission(self, 'network.access')
        egress = kwargs.pop('egress', '')
        with _trusted_internal_imports():
            return self._network_adapter(egress).get(url, **kwargs)

    def http_post(self, url: str, data=None, json=None, **kwargs):
        """发起 HTTP POST 请求（兼容层，委托受控 NetworkPort）"""
        BasePlugin._require_permission(self, 'network.access')
        egress = kwargs.pop('egress', '')
        with _trusted_internal_imports():
            return self._network_adapter(egress).post(url, data=data, json=json, **kwargs)

    def http_request(self, method: str, url: str, **kwargs):
        """发起 HTTP 请求（兼容层，委托受控 NetworkPort）"""
        BasePlugin._require_permission(self, 'network.access')
        egress = kwargs.pop('egress', '')
        with _trusted_internal_imports():
            return self._network_adapter(egress).request(method, url, **kwargs)

    def _network_adapter(self, egress: str = ''):
        """构造受控网络 Port 适配器；指定出口名时必须在 manifest 网络出口中声明。"""
        from src.apps.plugin.core.port_adapters import NetworkPortAdapter

        egress = str(egress or '').strip()
        definition = None
        if egress:
            capability_set = self.context.capability_set
            definition = capability_set.get_network_egress(egress) if capability_set else None
            if definition is None:
                raise PermissionError(f"插件未声明网络出口: {egress}")
        return NetworkPortAdapter(
            egress_definition=definition,
            setting_reader=lambda key, default=None: self.get_setting(key, default),
        )

    def get_node_usage(self, node_uuid: str):
        """获取节点实时使用率（需要 node.info 权限）"""
        BasePlugin._require_permission(self, 'node.info')
        with _trusted_internal_imports():
            from src.apps.node_manager.utils.node_cache import get_node_usage
        return get_node_usage(str(node_uuid))

    def get_node_events(self, node_uuid: str, page=1, page_size=20, date_range=None, level=None, status=None, search=None):
        """查询节点事件（需要 node.info 权限）"""
        BasePlugin._require_permission(self, 'node.info')
        with _trusted_internal_imports():
            from src.apps.node_manager.utils.nodeEventUtil import getNodeEvents, filterEventList
            from src.apps.node_manager.utils.nodeUtil import get_node_by_uuid
        node = get_node_by_uuid(node_uuid)
        if not node:
            return None
        events = getNodeEvents(node)
        events = filterEventList(events, search, date_range, level, status)
        total = events.count()
        max_page = (total + page_size - 1) // page_size if total else 1
        start = (page - 1) * page_size
        events = events[start:start + page_size]
        return {
            'total': total,
            'max_page': max_page,
            'current_page': page,
            'events': [{
                'event_id': e.event_id,
                'type': e.type,
                'desc': e.description,
                'level': e.level,
                'update_time': _iso_datetime(e.update_time),
                'closed': e.closed,
            } for e in events]
        }

    def create_node_event(self, node_uuid: str, event_type: str, desc: str, level: str = 'Info', end_directly: bool = False):
        """创建节点事件（需要 node.command 权限）"""
        BasePlugin._require_permission(self, 'node.command')
        with _trusted_internal_imports():
            from src.apps.node_manager.utils.nodeEventUtil import createEvent
            from src.apps.node_manager.utils.nodeUtil import get_node_by_uuid
        import asyncio
        node = get_node_by_uuid(node_uuid)
        if not node:
            raise ValueError(f'节点 {node_uuid} 不存在')

        # createEvent 是 async，而本方法为同步 SDK 接口。
        # 插件上下文始终为同步调用，使用 asyncio.run() 在独立事件循环中执行协程。
        return asyncio.run(createEvent(node, event_type, desc, level, end_directly))

    def get_node_alarm(self, node_uuid: str):
        """获取节点告警设置（需要 node.info 权限）"""
        BasePlugin._require_permission(self, 'node.info')
        with _trusted_internal_imports():
            from src.apps.node_manager.utils.nodeUtil import load_node_alarm_setting
            from src.apps.node_manager.utils.nodeUtil import get_node_by_uuid
        node = get_node_by_uuid(node_uuid)
        if not node:
            return None
        return load_node_alarm_setting(node)

    def set_node_alarm(self, node_uuid: str, settings: dict):
        """设置节点告警（需要 node.command 权限）"""
        BasePlugin._require_permission(self, 'node.command')
        with _trusted_internal_imports():
            from src.apps.node_manager.entity.alarm_setting import NETWORK_RATE_UNIT_DEFAULT
            from src.apps.node_manager.models import (
                Node_AlarmSetting, GeneralAlarmRule, DiskUsedAlarmRule,
                NetworkAlarmRule, Node_DiskPartition,
            )
            from src.apps.node_manager.utils.nodeUtil import get_node_by_uuid
        node = get_node_by_uuid(node_uuid)
        if not node:
            raise ValueError(f'节点 {node_uuid} 不存在')

        alarm, _ = Node_AlarmSetting.objects.get_or_create(node=node)
        alarm.enable = settings.get('enable', alarm.enable)
        alarm.delay_seconds = settings.get('delay_seconds', alarm.delay_seconds)
        alarm.interval = settings.get('interval', alarm.interval)
        alarm.save()

        if 'cpu' in settings:
            rule, _ = GeneralAlarmRule.objects.get_or_create(alarm_setting=alarm, module='CPU')
            rule.enable = settings['cpu'].get('enable', rule.enable)
            rule.threshold = settings['cpu'].get('threshold', rule.threshold)
            rule.save()

        if 'memory' in settings:
            rule, _ = GeneralAlarmRule.objects.get_or_create(alarm_setting=alarm, module='Memory')
            rule.enable = settings['memory'].get('enable', rule.enable)
            rule.threshold = settings['memory'].get('threshold', rule.threshold)
            rule.save()

        if 'network' in settings:
            rule, _ = NetworkAlarmRule.objects.get_or_create(alarm_setting=alarm)
            rule.send_threshold = settings['network'].get('send_threshold', rule.send_threshold)
            rule.send_threshold_unit = settings['network'].get('send_threshold_unit', rule.send_threshold_unit)
            rule.receive_threshold = settings['network'].get('receive_threshold', rule.receive_threshold)
            rule.receive_threshold_unit = settings['network'].get('receive_threshold_unit', rule.receive_threshold_unit)
            rule.save()

        if 'disk' in settings:
            alarm.disk_used_rules.clear()
            for disk_setting in settings['disk']:
                device = disk_setting.get('device')
                threshold = disk_setting.get('threshold')
                if device and threshold is not None:
                    partition = Node_DiskPartition.objects.filter(node=node, device=device).first()
                    if partition:
                        rule, _ = DiskUsedAlarmRule.objects.get_or_create(alarm_setting=alarm, device=partition)
                        rule.threshold = threshold
                        rule.save()
                        alarm.disk_used_rules.add(rule)

        return True

    def get_node_performance(self, node_uuid: str, start_time: str, end_time: str, device: str = 'cpu'):
        """获取节点历史性能数据（需要 node.info 权限）"""
        BasePlugin._require_permission(self, 'node.info')
        with _trusted_internal_imports():
            from src.apps.tdengine.query import TDengineQuery
        tq = TDengineQuery()
        return tq.query_performance_record(node_uuid, start_time, end_time, device)

    def get_node_processes(self, node_uuid: str):
        """获取节点进程列表（优先读短期缓存，未命中则走 gRPC 采样）（需要 node.info 权限）"""
        BasePlugin._require_permission(self, 'node.info')
        with _trusted_internal_imports():
            from django.core.cache import cache
        cached = cache.get(f'node_{node_uuid}_process_list')
        if cached is not None:
            return cached
        try:
            return default_process_rpc.get_process_snapshot(node_uuid)
        except Exception:
            return None

    def kill_node_process(self, node_uuid: str, pid: int, tree_mode: bool = False):
        """终止节点进程（需要 node.command 权限）"""
        BasePlugin._require_permission(self, 'node.command')
        return default_process_rpc.kill_process(
            node_uuid,
            pid=int(pid),
            tree_mode=bool(tree_mode),
        )

    def get_group(self, group_id: str):
        """获取集群信息（需要 group.read 权限，宿主强制校验用户集群访问权）"""
        BasePlugin._require_permission(self, 'group.read')
        with _trusted_internal_imports():
            from src.apps.group.manager.utils.groupUtil import get_node_group_by_id
            from src.apps.plugin.core.resource_guard import PluginResourceGuard
        PluginResourceGuard.authorize_group(
            self.plugin_id,
            group_id,
            "cluster.group.read",
            plugin_capabilities=BasePlugin._explicit_plugin_capabilities(self),
            background_capability="group.read",
        )
        return get_node_group_by_id(group_id)

    def get_groups(self, page=1, page_size=20, search=None):
        """获取集群列表（需要 group.read 权限，宿主强制按用户可见集群过滤）"""
        BasePlugin._require_permission(self, 'group.read')
        with _trusted_internal_imports():
            from src.apps.plugin.core.resource_guard import PluginResourceGuard
        qs = PluginResourceGuard.filter_visible_groups(
            self.plugin_id,
            "cluster.group.read",
            plugin_capabilities=BasePlugin._explicit_plugin_capabilities(self),
            background_capability="group.read",
        )
        if search:
            qs = qs.filter(name__icontains=search)
        total = qs.count()
        max_page = (total + page_size - 1) // page_size if total else 1
        start = (page - 1) * page_size
        groups = qs[start:start + page_size]
        return {
            'total': total,
            'max_page': max_page,
            'current_page': page,
            'groups': [{
                'group_id': g.id,
                'name': g.name,
                'description': g.description,
                'leader_id': g.leader_id,
            } for g in groups]
        }

    def get_group_nodes(self, group_id: str):
        """获取集群内节点（需要 group.read 权限，宿主强制校验集群与成员节点可见性）"""
        BasePlugin._require_permission(self, 'group.read')
        with _trusted_internal_imports():
            from src.apps.group.manager.utils.groupUtil import get_node_group_by_id, get_group_nodes
            from src.apps.plugin.core.resource_guard import PluginResourceGuard
        PluginResourceGuard.authorize_group(
            self.plugin_id,
            group_id,
            "cluster.group.read",
            plugin_capabilities=BasePlugin._explicit_plugin_capabilities(self),
            background_capability="group.read",
        )
        group = get_node_group_by_id(group_id)
        if not group:
            return None
        visible_qs = PluginResourceGuard.filter_visible_nodes(
            self.plugin_id,
            "node.view",
            plugin_capabilities=BasePlugin._explicit_plugin_capabilities(self),
            background_capability="group.read",
        )
        visible_uuids = set(visible_qs.values_list("uuid", flat=True))
        nodes = [n for n in get_group_nodes(group) if n.uuid in visible_uuids]
        return [{
            'uuid': n.uuid,
            'name': n.name,
            'description': n.description,
        } for n in nodes]

    def create_group(self, name: str, description: str = '', leader_id: int = None,
                     node_uuids: list = None, rules: list = None):
        """创建集群（需要 group.manage 权限）"""
        BasePlugin._require_permission(self, 'group.manage')
        with _trusted_internal_imports():
            from src.apps.group.manager.models import Node_Group
            from src.apps.group.manager.utils.groupUtil import create_node_group_user_permission_rules
            from src.apps.node_manager.models import Node

        group = Node_Group.objects.create(
            name=name,
            description=description,
            leader_id=leader_id,
        )

        if node_uuids:
            nodes = Node.objects.filter(uuid__in=node_uuids)
            for node in nodes:
                node.group = group
                node.save()

        if rules:
            perm_rules = create_node_group_user_permission_rules(rules)
            for rule in perm_rules:
                group.user_permission.add(rule)

        self._publish_internal_event('group.created', {
            'group_id': group.id,
            'name': group.name,
            'leader': leader_id,
            'nodes': node_uuids or [],
        })

        return group

    def update_group(self, group_id: str, name: str = None, description: str = None,
                     leader_id: int = None, node_uuids: list = None, rules: list = None):
        """更新集群（需要 group.manage 权限）"""
        BasePlugin._require_permission(self, 'group.manage')
        with _trusted_internal_imports():
            from src.apps.group.manager.utils.groupUtil import get_node_group_by_id, get_group_nodes
            from src.apps.group.manager.utils.groupUtil import GroupUtil, create_node_group_user_permission_rules
            from src.apps.node_manager.models import Node

        group = get_node_group_by_id(group_id)
        if not group:
            raise ValueError(f'集群 {group_id} 不存在')

        changes = {}
        if name is not None:
            changes['name'] = name
            group.name = name
        if description is not None:
            changes['description'] = description
            group.description = description
        if leader_id is not None:
            changes['leader_id'] = leader_id
            group.leader_id = leader_id
        group.save()

        if node_uuids is not None:
            current_nodes = set(get_group_nodes(group).values_list('uuid', flat=True))
            new_nodes = set(node_uuids)
            for uuid in current_nodes - new_nodes:
                node = Node.objects.filter(uuid=uuid).first()
                if node:
                    GroupUtil.remove_node(node)
            for uuid in new_nodes - current_nodes:
                node = Node.objects.filter(uuid=uuid).first()
                if node:
                    GroupUtil.add_node(node)
            changes['nodes'] = node_uuids

        if rules is not None:
            group.user_permission.clear()
            perm_rules = create_node_group_user_permission_rules(rules)
            for rule in perm_rules:
                group.user_permission.add(rule)
            changes['rules'] = rules

        self._publish_internal_event('group.updated', {
            'group_id': group_id,
            'changes': changes,
        })

        return group

    def delete_group(self, group_id: str):
        """删除集群（需要 group.manage 权限）"""
        BasePlugin._require_permission(self, 'group.manage')
        with _trusted_internal_imports():
            from src.apps.group.manager.utils.groupUtil import get_node_group_by_id, get_group_nodes

        group = get_node_group_by_id(group_id)
        if not group:
            raise ValueError(f'集群 {group_id} 不存在')

        group_name = group.name
        nodes = list(get_group_nodes(group))
        for node in nodes:
            node.group = None
            node.save()

        group.delete()

        self._publish_internal_event('group.deleted', {
            'group_id': group_id,
            'name': group_name,
        })

        return True

    def execute_command(self, group_id: str, shell: str, base_path: str = '/', user_id: int | None = None) -> str:
        """在集群上执行命令（需要 command.execute 权限）"""
        BasePlugin._require_permission(self, 'command.execute')
        with _trusted_internal_imports():
            from src.apps.group.commandExecution.services.execute_service import ExecuteService

        user = self._resolve_user(user_id)
        task = ExecuteService.create_command_task_for_user(
            user=user,
            group_id=int(group_id),
            shell=shell,
            base_path=base_path,
            source=f"plugin:{self.plugin_id}",
            guard_async=True,
        )

        self._publish_internal_event('command.start', {
            'task_uuid': str(task.uuid),
            'group_id': group_id,
            'shell': shell,
            'base_path': base_path,
            'user_id': user.id,
            'source': f"plugin:{self.plugin_id}",
        })

        return str(task.uuid)

    def get_command_info(self, task_uuid: str, actor_context: dict | None = None):
        """获取命令任务信息（需要 command.read 权限 + actor_context 组范围校验）。

        Args:
            task_uuid (str): 集群命令任务 UUID
            actor_context (dict | None): 调用方上下文，需包含 ``is_superuser`` 与 ``allowed_node_groups``
                （非超级管理员时仅允许访问 ``allowed_node_groups`` 列表内的组任务）

        Returns:
            命令任务信息字典；任务不存在或越权访问时返回 ``None``
        """
        BasePlugin._require_permission(self, 'command.read')
        with _trusted_internal_imports():
            from src.apps.group.commandExecution.utils.group_command_util import getClusterExecute_by_uuid
        task = getClusterExecute_by_uuid(task_uuid)
        if not task:
            return None
        if not self._actor_can_access_group(actor_context, task.group_id):
            return None
        return {
            'uuid': task.uuid,
            'group_id': task.group_id,
            'shell': task.shell,
            'base_path': task.base_path,
            'phase': task.phase,
            'timestamp': _iso_datetime(task.timestamp),
        }

    @staticmethod
    def _actor_can_access_group(actor_context: dict | None, group_id: int | None) -> bool:
        """校验 actor_context 是否有权访问指定节点组（IDOR 防护）。

        超级管理员不受限；非超级管理员仅在 ``allowed_node_groups`` 非空且包含目标组时通过。
        ``actor_context`` 为 ``None`` 或缺少组授权时拒绝访问。
        """
        context = actor_context if isinstance(actor_context, dict) else {}
        if context.get('is_superuser'):
            return True
        if group_id is None:
            return False
        allowed_groups = context.get('allowed_node_groups') or []
        if not allowed_groups:
            return False
        return int(group_id) in {int(item) for item in allowed_groups}

    def list_command_history(self, actor_context: dict, group_id: int = None, limit: int = 20):
        """获取命令历史摘要（需要 command.read 权限）。"""
        BasePlugin._require_permission(self, 'command.read')
        try:
            normalized_limit = min(max(int(limit or 20), 1), 100)
        except (TypeError, ValueError):
            normalized_limit = 20

        context = actor_context if isinstance(actor_context, dict) else {}
        with _trusted_internal_imports():
            from src.apps.group.commandExecution.models import ClusterExecute

        qs = ClusterExecute.objects.all()
        if group_id is not None:
            qs = qs.filter(group_id=int(group_id))

        if not context.get('is_superuser'):
            allowed_groups = context.get('allowed_node_groups') or []
            if allowed_groups:
                qs = qs.filter(group_id__in=allowed_groups)
            else:
                qs = qs.none()

        tasks = [
            {
                'task_uuid': str(task.uuid),
                'group_id': task.group_id,
                'shell': task.shell,
                'status': task.phase,
                'timestamp': _iso_datetime(task.timestamp),
                'user_id': task.user_id,
            }
            for task in qs.order_by('-timestamp')[:normalized_limit]
        ]
        return {'tasks': tasks, 'total': len(tasks)}

    def get_command_node_results(self, task_uuid: str, actor_context: dict | None = None) -> list[dict]:
        """获取命令节点执行结果（需要 command.read 权限 + actor_context 组范围校验）。

        Args:
            task_uuid (str): 集群命令任务 UUID
            actor_context (dict | None): 调用方上下文，需包含 ``is_superuser`` 与 ``allowed_node_groups``

        Returns:
            各节点执行结果列表；任务不存在或越权访问时返回空列表
        """
        BasePlugin._require_permission(self, 'command.read')
        with _trusted_internal_imports():
            from src.apps.group.commandExecution.models import ClusterExecute, ClusterExecuteResult
        task = ClusterExecute.objects.filter(uuid=task_uuid).first()
        if not task:
            return []
        if not self._actor_can_access_group(actor_context, task.group_id):
            # 只凭 task_uuid 不足以放行，必须确认调用方对任务所属集群有权限
            return []
        results = ClusterExecuteResult.objects.filter(task_id=task_uuid)
        return [{
            'node_uuid': r.node.uuid,
            'node_name': r.node.name,
            'status_code': r.status_code,
            'timestamp': _iso_datetime(r.timestamp),
        } for r in results]

    def get_command_result(self, task_uuid: str, max_lines: int = 1000, actor_context: dict | None = None) -> dict:
        """获取命令输出内容（需要 command.read 权限 + actor_context 组范围校验）。

        Args:
            task_uuid (str): 集群命令任务 UUID
            max_lines (int): 返回的最多行数
            actor_context (dict | None): 调用方上下文，需包含 ``is_superuser`` 与 ``allowed_node_groups``

        Returns:
            ``{'too_big': bool, 'lines': list}``；任务不存在或越权访问时返回空行
        """
        BasePlugin._require_permission(self, 'command.read')
        with _trusted_internal_imports():
            from django.core.cache import cache
            from src.apps.group.commandExecution.models import ClusterExecute
        # 只凭 task_uuid 不足以放行，必须确认调用方对任务所属集群有权限
        task = ClusterExecute.objects.filter(uuid=task_uuid).first()
        if not task:
            return {'too_big': False, 'lines': []}
        if not self._actor_can_access_group(actor_context, task.group_id):
            return {'too_big': False, 'lines': []}
        lines = cache.get(f'command_result_{task_uuid}')
        if lines is None:
            return {'too_big': False, 'lines': []}
        if len(lines) > max_lines:
            return {'too_big': True, 'lines': lines[:max_lines]}
        return {'too_big': False, 'lines': lines}

    def send_notification(
        self,
        user_ids: list[int],
        title: str,
        content: str,
        level: str = 'info',
        *,
        idempotency_key: str = '',
        link_url: str = '',
        link_label: str = '',
    ):
        """发送站内通知（需要 notification.send 权限）

        Args:
            user_ids: 目标用户 ID 列表
            title: 通知标题
            content: 通知内容
            level: 通知级别 (info/warning/error)
            idempotency_key: 幂等键
            link_url: 可选站内跳转地址（必须是站内绝对路径）
            link_label: 可选跳转按钮文案，留空由前端按收件人语言回退
        """
        BasePlugin._require_permission(self, 'notification.send')
        with _trusted_internal_imports():
            from src.apps.plugin.core.port_adapters import NotificationPortAdapter
            from src.apps.plugin.ports.notifications import NotificationSendRequest
        return NotificationPortAdapter().send(NotificationSendRequest(
            plugin_id=self.plugin_id,
            user_ids=tuple(user_ids or ()),
            title=title,
            content=content,
            level=level,
            link_url=link_url,
            link_label=link_label,
            idempotency_key=idempotency_key,
        ))

    def validate_webhook_url(self, url: str) -> str:
        """校验出站 Webhook URL（需要 webhook.deliver 权限）。"""
        BasePlugin._require_permission(self, 'webhook.deliver')
        with _trusted_internal_imports():
            from src.apps.plugin.core.port_adapters import WebhookPortAdapter
        return WebhookPortAdapter().validate_url(str(url or ''))

    def deliver_webhook(self, url: str, payload: dict, **kwargs):
        """通过宿主 Webhook 端口发送 HTTPS POST（需要 webhook.deliver 权限）。"""
        BasePlugin._require_permission(self, 'webhook.deliver')
        with _trusted_internal_imports():
            from src.apps.plugin.core.port_adapters import WebhookPortAdapter
            from src.apps.plugin.ports.webhooks import WebhookDeliveryRequest
        return WebhookPortAdapter().deliver(WebhookDeliveryRequest(
            plugin_id=self.plugin_id,
            url=str(url or ''),
            payload=dict(payload or {}),
            headers=dict(kwargs.get('headers') or {}),
            timeout_seconds=float(kwargs.get('timeout_seconds') or 5.0),
        ))

    def run_playbook(self, playbook_uuid: str, group_id: int, params: dict = None, user_id: int = None) -> str:
        """执行 Playbook（需要 playbook.run 权限）

        Returns: PlaybookRun UUID
        """
        BasePlugin._require_permission(self, 'playbook.run')
        with _trusted_internal_imports():
            from src.apps.group.playbook.models import Playbook, PlaybookRun
            from src.apps.group.manager.models import Node_Group
            from src.apps.user_manager.models import User
            from src.apps.group.manager.services.group_resolver import group_resolver
        playbook = Playbook.objects.filter(uuid=playbook_uuid).first()
        if not playbook:
            raise ValueError(f'Playbook {playbook_uuid} 不存在')
        group = Node_Group.objects.filter(id=group_id).first()
        if not group:
            raise ValueError(f'集群 {group_id} 不存在')
        user = self._resolve_user(user_id)
        # 插件调用仍以最终用户身份做对象级校验，不能继承插件或管理员范围。
        group_resolver.from_group(group, user=user)
        with _trusted_internal_imports():
            from django.db import transaction
            from django.utils import timezone
            from src.apps.group.playbook.tasks import enqueue_playbook_run
        with transaction.atomic():
            active = PlaybookRun.objects.select_for_update().filter(
                playbook=playbook,
                target_group=group,
                status__in=("pending", "running", "blocked"),
            ).first()
            if active is not None:
                raise ValueError("该 Playbook 在目标集群上已有运行中的任务")
            run = PlaybookRun.objects.create(
                playbook=playbook,
                target_group=group,
                started_by=user,
                variables=params or {},
            )
        try:
            enqueue_playbook_run(run.uuid)
        except Exception:
            run.status = "failed"
            run.completed_at = timezone.now()
            run.save(update_fields=["status", "completed_at"])
            raise
        return str(run.uuid)

    def trigger_drift_detection(self, profile_uuid: str, user_id: int = None) -> str:
        """触发漂移检测（需要 drift.write 权限）

        Returns: DriftRun UUID
        """
        BasePlugin._require_permission(self, 'drift.write')
        with _trusted_internal_imports():
            from src.apps.group.drift.models import DriftProfile
            from src.apps.group.drift.services.drift_service import DriftService
        profile = DriftProfile.objects.filter(uuid=profile_uuid).first()
        if not profile:
            raise ValueError(f'漂移检测配置 {profile_uuid} 不存在')
        user = self._resolve_user(user_id)
        run = DriftService.start_run(profile, actor=user)
        return str(run.uuid)

    def get_drift_findings(self, run_uuid: str) -> list[dict]:
        """获取漂移检测发现（需要 drift.read 权限）"""
        BasePlugin._require_permission(self, 'drift.read')
        with _trusted_internal_imports():
            from src.apps.group.drift.models import DriftFinding
        findings = DriftFinding.objects.filter(run_id=run_uuid).select_related('node', 'probe')
        return [{
            'uuid': str(f.uuid),
            'node_uuid': str(f.node.uuid),
            'node_name': f.node.name,
            'probe_name': f.probe.name,
            'baseline_value': f.baseline_value,
            'actual_value': f.actual_value,
            'severity': f.severity,
            'detected_at': str(f.detected_at),
        } for f in findings]

    def execute_federation(self, federation_uuid: str, shell: str, base_path: str = '', user_id: int = None) -> list[str]:
        """在联邦上执行命令（需要 federation.execute 权限）

        Returns: 各成员集群的 ClusterExecute UUID 列表
        """
        BasePlugin._require_permission(self, 'cluster.federation.execute')
        with _trusted_internal_imports():
            from src.apps.group.manager.models import ClusterFederation
            from src.apps.group.commandExecution.services.federation_dispatcher import FederationDispatcher
        federation = ClusterFederation.objects.filter(uuid=federation_uuid).first()
        if not federation:
            raise ValueError(f'联邦 {federation_uuid} 不存在')
        user = self._resolve_user(user_id)
        dispatcher = FederationDispatcher(federation, shell, base_path)
        # 同步执行（插件上下文中可能没有 event loop）
        import asyncio
        try:
            asyncio.get_running_loop()
            # 已有 event loop — 用 sync_to_async 包装
            from asgiref.sync import sync_to_async
            results = asyncio.get_event_loop().run_until_complete(dispatcher.execute(user))
        except RuntimeError:
            results = asyncio.run(dispatcher.execute(user))
        return [str(r.task_uuid) for _, r in results]

    def get_task_trend(self, task_uuid: str, days: int = 7) -> list[dict]:
        """获取任务执行趋势（需要 cluster.task.read 权限）"""
        BasePlugin._require_permission(self, 'cluster.task.read')
        with _trusted_internal_imports():
            from src.apps.group.group_task.services.aggregation_service import get_trend
        return get_trend(task_uuid, days)

    def get_task_batch_diff(self, batch_id: str) -> dict:
        """获取批次输出差异（需要 cluster.task.read 权限）"""
        BasePlugin._require_permission(self, 'cluster.task.read')
        with _trusted_internal_imports():
            from src.apps.group.group_task.services.aggregation_service import get_batch_diff
        return get_batch_diff(batch_id)

    def _resolve_user(self, user_id: int = None):
        """解析执行用户：优先指定 ID，其次插件安装者，最后超级管理员。"""
        with _trusted_internal_imports():
            from src.apps.user_manager.models import User
            from src.apps.plugin.models import Plugin as PluginModel
        if user_id is not None:
            user = User.objects.filter(id=user_id).first()
            if user:
                return user
        db_plugin = PluginModel.objects.filter(name=self.plugin_id).select_related('installed_by').first()
        if db_plugin and db_plugin.installed_by:
            return db_plugin.installed_by
        user = (
            User.objects.filter(
                role_assignments__role__key='super_admin',
                role_assignments__role__disable=False,
            )
            .order_by('id')
            .first()
        )
        if not user:
            raise ValueError('无法确定插件操作用户')
        return user

    def create_distribution_task(self, group_id: str, files: list, receive_directory: str, user_id: int = None):
        """创建文件分发任务（需要 file.distribute 权限）"""
        BasePlugin._require_permission(self, 'file.distribute')
        with _trusted_internal_imports():
            from src.apps.group.file_send.models import File_DistributionTask, FileDistribution_FileList
            from src.apps.group.manager.utils.groupUtil import get_node_group_by_id, GroupUtil
            from src.apps.node_manager.models import Node_BaseInfo
            from src.apps.core.audit.publisher import default_audit_publisher
            from src.util.s3Utils import file_exists_in_s3

        group = get_node_group_by_id(group_id)
        if not group:
            raise ValueError(f'集群 {group_id} 不存在')

        user = self._resolve_user(user_id)

        for file_info in files:
            file_hash = file_info.get('hash')
            file_name = file_info.get('file_name') or file_info.get('name')
            if not file_hash or not file_name:
                raise ValueError('文件参数不完整')
            if not file_exists_in_s3(file_hash):
                raise ValueError(f"文件 {file_name} 不存在于S3存储中")

        task = File_DistributionTask.objects.create(
            group=group,
            receive_directory=receive_directory,
            creator=user,
        )

        gutil = GroupUtil(group)
        for node in gutil.get_node_list():
            node_info = Node_BaseInfo.objects.filter(node=node).first()
            status = 'Activity'
            if not node_info:
                status = 'Failure'
            elif not node_info.online:
                status = 'Offline'
            task.progress.add(File_DistributionTask.Progress.objects.create(
                node=node,
                status=status,
            ))

        for file_info in files:
            file_name = file_info.get('file_name') or file_info.get('name')
            file_hash = file_info.get('hash')
            fn = FileDistribution_FileList.FileName.objects.create(name=file_name, task=task)
            file_obj = FileDistribution_FileList.objects.filter(file_hash=file_hash).first()
            if not file_obj:
                file_obj = FileDistribution_FileList.objects.create(file_hash=file_hash, uploader=user)
            file_obj.file_name.add(fn)
            file_obj.save()
            task.files.add(file_obj)

        default_audit_publisher.write_audit(
            user,
            '插件创建分发任务',
            '插件集群文件分发',
            f'插件: {self.plugin_id} 集群：{group.name} 任务uuid: {task.uuid}',
        )

        self._publish_internal_event('file_distribution.created', {
            'task_uuid': str(task.uuid),
            'group_id': group_id,
            'files': files,
            'receive_directory': receive_directory,
        })

        gutil.send_event_to_all_nodes('download_files', {
            'task': str(task.uuid),
            'files': [{
                'hash': file_info.get('hash'),
                'file_name': file_info.get('file_name') or file_info.get('name'),
            } for file_info in files],
            'save_path': receive_directory,
        })

        return str(task.uuid)

    def get_distribution_task(self, task_uuid: str):
        """获取分发任务详情（需要 file.read 权限）"""
        BasePlugin._require_permission(self, 'file.read')
        with _trusted_internal_imports():
            from src.apps.group.file_send.utils.taskUtils import get_task_by_uuid
        task = get_task_by_uuid(task_uuid)
        if not task:
            return None

        progress_data = {}
        for p in task.progress.all():
            progress_data[p.node.name] = {
                'status': p.status,
                'success_files': [
                    f.file_name.filter(task=task).first().name
                    for f in p.success_files.all()
                    if f.file_name.filter(task=task).first()
                ],
                'failure_files': [
                    f.file_name.filter(task=task).first().name
                    for f in p.failure_files.all()
                    if f.file_name.filter(task=task).first()
                ],
            }

        return {
            'uuid': task.uuid,
            'group_id': task.group_id,
            'receive_directory': task.receive_directory,
            'creation_time': _iso_datetime(task.creation_time),
            'files': [{
                'name': f.file_name.filter(task=task).first().name if f.file_name.filter(task=task).first() else '',
                'hash': f.file_hash,
            } for f in task.files.all()],
            'progress': progress_data,
        }

    def get_distribution_tasks(self, page=1, page_size=20):
        """获取分发任务列表（需要 file.read 权限）"""
        BasePlugin._require_permission(self, 'file.read')
        with _trusted_internal_imports():
            from src.apps.group.file_send.models import File_DistributionTask
        qs = File_DistributionTask.objects.all().order_by('-creation_time')
        total = qs.count()
        max_page = (total + page_size - 1) // page_size if total else 1
        start = (page - 1) * page_size
        tasks = qs[start:start + page_size]

        result = []
        for task in tasks:
            progress = {'activity': 0, 'success': 0, 'failure': 0, 'offline': 0}
            for p in task.progress.all():
                status_map = {'Activity': 'activity', 'Success': 'success', 'Failure': 'failure', 'Offline': 'offline'}
                key = status_map.get(p.status, 'activity')
                progress[key] += 1
            result.append({
                'uuid': task.uuid,
                'group_id': task.group_id,
                'receive_directory': task.receive_directory,
                'creation_time': _iso_datetime(task.creation_time),
                'progress': progress,
            })

        return {
            'total': total,
            'max_page': max_page,
            'current_page': page,
            'tasks': result,
        }

    def _require_permission(self, permission: str):
        """校验插件持有指定权限；上下文未初始化或缺权限时抛 PermissionError。"""
        if not self.context:
            raise PermissionError(f"插件 {self.plugin_id} 上下文未初始化")
        if not self.context.has_permission(permission):
            raise PermissionError(f"插件 {self.plugin_id} 缺少权限: {permission}")

    def _require_file_path_permission(self, filepath: str):
        """校验指定路径的 file.path 权限：优先能力集判定，回退 file.path:<前缀> 声明匹配。"""
        if self.context and self.context.capability_set is not None:
            if self.context.capability_set.allows_file_path(filepath) or self.context.sandbox_disabled:
                return
            raise PermissionError(f"插件 {self.plugin_id} 无权访问路径: {filepath}")
        allowed = False
        for p in _context_permissions(self.context):
            if p == 'file.path' or p.startswith('file.path:'):
                if p == 'file.path':
                    allowed = True
                    break
                declared = p[len('file.path:'):]
                if _is_path_inside(declared, filepath):
                    allowed = True
                    break
        if not allowed and not self.context.sandbox_disabled:
            raise PermissionError(f"插件 {self.plugin_id} 无权访问路径: {filepath}")

    async def _default_event_handler(self, event_data: Any):
        """默认事件处理器：订阅方未提供 handler 时不做任何事。"""
        pass

    def _auto_subscribe_hooks(self):
        """订阅插件显式声明的事件处理器。"""
        for event_name, handler in self.event_handlers.items():
            if event_name not in HOOK_EVENT_MAP.values():
                raise ValueError(f"不支持的插件事件: {event_name}")
            BasePlugin.subscribe_event(self, event_name, handler)


class PluginContext:
    """插件运行上下文：聚合事件总线、注册表、权限列表、能力集与可选 Port 适配器。"""

    def __init__(self, plugin_id: str, event_bus: 'EventBus', registry: 'PluginRegistry',
                 permissions: list, plugin_dir: str, sandbox_disabled: bool = False,
                 capability_set: RuntimeCapabilitySet = None):
        """初始化运行上下文，记录插件 id、事件总线、注册表与权限集合。"""
        self.plugin_id = plugin_id
        self.event_bus = event_bus
        self.registry = registry
        self._permissions = tuple(permissions or [])
        self._capability_set = capability_set
        self.call_context = None
        self.manifest = None
        self._plugin_dir = str(plugin_dir)
        self.base_dir = os.path.dirname(os.path.dirname(self._plugin_dir))
        self._sandbox_disabled = bool(sandbox_disabled)
        # Port 接口（capability 化，可选注入）
        self.node = None
        self.command = None
        self.storage = None
        self.settings_port = None
        self.audit = None
        self.auth_port = None
        self.network = None
        self.workers = None

    @property
    def permissions(self) -> list:
        """返回插件权限列表的副本。"""
        return list(self._permissions)

    @property
    def plugin_dir(self) -> str:
        """返回插件源码根目录。"""
        return self._plugin_dir

    @property
    def sandbox_disabled(self) -> bool:
        """返回插件沙箱是否被禁用。"""
        return self._sandbox_disabled

    def has_permission(self, permission: str) -> bool:
        """判断插件是否持有指定权限：能力集优先，回退精确/通配/file.path 前缀匹配。"""
        if self._capability_set is not None:
            return self._capability_set.has_permission(permission)
        permissions = self._permissions
        if is_scoped_plugin_permission(permission):
            return any(scoped_plugin_permission_matches(item, permission) for item in permissions)
        if '*' in permissions:
            return True
        if permission in permissions:
            return True
        for p in permissions:
            if p.endswith('.*') and permission.startswith(p[:-1]):
                return True
            if permission.startswith('file.path:') and p == 'file.path':
                return True
            if p.startswith('file.path:') and permission.startswith('file.path:'):
                declared_path = p[len('file.path:'):]
                requested_path = permission[len('file.path:'):]
                if _is_path_inside(declared_path, requested_path):
                    return True
        return False

    @property
    def capability_set(self) -> RuntimeCapabilitySet:
        """返回运行能力集（可能为 None）。"""
        return self._capability_set

    def has_network_access(self) -> bool:
        """判断是否允许出站网络访问（network.access 权限或沙箱禁用）。"""
        return self.has_permission('network.access') or self.sandbox_disabled

    def has_package_install(self) -> bool:
        """判断是否允许安装或管理依赖包。"""
        return self.has_permission('package.install') or self.has_permission('package.manage')

    def get_dependencies(self) -> list:
        """返回本插件声明依赖的插件列表。"""
        return self.registry.get_plugin_dependencies(self.plugin_id)

    def depends_on(self, plugin_id: str) -> bool:
        """判断本插件是否依赖目标插件。"""
        return self.registry.plugin_depends_on(self.plugin_id, plugin_id)

    def get_setting_definition(self, key: str):
        """查询插件设置项的生效定义，查询失败返回 None。"""
        try:
            with _trusted_internal_imports():
                from src.apps.plugin.models import PluginSettingDefinition
                return PluginSettingDefinition.objects.filter(
                    plugin__name=self.plugin_id,
                    key=key,
                    active=True,
                ).first()
        except Exception:
            return None

    def get_allowed_file_paths(self) -> list:
        """从权限中的 file.path:<前缀> 声明提取允许访问的路径列表。"""
        paths = []
        for p in self._permissions:
            if p.startswith('file.path:'):
                paths.append(p[len('file.path:'):])
        return paths

    def get_plugin_data_dir(self) -> str:
        """返回插件数据目录并确保其存在（权限 0700）。"""
        import os
        data_dir = check_data_dir(self.plugin_id)
        os.makedirs(data_dir, mode=0o700, exist_ok=True)
        return str(data_dir)
