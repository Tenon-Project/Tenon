"""内置工具卡的注册入口。

把「哪个工具/动作 → 用哪张卡渲染」的映射固化在宿主侧。

为什么需要这一步：工具卡原来由插件以 `agent_tool_card` 组件形式下发，
`ToolCallRenderer` 按 `props.toolNames` 匹配。但 ops 的 25 张卡既没有声明
`toolNames`，也没有 `menu_title`，于是**从未匹配成功过**——所有工具调用都
退化成通用卡片。这个缺陷在插件时代无法从后端侧发现，因为它表现为"前端
看起来还行"。

现在改为：后端下发 `(card_key, tool_names, operation_ids, priority)` 元数据，
前端用 `import.meta.glob` 把 `card_key` 映射到编译后的 Vue 组件。卡片是编译
期资源，后端不下发任何文件路径。
"""
from __future__ import annotations

from src.apps.agent.tool_card_registry import register_agent_tool_card


#: 通用结果工具名集合：这些工具的输出是纯文本/结构化 JSON，没有专属视觉
#: 形态，渲染走前端 ToolCallRenderer 的通用兜底卡。集合是**显式契约**——
#: 「LLM 可见工具名必命中某卡」回归测试要求每个注册工具名要么绑定专属卡
#: （tool_names/operation_ids），要么声明在本集合；两侧都不在即视为断链
#: （渲染面漏配）。工具增删时必须同步维护本集合。
GENERIC_CARD_TOOL_NAMES: frozenset[str] = frozenset({
    "maintenance_list", "maintenance_detail", "maintenance_timeline",
    "maintenance_submit", "maintenance_cancel", "maintenance_release",
    # 提问阻塞与上下文管理
    "ask_user", "compact_context", "context_status",
    # 技能管理
    "create_skill", "list_skills", "load_skill", "unload_skill",
    # 目标与计划
    "goal_advance", "goal_create", "goal_status", "read_plan", "update_plan",
    # 子代理编排
    "interrupt_subagent", "steer_subagent", "list_subagent_profiles", "list_subagents",
    "spawn_subagent", "wait_subagent",
    # 记忆
    "memory_forget", "memory_recall", "memory_save",
    # Panel 管理面写入类（重启以外的动作结果均为文本回执）
    "panel_write_file", "panel_update_config",
    # 展示
    "present_ui",
    # 跨会话协作
    "read_session_context", "send_session_message", "session_inbox", "session_list",
    # 后台任务
    "task_list", "task_output", "task_start", "task_stop",
    # 节点文件写入（非上传审批链路的写动作，结果为文本回执）
    "file_modify", "dev_file_write",
})

#: 卡片声明：(card_key, tool_names, operation_ids, priority, statuses)
#:
#: `operation_ids` 对应旧 ops 的 operation 标识；迁移后同名工具直接走
#: `tool_names`，这里保留 operation_ids 是为了兼容历史会话里的事件载荷
#: （`operation_id` 字段仍可能出现在老记录里）。
#:
#: `statuses` 型卡片不绑具体工具：审批中、协议未支持、网络错误这三种状态
#: 与"哪个工具"无关，绑工具会让同类状态在别的工具上匹配不到而退化成通用卡。
_CARD_SPECS: tuple[
    tuple[str, tuple[str, ...], tuple[str, ...], int, tuple[str, ...]], ...
] = (
    # 节点
    ("NodeListToolCard", ("node_list", "group_list"), ("list_nodes",), 100, ()),
    ("NodeStatusToolCard", ("node_status",), ("get_node_status",), 100, ()),
    ("PerformanceToolCard", ("node_usage", "node_metrics"), ("get_node_performance",), 90, ()),
    # 监控
    ("MonitoringRunningToolCard", (), ("get_monitoring_data",), 90, ()),
    ("NodeAlarmsToolCard", (), ("get_node_alarms",), 90, ()),
    ("ClusterSummaryToolCard", (), ("get_cluster_summary",), 90, ()),
    ("DiskUsageToolCard", (), ("get_disk_usage",), 90, ()),
    ("NetworkStatsToolCard", (), ("get_network_stats",), 90, ()),
    ("ProcessListToolCard", (), ("get_process_list",), 90, ()),
    # 命令：集群命令、单节点 dev 命令、Panel 管理命令与各自的执行状态
    # 同属"命令执行/回执"形态，共用结果卡。
    ("CommandResultToolCard", (
        "command_execute", "command_status",
        "dev_command_run", "dev_result", "workspace_python", "workspace_render",
        "panel_execute_command", "panel_operation_status",
    ), ("execute_command", "get_command_result"), 95, ()),
    ("CommandHistoryToolCard", ("command_history",), ("list_command_history",), 90, ()),
    # 电源
    ("PowerActionApprovalToolCard", (
        "node_reboot", "node_shutdown", "power_status",
    ), ("reboot_node", "shutdown_node"), 95, ()),
    ("SystemOperationToolCard", ("panel_restart",), ("shutdown_node", "reboot_node"), 85, ()),
    ("NodeOperationResultToolCard", (), ("reboot_node", "shutdown_node"), 80, ()),
    # 文件：节点文件浏览（含会话 VFS 的只读/目录操作）、节点文件读取
    # （含会话 VFS 读取）、文件上传审批。
    ("ListFilesToolCard", (
        "dev_file_list", "panel_list_dir",
        "workspace_list", "workspace_glob", "workspace_search",
        "workspace_mkdir", "workspace_move", "workspace_delete",
    ), ("list_files",), 90, ()),
    ("ReadFileToolCard", (
        "dev_file_read", "panel_read_file", "file_inspect", "workspace_read", "workspace_view_image",
    ), ("read_file",), 90, ()),
    ("UploadApprovalToolCard", (), ("upload_file",), 95, ()),
    ("DownloadApprovalToolCard", (), ("download_file",), 95, ()),
    ("DeleteApprovalToolCard", (), ("delete_file",), 95, ()),
    # Docker
    # 容器详情/镜像/日志/compose 系列没有专属卡，由 DockerOperationToolCard
    # 承接：它们的展示结构一致（容器或镜像标识 + 状态 + 操作结果），
    # 拼一张卡反而更好维护。
    ("ListContainersToolCard", (), ("list_containers",), 90, ()),
    ("DockerOperationToolCard", (
        "docker_inspect", "docker_operate",
    ), (
        "start_container", "stop_container", "restart_container",
        "get_container_info", "list_images", "remove_container", "remove_image",
        "get_container_logs", "list_compose_projects", "compose_up", "compose_down",
    ), 95, ()),
    # 系统维护
    ("SystemMaintenanceToolCard", (), (
        "get_system_maintenance_profile", "preflight_system_maintenance",
        "start_system_maintenance", "get_system_maintenance_operation",
        "cancel_system_maintenance",
    ), 90, ()),
    ("MaintenanceModeToolCard", (), (
        "get_node_maintenance_mode", "enter_node_maintenance_mode", "exit_node_maintenance_mode",
    ), 90, ()),
    ("NodeDiagnosticsToolCard", (), (
        "collect_node_diagnostic", "get_node_diagnostic",
        "run_node_network_diagnostic", "get_node_network_diagnostic",
    ), 90, ()),
    ("MaintenancePreviewToolCard", (), (
        "request_node_maintenance_preview", "get_node_maintenance_preview",
    ), 90, ()),
    # 系统管理
    ("SystemManagementToolCard", (), ("get_node_system_management_capabilities",), 90, ()),
    # 帮助文档：检索结果带跳转/高亮动作，需要专用卡渲染文档列表。
    ("HelpToolCard", ("search_help",), (), 90, ()),
    # 会话工作区：create/edit/replace/pack/share 都会产出"可下载的文件"，
    # 需要带下载按钮的专用卡（结果里的预签名链接只有 15 分钟，卡片点
    # 下载时调产物详情接口换新链接）。
    ("WorkspaceFileToolCard", (
        "workspace_create",
        "workspace_edit",
        "workspace_replace",
        "workspace_pack",
        "workspace_share",
    ), (), 95, ()),
    # 兜底卡：按状态匹配，不绑具体工具
    ("ApprovalCommandToolCard", (), (), 80, ("waiting_approval",)),
    ("DockerProtocolPendingToolCard", (), (), 70, ("pending", "planned")),
    ("ProtocolPendingToolCard", (), (), 50, ("pending", "running")),
    ("NetworkErrorToolCard", (), (), 40, ("failed",)),
)


def register_builtin_tool_cards() -> int:
    """注册内置工具卡。

    幂等：`register_agent_tool_card` 按 `card_key` 覆盖，重复调用不会产生
    重复条目。

    Returns
    -------
    int
        本次注册的卡片数。
    """
    from src.apps.agent.tool_card_registry import registered_tool_cards

    existing = registered_tool_cards()
    registered = 0
    for card_key, tool_names, operation_ids, priority, statuses in _CARD_SPECS:
        if card_key in existing:
            continue
        register_agent_tool_card(
            card_key=card_key,
            tool_names=tool_names,
            operation_ids=operation_ids,
            priority=priority,
            label_key=f"agent.toolCard.{card_key}",
            statuses=statuses,
        )
        registered += 1
    return registered


__all__ = ["GENERIC_CARD_TOOL_NAMES", "register_builtin_tool_cards"]
