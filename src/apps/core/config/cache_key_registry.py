"""
缓存键注册表 — 声明所有 Redis 缓存键的归属、TTL、丢失容忍度和恢复策略。

格式: (prefix, owner, ttl_seconds, loss_tolerance, recovery_strategy)
  - loss_tolerance: "acceptable" | "recoverable" | "critical"
  - recovery_strategy: "task_requery" | "recompute_on_miss" | "manual" | ...
"""

from src.util.cache_keys import (
    CACHE_KEY_BIND_OTP_EMAIL,
    CACHE_KEY_HMAC_NONCE,
    CACHE_KEY_INIT_EMAIL_VERIFY,
    CACHE_KEY_LOGIN_DEVICE_TOUCH,
    CACHE_KEY_MCP_CATALOG_EPOCH,
    CACHE_KEY_NODE_AUTH_NONCE,
    CACHE_KEY_NODE_PROCESS_LIST,
    CACHE_KEY_NODE_SWEEP_LOCK,
    CACHE_KEY_NODE_USAGE,
    CACHE_PREFIX_NODE_GPU_INDEX_RESULT,
    CACHE_PREFIX_NODE_GPU_INDEX_PENDING,
    CACHE_PREFIX_NODE_GPU_INDEX_SLOT,
    CACHE_TTL_NODE_GPU_INDEX_RESULT,
    CACHE_TTL_NODE_GPU_INDEX_PENDING,
    CACHE_TTL_NODE_GPU_INDEX_SLOT,
    CACHE_KEY_UNKNOWN_OUTPUT_WARNING,
    CACHE_TTL_UNKNOWN_OUTPUT_WARNING,
    CACHE_KEY_PASSWORD_RESET_ATTEMPTS,
    CACHE_KEY_PASSWORD_RESET_EMAIL,
    CACHE_KEY_PASSWORD_RESET_RATE,
    CACHE_KEY_PWD_KEM_ACTIVE,
    CACHE_PREFIX_PWD_KEM_KEY,
    CACHE_TTL_PWD_KEM_ACTIVE,
    CACHE_TTL_PWD_KEM_KEY,
    CACHE_STREAM_BUSINESS_LOGS,
    CACHE_STREAM_BUSINESS_LOGS_DLQ,
    CACHE_KEY_BUSINESS_LOGS_ROUTING,
    CACHE_TTL_BUSINESS_LOGS_ROUTING,
    CACHE_PREFIX_BUSINESS_LOGS_PROBE,
    CACHE_TTL_BUSINESS_LOGS_PROBE,
    CACHE_PREFIX_BUSINESS_LOGS_SEARCH,
    CACHE_TTL_BUSINESS_LOGS_SEARCH,
    CACHE_KEY_BUSINESS_LOGS_DELETION_REV,
    CACHE_TTL_BUSINESS_LOGS_DELETION_REV,
    CACHE_KEY_BUSINESS_LOGS_HEALTH,
    CACHE_TTL_BUSINESS_LOGS_HEALTH,
    CACHE_CHANNEL_BUSINESS_LOGS_ROUTING_NOTIFY,
    CACHE_KEY_PLUGIN_UNINSTALL,
    CACHE_KEY_S3_BUCKET_CORS_READY,
    CACHE_KEY_S3_DEGRADED,
    CACHE_PREFIX_SFTP_AUTH_RATE,
    CACHE_PREFIX_SFTP_CREDENTIAL,
    CACHE_PREFIX_SFTP_PREFIX_INDEX,
    CACHE_PREFIX_SFTPGO_STATUS,
    CACHE_PREFIX_SCHEDULER_JOB_SNAPSHOT,
    CACHE_TTL_SCHEDULER_JOB_SNAPSHOT,
    CACHE_TTL_SFTP_CREDENTIAL,
    CACHE_TTL_SFTP_AUTH_RATE,
    CACHE_TTL_SFTPGO_STATUS,
    CACHE_PREFIX_GIT_PUSH_ACTIVE,
    CACHE_PREFIX_GIT_PUSH_GRANT,
    CACHE_PREFIX_GIT_PUSH_LOCK,
    CACHE_PREFIX_GIT_PUSH_PROGRESS,
    CACHE_PREFIX_GIT_PUSH_RECEIPT,
    CACHE_PREFIX_GIT_PUSH_SESSION,
    CACHE_PREFIX_GIT_PUSH_TOKEN,
    CACHE_TTL_GIT_PUSH_GRANT,
    CACHE_TTL_GIT_PUSH_LOCK,
    CACHE_TTL_GIT_PUSH_PROGRESS,
    CACHE_TTL_GIT_PUSH_RECEIPT,
    CACHE_TTL_GIT_PUSH_SESSION,
    CACHE_KEY_TDENGINE_DEGRADED,
    CACHE_KEY_UNBIND_OTP_EMAIL,
    CACHE_KEY_USER_PERMISSIONS,
    CACHE_KEY_USER_TEMP_LIMIT,
    CACHE_KEY_WEB_ENDPOINT_LAST,
    CACHE_PREFIX_ACCOUNT_LOCKED,
    CACHE_PREFIX_ACCOUNT_LOCK_FAIL,
    CACHE_PREFIX_ALARM_TREND,
    CACHE_PREFIX_APIKEY_CONCURRENT,
    CACHE_PREFIX_APIKEY_CRED,
    CACHE_PREFIX_APIKEY_RATE,
    CACHE_PREFIX_APIKEY_STEPUP_CODE,
    CACHE_PREFIX_APIKEY_TOKEN_STATE,
    CACHE_PREFIX_AUDIT_EXPORT_RATE_LIMIT,
    CACHE_TTL_AUDIT_EXPORT_RATE_LIMIT,
    CACHE_PREFIX_COMMAND_STREAM,
    CACHE_PREFIX_DISPATCH_ABORT,
    CACHE_PREFIX_DOCKER_RESPONSE,
    CACHE_PREFIX_GROUP_TASK_RUN_LOCK,
    CACHE_PREFIX_IP_LOCKED,
    CACHE_PREFIX_IP_LOCK_FAIL,
    CACHE_PREFIX_MCP_TOOLCATALOG,
    CACHE_TTL_MCP_TOOLCATALOG,
    CACHE_PREFIX_NODE_INFO_EVENT,
    CACHE_TTL_NODE_INFO_EVENT,
    CACHE_PREFIX_NODE_SERVICE_ENDPOINT,
    CACHE_PREFIX_NODE_USAGE_EVENT,
    CACHE_PREFIX_NOTIFICATION_RATE_LIMIT,
    CACHE_TTL_NOTIFICATION_RATE_LIMIT,
    CACHE_PREFIX_PENDING_RESULT,
    CACHE_KEY_PLUGIN_RUNTIME_REV,
    CACHE_PREFIX_PLUGIN_STATIC_USER,
    CACHE_TTL_PLUGIN_STATIC_USER,
    CACHE_PREFIX_PLUGIN_DEVTOOLS_TRACE,
    CACHE_PREFIX_REMOTE_DESKTOP_SESSION,
    CACHE_PREFIX_REMOTE_DESKTOP_TOKEN,
    CACHE_PREFIX_WS_SIGNING_KEY,
    CACHE_PREFIX_API_COUNT,
    CACHE_PREFIX_COMMAND_RESULT,
    CACHE_TTL_COMMAND_RESULT,
    CACHE_TTL_API_COUNT,
    CACHE_KEY_NODE_ALARM_TREND_LOCK,
    CACHE_KEY_PASSWORD_RESET_IP_RATE,
    CACHE_KEY_USER_PERMISSIONS_VERSION,
    CACHE_PREFIX_JWT_BLACKLIST,
    CACHE_PREFIX_NODE_CAPABILITIES,
    CACHE_PREFIX_NODE_SAFE_FLAGS,
    CACHE_PREFIX_PLUGIN_REALTIME_STREAM,
    CACHE_PREFIX_PLUGIN_ARTIFACT_UPLOAD,
    CACHE_PREFIX_PLUGIN_ARTIFACT_VERIFY_LOCK,
    CACHE_PREFIX_PLUGIN_NAMESPACE,
    CACHE_PREFIX_TWO_FACTOR_TRUST,
    CACHE_TTL_PLUGIN_ARTIFACT_UPLOAD,
    CACHE_PREFIX_WORKER_DLQ,
    CACHE_PREFIX_WORKER_IDEMPOTENCY,
    CACHE_PREFIX_WORKER_QUEUE,
    CACHE_PREFIX_WORKER_RESULT,
    CACHE_TTL_NODE_HANDSHAKE_METADATA,
    CACHE_TTL_PLUGIN_REALTIME_STREAM,
    CACHE_TTL_WORKER_DLQ,
    CACHE_TTL_WORKER_IDEMPOTENCY,
    CACHE_TTL_WORKER_QUEUE,
    CACHE_TTL_WORKER_SCOPED_RESULT,
    CACHE_PREFIX_AUTH_TICKET_NODE_DEPLOY_GUIDE,
    CACHE_TTL_AUTH_TICKET_NODE_DEPLOY_GUIDE,
    CACHE_PREFIX_INSTALL_SSH_PROBE_RATE,
    CACHE_TTL_INSTALL_SSH_PROBE_RATE,
    CACHE_PREFIX_INSTALL_EPHEMERAL_SSH,
    CACHE_PREFIX_INSTALL_SUDO_PASSWORD,
    CACHE_TTL_INSTALL_EPHEMERAL_SSH,
    CACHE_TTL_INSTALL_SUDO_PASSWORD,
    CACHE_PREFIX_RUNTIME_EVENT_NONCE,
    CACHE_TTL_RUNTIME_EVENT_NONCE,
    CACHE_KEY_SYSTEM_SYNC_LOCK,
    CACHE_TTL_SYSTEM_SYNC_LOCK,
    CACHE_KEY_INSTALL_ATTEMPTS,
    CACHE_KEY_INSTALL_SESSION_TOKEN,
    CACHE_TTL_INSTALL_TOKEN,
    CACHE_KEY_RESOURCE_AUTHZ_EPOCH,
    CACHE_PREFIX_RESOURCE_AUTHZ_GRANTS,
    CACHE_TTL_RESOURCE_AUTHZ_GRANTS,
    CACHE_PREFIX_RESOURCE_AUTHZ_DECISION,
    CACHE_TTL_RESOURCE_AUTHZ_DECISION,
    CACHE_PREFIX_GUARD_NUDGE,
    CACHE_PREFIX_GUARD_OFFLINE_TICKET,
    CACHE_PREFIX_GUARD_IM_CALLBACK_NONCE,
    CACHE_PREFIX_GUARD_BACKEND_HEALTH,
    CACHE_PREFIX_GUARD_SWEEP_CURSOR,
    CACHE_TTL_GUARD_SWEEP_CURSOR,
    CACHE_PREFIX_GROUP_TASK_OWNER_SWEEP,
    CACHE_TTL_GROUP_TASK_OWNER_SWEEP,
    CACHE_PREFIX_MCP_GUARD_PENDING,
    CACHE_TTL_MCP_GUARD_PENDING,
    CACHE_KEY_PERM_GRAPH,
    CACHE_KEY_PERM_CATALOG,
    CACHE_KEY_PERM_CATALOG_ITEMS,
    CACHE_KEY_USER_PERM_CODES,
    CACHE_KEY_USER_PERM_USER_VERSION,
    CACHE_TTL_PERM_CACHE,
    CACHE_PREFIX_HOST_PROCESS_STATE,
    CACHE_TTL_HOST_PROCESS_STATE,
    CACHE_PREFIX_LOCAL_SERVICE_REGISTRY,
    CACHE_TTL_LOCAL_SERVICE_REGISTRY,
    CACHE_PREFIX_GATEWAY_INSTANCE,
    CACHE_TTL_GATEWAY_INSTANCE,
    CACHE_PREFIX_NODE_ROUTE,
    CACHE_TTL_NODE_ROUTE,
    CACHE_KEY_PKI_CRL,
    CACHE_CHANNEL_PKI_CRL_NOTIFY,
    CACHE_KEY_PKI_ACTIVE_CA_PEM,
    CACHE_STREAM_GATEWAY_EVENTS,
    CACHE_STREAM_GATEWAY_FAILED,
    CACHE_STREAM_TELEMETRY_FALLBACK,
    CACHE_PREFIX_WS_BROWSER_TICKET,
    CACHE_TTL_WS_BROWSER_TICKET,
    CACHE_PREFIX_NODE_ALARM_RULE,
    CACHE_TTL_NODE_ALARM_RULE,
    CACHE_PREFIX_INIT_CONFIG,
    CACHE_TTL_INIT_CONFIG,
    CACHE_PREFIX_CONFIG_STALE,
    CACHE_TTL_CONFIG_STALE,
    CACHE_PREFIX_NODE_ENROLL_RATE,
    CACHE_TTL_NODE_ENROLL_RATE,
    CACHE_PREFIX_PROTO_SIGNING_NONCE,
    CACHE_TTL_PROTO_SIGNING_NONCE,
)

CACHE_KEY_SPECS = [
    # 仪表盘 API 调用分钟桶、待持久化标记与刷写锁。
    # Redis 丢失只会造成尚未落盘的一小段历史指标缺失；下一个分钟桶会自动恢复。
    (CACHE_PREFIX_API_COUNT, "dashboard", CACHE_TTL_API_COUNT, "acceptable", "next_scheduler_flush"),
    # 命令调度器 — 待执行结果（前缀与生产代码一致：util.cache_keys 的
    # CACHE_PREFIX_PENDING_RESULT / CACHE_PREFIX_COMMAND_STREAM）。
    (CACHE_PREFIX_PENDING_RESULT, "command_dispatcher", 600, "acceptable", "task_requery"),
    (CACHE_PREFIX_COMMAND_STREAM, "command_dispatcher", 600, "acceptable", "task_requery"),
    # AI 命令安全评估（Guard shell 风险管线）
    ("ai_safety", "guard", 300, "acceptable", "recompute_on_miss"),
    # 命令中止标记（前缀与 execute_service/dispatcher 的 CACHE_PREFIX_DISPATCH_ABORT 一致）
    (CACHE_PREFIX_DISPATCH_ABORT, "command_dispatcher", 3600, "recoverable", "task_requery"),
    # 插件密钥
    ("plugin:secret:", "plugin-system", 86400, "critical", "re-encrypt_from_master"),
    ("plugin:secret:version:", "plugin-system", 86400, "critical", "re-derive"),
    # 插件逻辑缓存：具体 owner、TTL、丢失容忍度与恢复路径由 API v2 manifest
    # 的 cache_namespaces 声明；该项登记宿主统一物理前缀。
    (CACHE_PREFIX_PLUGIN_NAMESPACE, "plugin-system", 1, "recoverable", "manifest_declared_recovery"),
    (
        CACHE_PREFIX_PLUGIN_ARTIFACT_UPLOAD,
        "plugin-system",
        CACHE_TTL_PLUGIN_ARTIFACT_UPLOAD,
        "recoverable",
        "node_reupload",
    ),
    (
        CACHE_PREFIX_PLUGIN_ARTIFACT_VERIFY_LOCK,
        "plugin-system",
        CACHE_TTL_PLUGIN_ARTIFACT_UPLOAD,
        "recoverable",
        "worker_retry_or_node_reupload",
    ),
    # 插件 WebSocket 票据
    ("auth_ticket:ws:", "auth", 60, "critical", "reissue"),
    (
        CACHE_PREFIX_PLUGIN_REALTIME_STREAM,
        "plugin-system",
        CACHE_TTL_PLUGIN_REALTIME_STREAM,
        "recoverable",
        "runner_republish_or_reopen",
    ),
    (
        CACHE_PREFIX_WORKER_QUEUE,
        "worker-runtime",
        CACHE_TTL_WORKER_QUEUE,
        "recoverable",
        "requeue_expired_worker_claims",
    ),
    # JWT 撤销黑名单：同一前缀承载两种寿命——access token 为 2 小时，
    # refresh token 为 7 天（refresh 轮换时撤销旧 refresh）。按最长寿命登记，
    # 否则容量评估会低估约 84 倍。丢失会让已登出的 token 在到期前重新可用，
    # 属安全状态，对应部署必须避免 LRU 淘汰（见 docs/arm64-deployment.md）。
    (
        CACHE_PREFIX_JWT_BLACKLIST,
        "auth",
        604800,
        "critical",
        "manual_relogin_invalidate",
    ),
    (
        CACHE_PREFIX_WORKER_RESULT,
        "worker-runtime",
        # 该前缀采用有界动态 TTL：普通结果为 5 分钟，携带可信资源作用域
        # 的可恢复结果最长与幂等窗口一致。注册表声明该前缀的最大 TTL。
        CACHE_TTL_WORKER_SCOPED_RESULT,
        "acceptable",
        "task_requery",
    ),
    (
        CACHE_PREFIX_WORKER_IDEMPOTENCY,
        "worker-runtime",
        CACHE_TTL_WORKER_IDEMPOTENCY,
        "recoverable",
        "task_replay_after_expiry",
    ),
    (
        CACHE_PREFIX_WORKER_DLQ,
        "worker-runtime",
        CACHE_TTL_WORKER_DLQ,
        "critical",
        "manual_retry_or_ack",
    ),
    # 节点安装交互式 sudo 密码（owner=apps.node_manager.install）：用户经 API
    # 提交后 AES-256-GCM 加密暂存，worker 重入消费一次即删；丢失/过期等价于
    # 用户重新提交，属可恢复。
    (
        CACHE_PREFIX_INSTALL_SUDO_PASSWORD,
        "node_manager.install",
        CACHE_TTL_INSTALL_SUDO_PASSWORD,
        "recoverable",
        "resubmit_via_api",
    ),
    # 节点安装/卸载候选 SSH 凭据（owner=apps.node_manager.install）：
    # AES-256-GCM 加密暂存，SSH 鉴权通过后再按 save_credential 落库；终态删除。
    (
        CACHE_PREFIX_INSTALL_EPHEMERAL_SSH,
        "node_manager.install",
        CACHE_TTL_INSTALL_EPHEMERAL_SSH,
        "recoverable",
        "resubmit_via_api",
    ),
    # 创建节点向导中的手动部署票据丢失时，必须重新经过授权和 OTP。
    (CACHE_PREFIX_AUTH_TICKET_NODE_DEPLOY_GUIDE, "node_manager.install",
     CACHE_TTL_AUTH_TICKET_NODE_DEPLOY_GUIDE, "recoverable", "reauthorize_via_otp"),
    # 防止 SSH 探测滥用；计数丢失会重置当前限速窗口。
    (CACHE_PREFIX_INSTALL_SSH_PROBE_RATE, "node_manager.install",
     CACHE_TTL_INSTALL_SSH_PROBE_RATE, "critical", "restart_rate_limit_window"),
    (
        CACHE_PREFIX_RUNTIME_EVENT_NONCE,
        "runtime-control",
        CACHE_TTL_RUNTIME_EVENT_NONCE,
        "acceptable",
        "gateway_retry_with_new_nonce",
    ),
    # 节点导入配置 token 票据
    ("auth_ticket:node_import_tokens:", "node_manager", 120, "critical", "reimport_or_reset_tokens"),
    # 节点告警趋势逐分钟去重锁
    (CACHE_KEY_NODE_ALARM_TREND_LOCK, "node_manager", 70, "acceptable", "next_interval_recompute"),
    # 节点握手元数据镜像数据库状态，供快速运行期校验
    (CACHE_PREFIX_NODE_SAFE_FLAGS, "node_manager", CACHE_TTL_NODE_HANDSHAKE_METADATA, "recoverable", "reload_from_db_or_handshake"),
    (CACHE_PREFIX_NODE_CAPABILITIES, "node_manager", CACHE_TTL_NODE_HANDSHAKE_METADATA, "recoverable", "reload_from_db_or_handshake"),
    # 节点服务端点（node.online 上报的认证对端 IP）：丢失后由节点重连/心跳重建。
    (CACHE_PREFIX_NODE_SERVICE_ENDPOINT, "node_manager", 3600, "recoverable", "next_node_online_upsert"),
    # 密码重置匿名 IP 限流
    (CACHE_KEY_PASSWORD_RESET_IP_RATE, "auth", 3600, "recoverable", "expire_and_retry"),
    # 权限缓存代次。递增该键会使所有按用户维度的权限缓存条目失效。
    (CACHE_KEY_USER_PERMISSIONS_VERSION, "auth", 0, "recoverable", "regenerate"),
    # Agent 节点动作结果与其 request_id 索引。丢失只影响「派发后立即取结果」
    # 这一窗口，Agent 会提示重新查询节点操作结果。
    ("agent:node_result:", "agent", 300, "acceptable", "requery_node_operation"),
    ("agent:node_result_index:", "agent", 300, "acceptable", "requery_node_operation"),
    # 二次验证信任窗：step-up 通过后的免重复验证窗口（用户可选时长，
    # 上限由安全设置约束）。丢失 = 用户被要求重新验证，安全侧降级，
    # 不会放行未验证操作，因此容忍度是 recoverable 而非 critical。
    (CACHE_PREFIX_TWO_FACTOR_TRUST, "auth", 4 * 60 * 60, "recoverable", "reverify_required"),
    # 启动期系统状态同步单实例锁：多进程同时启动时只有一个进程执行同步。
    # 锁丢失/过期只导致一次重复同步（内容幂等），无正确性影响。
    (CACHE_KEY_SYSTEM_SYNC_LOCK, "install", CACHE_TTL_SYSTEM_SYNC_LOCK, "acceptable", "recompute_on_miss"),
    # 安装向导一次性会话 token（按来源 IP）：丢失让用户刷新安装页面重试。
    (f"{CACHE_KEY_INSTALL_SESSION_TOKEN}:", "install", CACHE_TTL_INSTALL_TOKEN, "recoverable", "refresh_install_page"),
    # 安装端点匿名尝试计数（按来源 IP）：丢失只放宽限流，不影响正确性。
    (f"{CACHE_KEY_INSTALL_ATTEMPTS}_", "install", 3600, "acceptable", "recount_on_miss"),
    # 节点实时用量快照（owner=node_manager 遥测心跳 runtime.py）：TTL=上报
    # 间隔+3s。丢失容忍——节点下一心跳重写；大屏/API 读不到则显示离线。
    (f"{CACHE_KEY_NODE_USAGE}_", "node_manager", 300, "acceptable", "next_heartbeat_rewrite"),
    (CACHE_PREFIX_NODE_GPU_INDEX_RESULT, "node_manager", CACHE_TTL_NODE_GPU_INDEX_RESULT, "recoverable", "task_requery"),
    (CACHE_PREFIX_NODE_GPU_INDEX_PENDING, "node_manager", CACHE_TTL_NODE_GPU_INDEX_PENDING, "recoverable", "task_requery"),
    (CACHE_PREFIX_NODE_GPU_INDEX_SLOT, "node_manager", CACHE_TTL_NODE_GPU_INDEX_SLOT, "recoverable", "expire_and_retry"),
    # 集群命令任务级输出聚合（owner=apps.group.commandExecution dispatcher）：
    # 权威源是各节点结果文件，缓存只是 SDK 读取面视图（P1-7）。
    (CACHE_PREFIX_COMMAND_RESULT, "command_execution", CACHE_TTL_COMMAND_RESULT, "acceptable", "reread_from_result_files"),
    # === 审计缺口键补登（P2-2 落地：原先只有注释没有元组） ===
    # 节点遥测写节流标记 node_{uuid}_usage_last_update_time：丢失只影响一次
    # 聚合窗口边界，下次上报重新打点。
    (f"{CACHE_KEY_NODE_USAGE}_last_update_time_", "node_manager", 300, "acceptable", "next_heartbeat_rewrite"),
    # 插件命令异步回执 sm:command_handle:{handle_id}（HANDLE_TTL_SECONDS=3600）：
    # 节点侧写入、插件/Agent 工具读取。过期后查询 fail-closed，无状态残留。
    ("sm:command_handle:", "plugin-system", 3600, "acceptable", "requery_returns_expired"),
    # 进程列表快照与拉取活动标记（TTL 5s / 10s，取较大者登记）。
    (CACHE_KEY_NODE_PROCESS_LIST, "node_manager", 10, "acceptable", "refetch_on_demand"),
    (CACHE_KEY_UNKNOWN_OUTPUT_WARNING, "node_manager", CACHE_TTL_UNKNOWN_OUTPUT_WARNING, "acceptable", "next_interval_recompute"),
    # === 节点与会话在线态 ===
    # 节点在线清扫单实例锁：丢失只导致一次重复清扫（幂等）。
    (CACHE_KEY_NODE_SWEEP_LOCK, "node_manager", 120, "acceptable", "next_interval_recompute"),
    # 告警趋势写入去重前缀（与逐分钟锁配合）。
    (CACHE_PREFIX_ALARM_TREND, "node_manager", 70, "acceptable", "next_interval_recompute"),
    # 节点用量/信息变更事件去重指纹。
    (CACHE_PREFIX_NODE_USAGE_EVENT, "node_manager", 30, "acceptable", "next_report_rewrite"),
    (CACHE_PREFIX_NODE_INFO_EVENT, "node_manager", CACHE_TTL_NODE_INFO_EVENT, "acceptable", "next_report_rewrite"),
    # === 认证与限流 ===
    # 用户权限缓存（TTL 300s）、全局目录/拓扑快照与禁用/临时限制标记。
    (CACHE_KEY_USER_PERMISSIONS, "auth", CACHE_TTL_PERM_CACHE, "recoverable", "regenerate_from_db"),
    (CACHE_KEY_USER_PERM_CODES, "auth", CACHE_TTL_PERM_CACHE, "recoverable", "regenerate_from_db"),
    (CACHE_KEY_USER_PERM_USER_VERSION, "auth", 0, "recoverable", "regenerate"),
    (CACHE_KEY_PERM_GRAPH, "permission_manager", CACHE_TTL_PERM_CACHE, "recoverable", "regenerate_from_db"),
    (CACHE_KEY_PERM_CATALOG, "permission_manager", CACHE_TTL_PERM_CACHE, "recoverable", "regenerate_from_db"),
    (CACHE_KEY_PERM_CATALOG_ITEMS, "permission_manager", CACHE_TTL_PERM_CACHE, "recoverable", "regenerate_from_db"),
    (CACHE_KEY_USER_TEMP_LIMIT, "auth", 3600, "acceptable", "recount_on_miss"),
    # 账号/IP 锁定计数：丢失只放宽限流窗口（fail-open 有告警日志）。
    (CACHE_PREFIX_ACCOUNT_LOCK_FAIL, "auth", 3600, "recoverable", "expire_and_retry"),
    (CACHE_PREFIX_ACCOUNT_LOCKED, "auth", 3600, "recoverable", "expire_and_retry"),
    (CACHE_PREFIX_IP_LOCK_FAIL, "auth", 3600, "recoverable", "expire_and_retry"),
    (CACHE_PREFIX_IP_LOCKED, "auth", 3600, "recoverable", "expire_and_retry"),
    # 绑定/解绑/初始邮箱验证码与会话：丢失让用户重新获取验证码。
    (f"{CACHE_KEY_BIND_OTP_EMAIL}_", "auth", 1800, "recoverable", "resend_code"),
    (f"{CACHE_KEY_UNBIND_OTP_EMAIL}_", "auth", 1800, "recoverable", "resend_code"),
    (f"{CACHE_KEY_INIT_EMAIL_VERIFY}_", "user_manager", 1800, "recoverable", "resend_code"),
    # 密码重置邮件/频率/尝试次数：丢失重置流程重来（仍受 IP 限流约束）。
    (CACHE_KEY_PASSWORD_RESET_EMAIL, "auth", 1800, "recoverable", "restart_reset_flow"),
    (CACHE_KEY_PASSWORD_RESET_RATE, "auth", 3600, "recoverable", "expire_and_retry"),
    (CACHE_KEY_PASSWORD_RESET_ATTEMPTS, "auth", 1800, "recoverable", "restart_reset_flow"),
    # HMAC / 节点认证 nonce 防重放：丢失只在窗口内可能重放，签名时间戳窗口兜底。
    (CACHE_KEY_HMAC_NONCE, "auth", 600, "acceptable", "signature_timestamp_window"),
    (CACHE_KEY_NODE_AUTH_NONCE, "node_manager", 600, "acceptable", "signature_timestamp_window"),
    # 登录设备触达时间戳：丢失只影响设备列表排序。
    (CACHE_KEY_LOGIN_DEVICE_TOUCH, "auth", 3600, "acceptable", "recompute_on_miss"),
    # === 通知 / 导出 / 远端 / Docker / 插件 ===
    (CACHE_PREFIX_NOTIFICATION_RATE_LIMIT, "message", CACHE_TTL_NOTIFICATION_RATE_LIMIT, "acceptable", "expire_and_retry"),
    (CACHE_PREFIX_AUDIT_EXPORT_RATE_LIMIT, "audit", CACHE_TTL_AUDIT_EXPORT_RATE_LIMIT, "acceptable", "expire_and_retry"),
    # 远程桌面会话与客户端票据：丢失等价会话作废（用户重连）。
    (CACHE_PREFIX_REMOTE_DESKTOP_SESSION, "node_manager", 3600, "recoverable", "reconnect"),
    (CACHE_PREFIX_REMOTE_DESKTOP_TOKEN, "node_manager", 3600, "recoverable", "reconnect"),
    # Docker 管理请求-响应通道（节点写入、面板轮询读取）：丢失需重新发起。
    (CACHE_PREFIX_DOCKER_RESPONSE, "node_manager", 300, "recoverable", "reissue_request"),
    # 插件卸载/安装进行中标记。
    (f"{CACHE_KEY_PLUGIN_UNINSTALL}_", "plugin-system", 3600, "recoverable", "restart_uninstall"),
    # 插件开发者工具调用轨迹（TTL 由调用方在 60..7200 间选择，登记上界）。
    (CACHE_PREFIX_PLUGIN_DEVTOOLS_TRACE, "plugin-system", 7200, "acceptable", "recompute_on_miss"),
    (CACHE_KEY_PLUGIN_RUNTIME_REV, "plugin-system", 0, "acceptable", "recompute_on_miss"),
    (CACHE_PREFIX_PLUGIN_STATIC_USER, "plugin-system", CACHE_TTL_PLUGIN_STATIC_USER, "acceptable", "recompute_on_miss"),
    # === 存储降级状态 ===
    (CACHE_KEY_TDENGINE_DEGRADED, "tdengine", 300, "acceptable", "reprobe_next_write"),
    (CACHE_KEY_S3_DEGRADED, "s3_storage", 300, "acceptable", "reprobe_next_write"),
    (CACHE_KEY_S3_BUCKET_CORS_READY, "s3_storage", 3600, "acceptable", "repush_cors_idempotent"),
    # 数据集 SFTP 上传：短期凭据丢失等价于用户重新生成；状态丢失按即将重启重算。
    (CACHE_PREFIX_SFTP_CREDENTIAL, "plugin.core.sftp_gateway", CACHE_TTL_SFTP_CREDENTIAL, "acceptable", "reissue_credential"),
    (CACHE_PREFIX_SFTP_PREFIX_INDEX, "plugin.core.sftp_gateway", CACHE_TTL_SFTP_CREDENTIAL, "acceptable", "reissue_credential"),
    (CACHE_PREFIX_SFTP_AUTH_RATE, "plugin.core.sftp_gateway", CACHE_TTL_SFTP_AUTH_RATE, "acceptable", "recompute_on_miss"),
    (CACHE_PREFIX_SFTPGO_STATUS, "plugin.core.sftp_gateway", CACHE_TTL_SFTPGO_STATUS, "acceptable", "recompute_on_miss"),
    (CACHE_PREFIX_SCHEDULER_JOB_SNAPSHOT, "scheduler", CACHE_TTL_SCHEDULER_JOB_SNAPSHOT, "acceptable", "recompute_on_miss"),
    # 数据集 Git Smart HTTP 推送：Token/Grant/Active 丢失等价于重新签发；
    # Receipt 丢失需重新推送；Progress 只影响展示；Lock 过期后可重试。
    (CACHE_PREFIX_GIT_PUSH_TOKEN, "plugin.core.git_push_gateway", CACHE_TTL_GIT_PUSH_GRANT, "acceptable", "reissue_token"),
    (CACHE_PREFIX_GIT_PUSH_GRANT, "plugin.core.git_push_gateway", CACHE_TTL_GIT_PUSH_GRANT, "acceptable", "reissue_token"),
    (CACHE_PREFIX_GIT_PUSH_ACTIVE, "plugin.core.git_push_gateway", CACHE_TTL_GIT_PUSH_GRANT, "acceptable", "reissue_token"),
    (CACHE_PREFIX_GIT_PUSH_RECEIPT, "plugin.core.git_push_gateway", CACHE_TTL_GIT_PUSH_RECEIPT, "acceptable", "reupload_bundle"),
    (CACHE_PREFIX_GIT_PUSH_PROGRESS, "plugin.core.git_push_gateway", CACHE_TTL_GIT_PUSH_PROGRESS, "acceptable", "recompute_on_miss"),
    (CACHE_PREFIX_GIT_PUSH_LOCK, "plugin.core.git_push_gateway", CACHE_TTL_GIT_PUSH_LOCK, "acceptable", "expire_and_retry"),
    (CACHE_PREFIX_GIT_PUSH_SESSION, "plugin.core.git_push_gateway", CACHE_TTL_GIT_PUSH_SESSION, "acceptable", "recompute_on_miss"),
    # === 群任务 / 站点 / 外部凭据 / MCP ===
    (CACHE_PREFIX_GROUP_TASK_RUN_LOCK, "group_task", 3600, "recoverable", "reacquire_on_next_run"),
    (CACHE_KEY_WEB_ENDPOINT_LAST, "web_status", 3600, "acceptable", "recompute_on_miss"),
    (CACHE_PREFIX_APIKEY_CRED, "core.api_key", 60, "recoverable", "reload_from_db"),
    (CACHE_PREFIX_APIKEY_RATE, "core.api_key", 65, "acceptable", "expire_and_retry"),
    (CACHE_PREFIX_APIKEY_CONCURRENT, "core.api_key", 600, "recoverable", "recompute_on_miss"),
    (CACHE_PREFIX_APIKEY_TOKEN_STATE, "core.api_key", 10, "recoverable", "reload_from_db"),
    (CACHE_PREFIX_APIKEY_STEPUP_CODE, "core.api_key", 60, "critical", "reopen_consent_page"),
    (CACHE_PREFIX_MCP_TOOLCATALOG, "mcp", CACHE_TTL_MCP_TOOLCATALOG, "acceptable", "recompute_on_miss"),
    (CACHE_KEY_MCP_CATALOG_EPOCH, "mcp", 0, "acceptable", "regenerate"),
    # 跨进程持久化锁（apps.core.persistence.locks 通用锁表）。
    ("sm:lock:", "core", 600, "acceptable", "reacquire_on_next_run"),
    # 调度器单实例锁与逐任务锁。
    ("sm:scheduler:lock:", "scheduler", 600, "acceptable", "reacquire_on_next_run"),
    # 性能背压待处理命令计数（enforcer 每分钟桶）。
    ("sm:pending_cmd:", "performance", 300, "acceptable", "recompute_on_miss"),
    # MCP step-up 浏览器 consent 票据（一次性，绑定 client/subject/scope）。
    ("auth_ticket:mcp_stepup:", "core.api_key", 600, "critical", "reopen_consent_page"),
    # step-up jti 黑名单：显式吊销存量 step-up token；丢失 900s 内旧 token 可用。
    ("mcp_token_blacklist:", "core.api_key", 900, "critical", "manual_relogin_invalidate"),
    # 内置插件数据清理任务进度（plugin.core.manager）：结论以生命周期记录为准。
    ("plugin_data_purge", "plugin", 3600, "acceptable", "lifecycle_run_authority"),
    # 节点文件管理下载授权（file_hash 绑定 node_uuid）：丢失按 fail-closed 拒绝，
    # 重新上传或重新登记授权即可恢复。
    ("node_file_download_auth:", "node_manager", 3600, "recoverable", "reauthorize_by_reupload"),
    # 插件 Git 安装/升级/更新检查后台任务进度（plugin.core.manager）：
    # 结论同时落 plugin_lifecycle_run，进度丢失只影响轮询展示。
    ("plugin_enable:", "plugin", 3600, "acceptable", "lifecycle_run_authority"),
    ("plugin_git_task:", "plugin", 900, "acceptable", "lifecycle_run_authority"),
    # 资源作用域授权（ResourceAuthzService）：epoch 代次键与短 TTL 授权/裁决缓存。
    (CACHE_KEY_RESOURCE_AUTHZ_EPOCH, "core.authz.resource", 0, "recoverable", "regenerate"),
    (CACHE_PREFIX_RESOURCE_AUTHZ_GRANTS, "core.authz.resource", CACHE_TTL_RESOURCE_AUTHZ_GRANTS, "acceptable", "recompute_on_miss"),
    (CACHE_PREFIX_RESOURCE_AUTHZ_DECISION, "core.authz.resource", CACHE_TTL_RESOURCE_AUTHZ_DECISION, "acceptable", "recompute_on_miss"),
    # Guard 催办限流（可丢，最多多催一次）与离线确认票据（一次性，丢失后用户重新申请）。
    (CACHE_PREFIX_GUARD_NUDGE, "core.guard", 1800, "acceptable", "recreate_on_demand"),
    (CACHE_PREFIX_GUARD_IM_CALLBACK_NONCE, "core.guard", 600, "critical", "reject_callback"),
    (CACHE_PREFIX_GUARD_OFFLINE_TICKET, "core.guard", 900, "recoverable", "reissue_from_message_center"),
    (CACHE_PREFIX_GUARD_BACKEND_HEALTH, "core.guard", 900, "acceptable", "reprobe_backend"),
    (CACHE_PREFIX_GUARD_SWEEP_CURSOR, "core.guard", CACHE_TTL_GUARD_SWEEP_CURSOR, "acceptable", "restart_from_first_page"),
    (CACHE_PREFIX_GROUP_TASK_OWNER_SWEEP, "group_task", CACHE_TTL_GROUP_TASK_OWNER_SWEEP, "acceptable", "restart_from_first_page"),
    (CACHE_PREFIX_MCP_GUARD_PENDING, "mcp", CACHE_TTL_MCP_GUARD_PENDING, "recoverable", "client_retry_creates_new_guard"),
    # 宿主侧托管子进程实时运行态快照（pid/state/crash_count/last_exit_code/updated_at）：
    # 期望状态持久化在 DB（HostManagedProcess），Redis 仅存实时观测态；
    # 丢失容忍——supervisor 下一协调周期重写。
    (
        CACHE_PREFIX_HOST_PROCESS_STATE,
        "core.host_process",
        CACHE_TTL_HOST_PROCESS_STATE,
        "acceptable",
        "supervisor_reconcile_rewrite",
    ),
    # 插件本地服务跨进程注册（host/port/pid/owner_pid）：由启动进程写入，
    # 供其他进程代理/查询/停止。进程生命周期权威在启动进程，Redis 丢失或
    # 陈旧时 status 回退本地表与存活探测，重新 prepare 或 stop 即恢复。
    (
        CACHE_PREFIX_LOCAL_SERVICE_REGISTRY,
        "plugin.core.local_service",
        CACHE_TTL_LOCAL_SERVICE_REGISTRY,
        "acceptable",
        "reprobe_or_reprepare_on_miss",
    ),
    # === gRPC Gateway 与节点 PKI/mTLS ===
    (
        CACHE_PREFIX_GATEWAY_INSTANCE,
        "node_gateway",
        CACHE_TTL_GATEWAY_INSTANCE,
        "recoverable",
        "gateway_heartbeat_reregister",
    ),
    (
        CACHE_PREFIX_NODE_ROUTE,
        "node_gateway",
        CACHE_TTL_NODE_ROUTE,
        "recoverable",
        "node_reconnect_or_heartbeat_rebind",
    ),
    (
        CACHE_KEY_PKI_CRL,
        "node_manager.pki",
        86400,
        "critical",
        "startup_sync_backfill_from_db",
    ),
    (
        CACHE_CHANNEL_PKI_CRL_NOTIFY,
        "node_manager.pki",
        60,
        "acceptable",
        "gateway_periodic_crl_resync",
    ),
    (
        CACHE_KEY_PKI_ACTIVE_CA_PEM,
        "node_manager.pki",
        86400,
        "recoverable",
        "reload_from_db_on_sync",
    ),
    (
        CACHE_STREAM_GATEWAY_FAILED,
        "node_gateway",
        86400,
        "recoverable",
        "node_resync_state_and_reconcile",
    ),
    (
        CACHE_STREAM_GATEWAY_EVENTS,
        "node_gateway",
        86400,
        "recoverable",
        "node_resync_state_and_reconcile",
    ),
    (
        CACHE_STREAM_TELEMETRY_FALLBACK,
        "node_gateway",
        86400,
        "acceptable",
        "next_telemetry_push_or_db_fallback",
    ),
    (
        CACHE_PREFIX_WS_BROWSER_TICKET,
        "node_manager.ws_ticket",
        CACHE_TTL_WS_BROWSER_TICKET,
        "critical",
        "client_reissue_ticket",
    ),
    # pip 中央代理任务会话租约视图：丢失时以 PipSession 数据库事实重建，
    # 活跃任务不受影响；撤销时同步删除防止已撤销会话在租约窗口内残留。
    (
        "pip_session:lease:",
        "package_proxy",
        300,
        "acceptable",
        "rebuild_from_db_session",
    ),
    ("pip_index:", "package_proxy", 90, "acceptable", "refresh_project_page"),
    ("os_pkg_lease:", "os_package_proxy", 300, "critical", "rehydrate_only_from_active_scoped_authority"),
    ("os_repo:refresh:", "os_package_proxy", 300, "acceptable", "requeue_verified_metadata_refresh"),
    ("pip_stream:", "package_proxy", 60, "acceptable", "read_download_attempt"),
    # pip 下载尝试租约：活跃下载的快速接管判定；丢失时按 DownloadAttempt
    # 的 claimed_at + 900s 窗口兜底，不会永久卡死 fetching。
    (
        "pip_attempt:lease:",
        "package_proxy",
        900,
        "acceptable",
        "reclaim_by_attempt_window",
    ),
    (
        CACHE_PREFIX_WS_SIGNING_KEY,
        "node_manager.ws_security",
        60,
        "critical",
        "client_reissue_ticket",
    ),
    (
        CACHE_PREFIX_NODE_ALARM_RULE,
        "node_manager.alarm",
        CACHE_TTL_NODE_ALARM_RULE,
        "recoverable",
        "reload_from_db",
    ),
    (
        CACHE_PREFIX_INIT_CONFIG,
        "node_manager.config",
        CACHE_TTL_INIT_CONFIG,
        "recoverable",
        "rebuild_from_db",
    ),
    (
        CACHE_PREFIX_CONFIG_STALE,
        "node_manager.config",
        CACHE_TTL_CONFIG_STALE,
        "acceptable",
        "next_config_change_or_handshake",
    ),
    (
        CACHE_PREFIX_NODE_ENROLL_RATE,
        "node_manager.pki",
        CACHE_TTL_NODE_ENROLL_RATE,
        "acceptable",
        "expire_and_retry",
    ),
    (
        CACHE_PREFIX_PROTO_SIGNING_NONCE,
        "node_manager.proto_signing",
        CACHE_TTL_PROTO_SIGNING_NONCE,
        "acceptable",
        "signature_timestamp_window",
    ),
    (
        CACHE_KEY_PWD_KEM_ACTIVE,
        "auth.pwd_kem",
        CACHE_TTL_PWD_KEM_ACTIVE,
        "acceptable",
        "rotate_new_keypair",
    ),
    (
        CACHE_PREFIX_PWD_KEM_KEY,
        "auth.pwd_kem",
        CACHE_TTL_PWD_KEM_KEY,
        "acceptable",
        "client_refetch_active_key",
    ),
    (
        CACHE_STREAM_BUSINESS_LOGS,
        "core.business_logs",
        0,
        "recoverable",
        "node_retransmit_or_db_staging",
    ),
    (
        CACHE_STREAM_BUSINESS_LOGS_DLQ,
        "core.business_logs",
        86400,
        "acceptable",
        "operator_inspect_quarantined",
    ),
    (
        CACHE_KEY_BUSINESS_LOGS_ROUTING,
        "core.business_logs",
        CACHE_TTL_BUSINESS_LOGS_ROUTING,
        "acceptable",
        "reload_from_log_routing_table",
    ),
    (
        CACHE_PREFIX_BUSINESS_LOGS_PROBE,
        "core.business_logs",
        CACHE_TTL_BUSINESS_LOGS_PROBE,
        "acceptable",
        "rerun_backend_probe",
    ),
    (
        CACHE_PREFIX_BUSINESS_LOGS_SEARCH,
        "core.business_logs",
        CACHE_TTL_BUSINESS_LOGS_SEARCH,
        "acceptable",
        "rerun_search_query",
    ),
    (
        CACHE_KEY_BUSINESS_LOGS_DELETION_REV,
        "core.business_logs",
        CACHE_TTL_BUSINESS_LOGS_DELETION_REV,
        "acceptable",
        "recompute_max_revision_from_db",
    ),
    (
        CACHE_KEY_BUSINESS_LOGS_HEALTH,
        "core.business_logs",
        CACHE_TTL_BUSINESS_LOGS_HEALTH,
        "acceptable",
        "refresh_from_health_sampler",
    ),
    (
        CACHE_CHANNEL_BUSINESS_LOGS_ROUTING_NOTIFY,
        "core.business_logs",
        0,
        "acceptable",
        "routing_cache_ttl_refresh",
    ),
]


def get_specs():
    """返回所有缓存键规格，供启动时校验或文档生成使用。"""
    return list(CACHE_KEY_SPECS)
