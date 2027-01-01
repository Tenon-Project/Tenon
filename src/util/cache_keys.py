"""缓存键前缀常量 — 集中管理所有缓存键，避免硬编码。"""

from hashlib import sha256

# 节点
CACHE_KEY_NODE_USAGE = "NodeUsageData"
CACHE_KEY_UNKNOWN_OUTPUT_WARNING = "sm:node:unknown-execution-output-warning"
CACHE_TTL_UNKNOWN_OUTPUT_WARNING = 60
CACHE_KEY_NODE_PROCESS_LIST = "node_process_list"
CACHE_PREFIX_NODE_SAFE_FLAGS = "node_safe_flags:"
CACHE_PREFIX_NODE_CAPABILITIES = "node_capabilities:"
CACHE_PREFIX_NODE_SERVICE_ENDPOINT = "node_service_endpoint:"
CACHE_TTL_NODE_HANDSHAKE_METADATA = 24 * 60 * 60
CACHE_PREFIX_ALARM_TREND = "alarm_trend:"

# WebSocket Channel（仅非节点：Guard/Agent/Plugin 等复用 group/channel 辅助，节点通道已迁至 Go Gateway gRPC）
CACHE_PREFIX_WS_SIGNING_KEY = "ws_signing_key:"
CACHE_PREFIX_SCHEDULER_JOB_SNAPSHOT = "sm:scheduler:jobs:"
CACHE_TTL_SCHEDULER_JOB_SNAPSHOT = 120

# Web 监控
CACHE_KEY_WEB_ENDPOINT_LAST = "web_endpoint_last"

# 仪表盘 API 调用计数。分钟桶、待落盘标记和刷写锁均复用此前缀；
# 计数只作为 TDengine 历史聚合前的可恢复中间态，Redis 丢失不会影响业务事实。
# 索引键 ``api_count:pending-index`` 无自有 TTL，由持续写入续租；每 30s 的
# 单实例刷写轮清扫 72h 前先关闭的分钟桶（其聚合值 TTL 仅 2h，超窗后永不落盘）
# 并对顶层成员数施加 100k 上限（超限按最旧分数丢弃，控制台 WARNING 并于
# 恢复后 INFO 收尾）。
CACHE_PREFIX_API_COUNT = "api_count:"
CACHE_TTL_API_COUNT = 2 * 60 * 60


def api_count_cache_key(key: str) -> str:
    """将过长或含控制字符的 API 计数缓存键哈希为安全的 Memcache/Redis 键名。

    Args:
        key: 原始逻辑缓存键名。

    Returns:
        合法的原键名，或带 ``sha256:`` 前缀的摘要键名。
    """
    from django.core.cache import cache
    from django.core.cache.backends.base import MEMCACHE_MAX_KEY_LENGTH

    physical = cache.make_key(key).encode("utf-8")
    if len(physical) > MEMCACHE_MAX_KEY_LENGTH or any(byte <= 32 or byte == 127 for byte in physical):
        return f"{CACHE_PREFIX_API_COUNT}sha256:{sha256(key.encode('utf-8')).hexdigest()}"
    return key

# 插件
CACHE_KEY_PLUGIN_UNINSTALL = "plugin_uninstall"
# 内置插件数据清理（purge）任务进度。短时协调状态：Redis 丢失仅影响进行中
# 任务的进度展示，清理结论以 plugin_lifecycle_run 落库记录为准，无需恢复。
CACHE_KEY_PLUGIN_DATA_PURGE = "plugin_data_purge"
CACHE_TTL_PLUGIN_DATA_PURGE = 60 * 60
# 插件 Git 安装/升级后台任务（HTTP 请求只负责入队，git clone 与安装在工作线程执行）。
# owner=plugin.core.manager；TTL=15min；丢失容忍——任务结果同时落 plugin_lifecycle_run，
# 进度丢失只影响前端轮询展示。
CACHE_PREFIX_PLUGIN_ENABLE = "plugin_enable:"
CACHE_TTL_PLUGIN_ENABLE = 3600
CACHE_PREFIX_PLUGIN_GIT_TASK = "plugin_git_task:"
CACHE_TTL_PLUGIN_GIT_TASK = 15 * 60
CACHE_PREFIX_PLUGIN_ARTIFACT_UPLOAD = "sm:plugin_artifact_upload:"
CACHE_PREFIX_PLUGIN_ARTIFACT_VERIFY_LOCK = "sm:plugin_artifact_verify:"
CACHE_TTL_PLUGIN_ARTIFACT_UPLOAD = 60 * 60
CACHE_PREFIX_PLUGIN_DEVTOOLS_TRACE = "sm:plugin:devtools:trace:"
CACHE_TTL_PLUGIN_DEVTOOLS_TRACE_MIN = 60
CACHE_TTL_PLUGIN_DEVTOOLS_TRACE_MAX = 7200
CACHE_PREFIX_PLUGIN_REALTIME_STREAM = "sm:plugin:realtime-stream:"
CACHE_TTL_PLUGIN_REALTIME_STREAM = 7 * 24 * 60 * 60
CACHE_PREFIX_PLUGIN_NAMESPACE = "sm:plugin:namespace:v1:"

# Worker
CACHE_PREFIX_WORKER_QUEUE = "sm:worker:queue:"
CACHE_PREFIX_WORKER_RESULT = "sm:worker:result:"
CACHE_PREFIX_WORKER_IDEMPOTENCY = "worker:idempotency:"
CACHE_PREFIX_WORKER_DLQ = "sm:worker:dlq:"
CACHE_TTL_WORKER_QUEUE = 7 * 24 * 60 * 60
CACHE_TTL_WORKER_RESULT = 300
CACHE_TTL_WORKER_IDEMPOTENCY = 24 * 60 * 60
# 需要跨页面刷新恢复的作用域结果可显式延长，但不得超过 Worker 幂等窗口。
# 普通任务结果仍使用 CACHE_TTL_WORKER_RESULT。
CACHE_TTL_WORKER_SCOPED_RESULT = CACHE_TTL_WORKER_IDEMPOTENCY
CACHE_TTL_WORKER_DLQ = 7 * 24 * 60 * 60

# 节点安装交互式 sudo 密码短时效暂存（owner=apps.node_manager.install）：
# 用户经 API 提交后 AES-256-GCM 加密写入，worker 重入时消费一次即删除。
# 丢失/过期等价于用户重新提交，属可恢复。
CACHE_PREFIX_INSTALL_SUDO_PASSWORD = "sm:install_sudo_password:"
CACHE_TTL_INSTALL_SUDO_PASSWORD = 300

# 节点安装/卸载候选 SSH 凭据短时效暂存（owner=apps.node_manager.install）：
# 使用新凭证发起安装或卸载时先 AES-256-GCM 加密暂存，仅在 SSH 鉴权成功后按
# save_credential 决定是否写入 NodeSshCredential，任务终态自动清理。
CACHE_PREFIX_INSTALL_EPHEMERAL_SSH = "sm:install_ephemeral_ssh:"
CACHE_TTL_INSTALL_EPHEMERAL_SSH = 3600

# 节点创建前 SSH 连通性预检速率限制（owner=apps.node_manager.install）：
# 按用户与来源 IP 限制每分钟探测次数，防止内网端口扫描滥用；丢失仅重置当前 60s 窗口。
CACHE_PREFIX_INSTALL_SSH_PROBE_RATE = "sm:install_ssh_probe_rate:"
CACHE_TTL_INSTALL_SSH_PROBE_RATE = 60

# 节点新建后短期手动部署引导票据（owner=apps.node_manager.install）：
# 经 src/util/ticketUtils.py 签发，绑定 node_uuid + user_id，允许新建向导 10 分钟内
# 切换平台/安全配置预设重复渲染手动部署命令；丢失/过期后回退为 node.credential.reset + OTP。
CACHE_PREFIX_AUTH_TICKET_NODE_DEPLOY_GUIDE = "auth_ticket:node_deploy_guide:"
CACHE_TTL_AUTH_TICKET_NODE_DEPLOY_GUIDE = 600

# Workspace Runtime 内部控制面
CACHE_PREFIX_RUNTIME_EVENT_NONCE = "sm:runtime:event-nonce:"
CACHE_TTL_RUNTIME_EVENT_NONCE = 90

# 宿主侧托管子进程实时运行态快照（DB 为期望状态权威源，Redis 仅存观测态）
CACHE_PREFIX_HOST_PROCESS_STATE = "sm:host_process:state:"
CACHE_TTL_HOST_PROCESS_STATE = 120

# 插件运行时版本修订号与静态鉴权轻量缓存（owner=apps.plugin）：
# - CACHE_KEY_PLUGIN_RUNTIME_REV: 跨进程单调递增修订号，插件启用/禁用/重载/升级立即递增；丢失回退 0，自动回源重建。
# - CACHE_PREFIX_PLUGIN_STATIC_USER: 静态资源请求的用户活跃+会话轻量校验缓存（短 TTL 5s，禁用/撤权/踢下线立即删除）。
CACHE_KEY_PLUGIN_RUNTIME_REV = "sm:plugin:runtime_rev"
CACHE_PREFIX_PLUGIN_STATIC_USER = "sm:plugin:static_user:"
CACHE_TTL_PLUGIN_STATIC_USER = 5

# 插件本地服务跨进程注册（owner=apps.plugin.core.port_adapters）：
# 子进程由某进程（如独立 worker）成功启动后登记 host/port/pid，供其他
# 进程（如 django）跨进程代理、查询状态与请求停止。Redis 仅存观测态，
# 进程生命周期权威在启动进程本身；丢失容忍——status 回退本地表，
# 重新 prepare / stop 清理即可恢复。TTL 24h，存活期间由 status/request
# 命中时续写，避免长任务超过 TTL 后被误判停止。
CACHE_PREFIX_LOCAL_SERVICE_REGISTRY = "sm:local_service:"
CACHE_TTL_LOCAL_SERVICE_REGISTRY = 24 * 60 * 60

# OTP
CACHE_KEY_BIND_OTP_EMAIL = "BindOtpEmailCode"
CACHE_KEY_UNBIND_OTP_EMAIL = "UnbindOtpEmailCode"

# JWT 撤销黑名单：值为 None 存在性标记，TTL 与 access token 剩余有效期一致。
# 丢失会让已登出的 token 在到期前重新可用，属安全状态，不得被 LRU 淘汰。
CACHE_PREFIX_JWT_BLACKLIST = "jwt_blacklist_"

# 用户
CACHE_KEY_INIT_EMAIL_VERIFY = "init_user_email_verify"
CACHE_KEY_USER_TEMP_LIMIT = "user_temp_limit"
CACHE_KEY_LOGIN_DEVICE_TOUCH = "login_device_touch"
CACHE_KEY_PASSWORD_RESET_EMAIL = "password_reset:email"
CACHE_KEY_PASSWORD_RESET_RATE = "password_reset:rate"
CACHE_KEY_PASSWORD_RESET_IP_RATE = "password_reset:ip_rate"
CACHE_KEY_PASSWORD_RESET_ATTEMPTS = "password_reset:code_attempts"
CACHE_PREFIX_ACCOUNT_LOCK_FAIL = "auth:account_lock:fail:"
CACHE_PREFIX_ACCOUNT_LOCKED = "auth:account_lock:locked:"
CACHE_PREFIX_IP_LOCK_FAIL = "auth:ip_lock:fail:"
CACHE_PREFIX_IP_LOCKED = "auth:ip_lock:locked:"

# 认证与 LP 权限缓存（owner=apps.auth.service / apps.permission_manager.engine.compiler）
# - CACHE_KEY_USER_PERMISSIONS_VERSION: 全局权限代次 epoch（无 TTL 长存；组/继承/组节点/目录变更时 O(1) 递增，丢失回 "1"，旧代键随 TTL 过期）
# - CACHE_KEY_USER_PERMISSIONS: 单用户 LP 编译快照（TTL≤300s，按最早过期节点动态收窄；丢失容忍——回源编译）
# - CACHE_KEY_USER_PERM_CODES: 单用户全局有效权限码列表（TTL 与快照一致；消除每次 HTTP/WS 鉴权的目录查库与全量展开）
# - CACHE_KEY_PERM_GRAPH: 全量启用权限组 + 继承边 + 组节点拓扑快照（TTL≤300s，按组/边/节点最早过期时间动态收窄；消除多用户并发回源时的全表热点）
# - CACHE_KEY_PERM_CATALOG / CACHE_KEY_PERM_CATALOG_ITEMS: 活跃权限目录缓存（TTL=300s，丢失容忍——回源查表）
# - CACHE_KEY_USER_PERM_USER_VERSION: 单用户权限版本（前缀 + ":{user_id}"，无 TTL 长存；
#   该用户成员关系/直授节点变更时 O(1) 递增，与全局代次共同构成快照与码表缓存 key；
#   丢失回 "1"，旧版本键随 TTL 过期，无正确性影响）
CACHE_KEY_USER_PERMISSIONS = "user_permissions"
CACHE_KEY_USER_PERMISSIONS_VERSION = "user_permissions:version"
CACHE_KEY_USER_PERM_USER_VERSION = "user_permissions:uvar"
CACHE_KEY_USER_PERM_CODES = "user_perm_codes"
CACHE_KEY_PERM_GRAPH = "perm_graph"
CACHE_KEY_PERM_CATALOG = "perm_catalog"
CACHE_KEY_PERM_CATALOG_ITEMS = "perm_catalog_items"
CACHE_TTL_PERM_CACHE = 300
CACHE_KEY_HMAC_NONCE = "hmac_nonce"
CACHE_KEY_NODE_AUTH_NONCE = "node_auth_nonce"

# 节点在线状态清扫
CACHE_KEY_NODE_SWEEP_LOCK = "node_online_sweep_lock"
CACHE_KEY_NODE_ALARM_TREND_LOCK = "node_alarm_trend_lock"

# node.usage_updated 广播的去重指纹：上次已广播的遥测摘要。
# owner=node_manager 遥测消费者；丢失只会导致重复广播一条使用率事件，
# 无正确性影响（信息冗余可容忍）。
CACHE_PREFIX_NODE_USAGE_EVENT = "node_usage_event:"
CACHE_TTL_NODE_USAGE_EVENT_FINGERPRINT = 30
# node.usage_updated 广播节流：两事件最小间隔（秒）与最小摘要变化幅度。
CACHE_TTL_NODE_USAGE_EVENT_MIN_INTERVAL = 5

# node.info_updated 广播节流：同一节点 60 秒内只广播一次（信息刷新高频，
# 内容变化才值得通知）。丢失只会延后一条事件，无正确性影响。
CACHE_PREFIX_NODE_INFO_EVENT = "node_info_event:"
CACHE_TTL_NODE_INFO_EVENT = 60

# 消息通知限流
CACHE_PREFIX_NOTIFICATION_RATE_LIMIT = "notification:rate:"
CACHE_TTL_NOTIFICATION_RATE_LIMIT = 300

# 审计导出限流
CACHE_PREFIX_AUDIT_EXPORT_RATE_LIMIT = "audit:export:rate:"
CACHE_TTL_AUDIT_EXPORT_RATE_LIMIT = 60

# 远程桌面
CACHE_PREFIX_REMOTE_DESKTOP_SESSION = "remote_desktop_session"
CACHE_PREFIX_REMOTE_DESKTOP_TOKEN = "remote_desktop_token"

# Docker
CACHE_PREFIX_DOCKER_RESPONSE = "docker_manager_response"

# 节点文件管理下载授权：将 file_hash 绑定到目标 node_uuid，防止受损节点越权下载其他节点/集群 S3 文件。
# owner=node_manager.api.file_manager；TTL=3600s；丢失容忍（过期/丢失按 fail-closed 拒绝，重新上传/授权即可）。
CACHE_PREFIX_NODE_FILE_DOWNLOAD_AUTH = "node_file_download_auth:"
CACHE_TTL_NODE_FILE_DOWNLOAD_AUTH = 3600

# 安装
CACHE_KEY_INSTALL_ATTEMPTS = "install_attempts"
CACHE_KEY_INSTALL_SESSION_TOKEN = "install_session_token"
# 安装向导一次性会话 token 的 TTL（秒）：覆盖一次完整向导流程的时长。
CACHE_TTL_INSTALL_TOKEN = 1800

# 启动期系统状态同步单实例锁：多进程同时启动（daphne 主进程 + reload
# worker + 独立 worker/scheduler 容器）时保证只有一个进程执行同步，其余
# 跳过。丢失/过期只会导致一次重复同步（内容幂等），无正确性影响。
CACHE_KEY_SYSTEM_SYNC_LOCK = "system_sync_lock"
CACHE_TTL_SYSTEM_SYNC_LOCK = 300

# 集群命令分发
CACHE_PREFIX_PENDING_RESULT = "sm:pending_result:"
CACHE_PREFIX_COMMAND_STREAM = "sm:command_stream:"
CACHE_PREFIX_DISPATCH_ABORT = "sm:dispatch_abort:"
CACHE_PREFIX_GROUP_TASK_RUN_LOCK = "sm:group_task:run_lock:"

# 集群命令任务级输出聚合（P1-7 补写入方）：``command_result_{task_uuid}``，
# owner=apps.group.commandExecution（dispatcher.write_task_command_result_cache，
# 任务终态 _finalize 一次性写入）；读取方=apps/plugin BasePlugin.get_command_result
# （plugin_api 的 command.output 面已做权限+组范围校验）。权威数据源是各节点
# 结果文件（group_command_result_save_dir/{result_uuid}），此键只是聚合视图：
# TTL 1h，丢失容忍——插件面读不到输出时权威文件仍可经集群命令 API 按节点读取。
CACHE_PREFIX_COMMAND_RESULT = "command_result_"
CACHE_TTL_COMMAND_RESULT = 3600

# 以下三族为审计缺口键的注册登记（P2-2），字面量散布于生产代码中，此处声明
# owner / TTL / 丢失容忍口径：
#
# ``node_{uuid}_usage_last_update_time``（owner=node_manager 遥测写节流，
# telemetry.py:_write_usage_if_due）：cache.add 打点的落库节流标记，
# TTL=data_save_interval 分钟。丢失容忍——下次上报重新打点，只影响一次
# 聚合窗口边界。
# ``sm:command_handle:{handle_id}``（owner=apps/plugin CommandPortAdapter，
# HANDLE_TTL_SECONDS=3600）：dev 工具异步回执的 pending 结果缓存，节点
# 侧写入、插件/Agent 工具读取。丢失容忍——handle 过期后查询返回失败
# （fail-closed），无状态残留。
# ``node_{uuid}_process_list``（owner=node_manager 节点控制 process，TTL 5s）
# 与 ``node_{uuid}_get_process_list_activity``（TTL 10s）：进程列表快照
# 与拉取活动标记。丢失容忍——前端重新发起拉取即可，无正确性影响。

# 二次验证信任窗：某用户通过一次 step-up 验证后的免重复验证窗口。
# 值是窗口到期的绝对时间戳。丢失会让用户被要求重新验证（失败关闭），
# 属安全侧降级，不构成越权。
CACHE_PREFIX_TWO_FACTOR_TRUST = "sm:2fa:trust:"


# TDengine 子表
TD_SUBTABLE_NODE_USAGE = "d_node_usage"
TD_SUBTABLE_NODE_CPU_CORE = "d_node_cpu_core"
TD_SUBTABLE_NODE_NETWORK = "d_node_network"
TD_SUBTABLE_NODE_ACCELERATOR = "d_node_accelerator"
TD_SUBTABLE_NODE_ACCELERATOR_PROCESS = "d_node_accelerator_process"
TD_SUBTABLE_NODE_DISK_HEALTH = "d_node_disk_health"
TD_SUBTABLE_PLUGIN_METRIC = "d_plugin_metric"

# TDengine 降级状态键：值为 True 表示已配置但不可用，遥测降级写主库。
# owner=apps.tdengine（degradation 状态机）；丢失容忍——键过期后由下一次
# 写入失败重新标记降级、探测成功重新标记 ok，不会长期停留在错误状态。
CACHE_KEY_TDENGINE_DEGRADED = "tdengine_degraded"

# S3 存储降级状态键：值为 True 表示已配置但不可用，对象读写降级到本地
# 文件系统。owner=apps.s3_storage（state 状态机）；丢失容忍同上。
CACHE_KEY_S3_DEGRADED = "s3_degraded"

# S3 bucket CORS 配置就绪标记：避免每次预签名 PUT 都重推 CORS 规则。
# owner=util.s3Utils.ensure_bucket_cors；丢失只会导致多推一次 CORS 配置
# （幂等），无正确性影响。
CACHE_KEY_S3_BUCKET_CORS_READY = "s3_bucket_cors_ready:"

# SFTPGo 数据集 SFTP 上传的短期凭据与运行态。
# credential 以临时用户名为键，值含密码 HMAC（不存明文）与版本前缀；
# prefix 索引支持刷新/提交后按版本前缀吊销；auth_rate 是 Hook 入口限流；
# sftpgo 状态供插件状态接口读取。全部丢失容忍：凭据重新签发、状态重算。
CACHE_PREFIX_SFTP_CREDENTIAL = "sm:sftp:credential:v1:"
CACHE_PREFIX_SFTP_PREFIX_INDEX = "sm:sftp:prefix:v1:"
CACHE_PREFIX_SFTP_AUTH_RATE = "sm:sftp:auth_rate:v1:"
CACHE_PREFIX_SFTPGO_STATUS = "sm:sftpgo:status:v1"
CACHE_TTL_SFTP_CREDENTIAL = 1800
CACHE_TTL_SFTP_AUTH_RATE = 60
CACHE_TTL_SFTPGO_STATUS = 60

# 数据集 Git Smart HTTP 推送（owner=apps.plugin.core.git_push_gateway）。
# token -> grant_id 只存 Token 的 SHA-256；grant 绑定插件/最终用户/对象 key；
# active 支持同一 actor+scope 刷新时吊销旧 Token；receipt 是确认上传的唯一
# 权威回执；progress 供前端轮询；lock 保证同一仓库同时只有一个 push；
# session 是推送心跳，进程崩溃后过期即可接管陈旧锁。
# 全部为可恢复的短时状态：Token 可重签、回执可重推、进度可重算、锁可过期。
CACHE_PREFIX_GIT_PUSH_TOKEN = "sm:gitpush:token:v1:"
CACHE_PREFIX_GIT_PUSH_GRANT = "sm:gitpush:grant:v1:"
CACHE_PREFIX_GIT_PUSH_ACTIVE = "sm:gitpush:active:v1:"
CACHE_PREFIX_GIT_PUSH_RECEIPT = "sm:gitpush:receipt:v1:"
CACHE_PREFIX_GIT_PUSH_PROGRESS = "sm:gitpush:progress:v1:"
CACHE_PREFIX_GIT_PUSH_LOCK = "sm:gitpush:lock:v1:"
CACHE_PREFIX_GIT_PUSH_SESSION = "sm:gitpush:session:v1:"
CACHE_TTL_GIT_PUSH_GRANT = 15 * 60
CACHE_TTL_GIT_PUSH_RECEIPT = 24 * 60 * 60
CACHE_TTL_GIT_PUSH_PROGRESS = 60 * 60
CACHE_TTL_GIT_PUSH_LOCK = 2 * 60 * 60
CACHE_TTL_GIT_PUSH_SESSION = 2 * 60

# 外部 API 凭据（MCP/CLI 通道，owner=apps.core.api_key）。
# cred 快照以 key 摘要哈希为键（认证时尚无 client_id）；命中后必须复核
# DB 行 is_active/expires/version，因此吊销在缓存窗内实时失效。limit=core.api_key
# services.keys；TTL 60s，丢失容忍（回源 DB 一次读）。
CACHE_PREFIX_APIKEY_CRED = "mcp:cred:"
CACHE_TTL_APIKEY_CRED = 60
# 限流速率固定窗口计数 mcp:rate:{client_id}:{bucket}；丢失容忍（fail-open，
# 告警日志可见），TTL=窗口+5s 由 services.keys 计算。
CACHE_PREFIX_APIKEY_RATE = "mcp:rate:"
# 并发计数 mcp:cc:{client_id}（TTL 600s 兜底防执行泄漏）；丢失等价于
# "当前并发 0"，最多放宽一波 max_concurrent，无无限放大。
CACHE_PREFIX_APIKEY_CONCURRENT = "mcp:cc:"
# token 凭据可用状态复核缓存 mcp:token_state:{client_id}（TTL 10s）：
# 吊销/收紧后 ≤10s 内存量 MCP token 全部失效；丢失 → 直接读 DB（fail-safe）。
CACHE_PREFIX_APIKEY_TOKEN_STATE = "mcp:token_state:"
# Step-up authorization_code 一次性 nonce mcp:code:{client_id}:{nonce}
# （TTL 60s，Lua 原子消费）。丢失等价于 code 无效（失败关闭）。
CACHE_PREFIX_APIKEY_STEPUP_CODE = "mcp:code:"
# Step-up consent 浏览器票据（ticketUtils 前缀 auth_ticket:mcp_stepup:{ticket}，
# TTL 600s）：绑定 client_id/subject/scope/redirect_uri/challenge，一次性
# 消费。丢失等价于该 consent 会话作废（用户重开授权页）。
# step-up jti 黑名单 mcp_token_blacklist:{jti}（TTL 900s）：凭据仍有效但
# 需要杀掉存量 step-up token 的场景；丢失容忍度低——仅显式吊销路径使用。

# MCP 工具目录投影缓存 mcp:tool_catalog:{epoch}:{subject}:{level}
# （owner=apps.mcp services/catalog；键内嵌**运行时指纹**：插件启停/权限集
# 变更会让 reads 重新计算，300s 窗口内最坏一次陈旧）。TTL 300s，丢失容忍
# ——回源一次 available_tools 重算，无正确性影响（防枚举过滤在重算时同步
# 生效）。``{epoch}`` 代次：全量失效经 SCAN 前缀清理；SCAN 客户端不可用
# （恰逢故障时刻）时**递增 epoch 换键空间**使旧代自然过期（300s），而非
# cache.clear() 惊扰共享默认缓存中的其它租户键。
CACHE_PREFIX_MCP_TOOLCATALOG = "mcp:tool_catalog:"
CACHE_TTL_MCP_TOOLCATALOG = 300
# epoch 代次键（无 TTL 长存；丢失回 0 = 旧代键 300s 内自然过期，无正确性影响）。
CACHE_KEY_MCP_CATALOG_EPOCH = "mcp:tool_catalog_epoch"

# 资源作用域授权（owner=apps.core.authz.resource）：
# epoch 键变更即全量换代；grants/decision 短 TTL 缓存丢失直接回源 DB 重算。
CACHE_KEY_RESOURCE_AUTHZ_EPOCH = "sm:resource_authz:epoch"
CACHE_PREFIX_RESOURCE_AUTHZ_GRANTS = "sm:resource_authz:grants:"
CACHE_TTL_RESOURCE_AUTHZ_GRANTS = 60
CACHE_PREFIX_RESOURCE_AUTHZ_DECISION = "sm:resource_authz:decision:"
CACHE_TTL_RESOURCE_AUTHZ_DECISION = 60

# 登录/改密/SSH 密码传输后量子 KEM 密钥（owner=apps.core.crypto.password_kem）：
# - CACHE_KEY_PWD_KEM_ACTIVE: 当前活跃公钥 key_id（TTL=300s，丢失自动轮换生成新密钥）
# - CACHE_PREFIX_PWD_KEM_KEY: 加密后的 64B ML-KEM-1024 seed 与公钥载荷（TTL=600s 双窗口宽限，
#   使轮换临界窗口内在途请求仍可解密；丢失容忍——客户端重新拉取 /api/auth/public-key 即可）
CACHE_KEY_PWD_KEM_ACTIVE = "auth:pwd_kem:active"
CACHE_PREFIX_PWD_KEM_KEY = "auth:pwd_kem:key:"
CACHE_TTL_PWD_KEM_ACTIVE = 300
CACHE_TTL_PWD_KEM_KEY = 600

# Guard 审批与操作确认（owner=apps.core.guard）。
# 催办限流可丢（最多多发一次催办）；离线票据绑定 (guard_id, recipient, revision)，
# 丢失时用户可在消息中心重新申请。
CACHE_PREFIX_GUARD_NUDGE = "guard:nudge:"
CACHE_PREFIX_GUARD_OFFLINE_TICKET = "guard:offline_ticket:"
CACHE_PREFIX_GUARD_IM_CALLBACK_NONCE = "guard:im_callback_nonce:"
CACHE_PREFIX_GUARD_BACKEND_HEALTH = "guard:backend_health:"
CACHE_TTL_GUARD_BACKEND_HEALTH = 900
# 后台批次扫描游标：丢失只会让下一轮从起点重新覆盖，不影响业务事实。
CACHE_PREFIX_GUARD_SWEEP_CURSOR = "guard:sweep_cursor:"
CACHE_TTL_GUARD_SWEEP_CURSOR = 86400

# 集群定时任务负责人巡检游标（owner=apps.group.group_task）。
# 游标丢失只会让下一轮从首行重新巡检，暂停/恢复结论幂等。
CACHE_PREFIX_GROUP_TASK_OWNER_SWEEP = "group_task:owner_sweep:"
CACHE_TTL_GROUP_TASK_OWNER_SWEEP = 86400

# MCP 待审批调用的恢复上下文（owner=apps.mcp）。
# 团队审批可能持续数小时；TTL 对齐 worker scoped 结果上限（24h）。过期后
# 客户端重试会产生新的 request_id 与审批单，不丢业务事实。
CACHE_PREFIX_MCP_GUARD_PENDING = "mcp:guard_pending:"
CACHE_TTL_MCP_GUARD_PENDING = 24 * 60 * 60

# gRPC Gateway 与节点 PKI/mTLS（owner=node_gateway / node_manager.pki）。
# - CACHE_PREFIX_GATEWAY_INSTANCE: 网关实例注册心跳（TTL 60s，丢失容忍——实例心跳自动续登）
# - CACHE_PREFIX_NODE_ROUTE: node_uuid → gateway_id 路由映射（TTL 120s，丢失容忍——节点重连/心跳重绑）
# - CACHE_KEY_PKI_CRL: 吊销证书序列号 ZSet（score=证书过期时间戳，member=serial_hex；无 TTL，
#   随 ZREMRANGEBYSCORE 清理过期成员；丢失由启动 sync 从 DB 回填）
# - CACHE_CHANNEL_PKI_CRL_NOTIFY: 证书吊销 Pub/Sub 通知频道（即发即弃，丢失由网关周期全量校准 CRL 兜底）
# - CACHE_KEY_PKI_ACTIVE_CA_PEM: 当前活跃节点 CA 公钥 PEM（供 Go 网关与节点获取；丢失由启动 sync 从 DB 恢复）
# - CACHE_STREAM_GATEWAY_EVENTS: 网关事件 Redis Stream（有界 MAXLEN，丢失后节点重新握手同步全量态）
# - CACHE_STREAM_TELEMETRY_FALLBACK: 网关遥测降级缓冲 Stream（丢失只影响瞬时缓冲，下批遥测重写）
# - CACHE_PREFIX_WS_BROWSER_TICKET: 浏览器终端/实时流短期一次性 WS 票据（TTL 30s，丢失需浏览器重签）
# - CACHE_PREFIX_NODE_ALARM_RULE: 节点告警规则快照缓存（TTL 300s，丢失容忍——回源 DB 重建）
# - CACHE_PREFIX_NODE_ENROLL_RATE: 节点证书注册匿名限流计数（TTL 60s，丢失容忍——窗口重计）
# - CACHE_PREFIX_PROTO_SIGNING_NONCE: Protobuf 信封防重放 nonce（TTL 330s，丢失容忍——时间戳窗口兜底）
CACHE_PREFIX_GATEWAY_INSTANCE = "sm:gw:instance:"
CACHE_TTL_GATEWAY_INSTANCE = 60
CACHE_PREFIX_NODE_ROUTE = "sm:gw:route:"
CACHE_TTL_NODE_ROUTE = 120
CACHE_KEY_PKI_CRL = "sm:pki:crl"
CACHE_CHANNEL_PKI_CRL_NOTIFY = "sm:pki:crl:notify"
CACHE_KEY_PKI_ACTIVE_CA_PEM = "sm:pki:active_ca_pem"
CACHE_STREAM_GATEWAY_EVENTS = "sm:gateway:events"
CACHE_STREAM_GATEWAY_FAILED = "sm:gateway:events:failed"
CACHE_STREAM_TELEMETRY_FALLBACK = "sm:gateway:telemetry_fallback"
CACHE_PREFIX_WS_BROWSER_TICKET = "sm:gw:ws_ticket:"
CACHE_TTL_WS_BROWSER_TICKET = 30
CACHE_PREFIX_NODE_ALARM_RULE = "sm:node:alarm_rule:"
CACHE_TTL_NODE_ALARM_RULE = 300
CACHE_PREFIX_INIT_CONFIG = "sm:gw:init_config:"
CACHE_TTL_INIT_CONFIG = 86400
CACHE_PREFIX_CONFIG_STALE = "sm:gw:config_stale:"
CACHE_TTL_CONFIG_STALE = 300
CACHE_PREFIX_NODE_ENROLL_RATE = "sm:pki:enroll_rate:"
CACHE_TTL_NODE_ENROLL_RATE = 60
CACHE_PREFIX_PROTO_SIGNING_NONCE = "sm:proto:nonce:"
CACHE_TTL_PROTO_SIGNING_NONCE = 330

# 插件注册式服务网关（owner=apps.plugin.services.gateway / Go serviceproxy）。
# - CACHE_PREFIX_GW_SVC_INTENT: 浏览器首次访问受保护入口的短期跳转意图（TTL 120s，丢失容忍——浏览器重新发起访问）
# - CACHE_PREFIX_GW_SVC_TICKET: 面板签发的一次性 POST 兑换票据（TTL 30s，丢失容忍——浏览器重新申请票据）
# - CACHE_PREFIX_GW_SVC_SESSION: Go 网关主机级受限会话状态（最长 TTL 900s，丢失容忍——触发重新授权跳转）
# - CACHE_PREFIX_GW_SVC_ACK: 网关副本当前启动实例已应用修订水位（TTL 15s，丢失容忍——网关 5s 周期重报并重新同步）
# - CACHE_PREFIX_GW_SVC_BOOT: 网关副本单调启动会话登记（TTL 60s，防止旧进程延迟 ack 覆盖新启动实例）
# - CACHE_CHANNEL_GW_SVC_NOTIFY: 修订发布 Pub/Sub 唤醒频道（即发即弃，丢失由网关 5s 周期轮询兜底）
# - CACHE_PREFIX_GW_SVC_AUTH_RATE: 网关内部同步与票据端点固定窗口限流（TTL 60s，丢失容忍——窗口重计）
CACHE_PREFIX_GW_SVC_INTENT = "sm:gw:svc:intent:"
CACHE_TTL_GW_SVC_INTENT = 120
CACHE_PREFIX_GW_SVC_TICKET = "sm:gw:svc:ticket:"
CACHE_TTL_GW_SVC_TICKET = 30
CACHE_PREFIX_GW_SVC_SESSION = "sm:gw:svc:session:"
CACHE_TTL_GW_SVC_SESSION = 900
CACHE_PREFIX_GW_SVC_ACK = "sm:gw:svc:ack:"
CACHE_TTL_GW_SVC_ACK = 15
CACHE_PREFIX_GW_SVC_BOOT = "sm:gw:svc:boot:"
CACHE_TTL_GW_SVC_BOOT = 60
CACHE_CHANNEL_GW_SVC_NOTIFY = "sm:gw:svc:notify"
CACHE_PREFIX_GW_SVC_AUTH_RATE = "sm:gw:svc:rate:"
CACHE_TTL_GW_SVC_AUTH_RATE = 60


# 训练派发物理 GPU 索引的受控节点采集。
CACHE_PREFIX_NODE_GPU_INDEX_RESULT = "sm:node:gpu_index:result:"
CACHE_PREFIX_NODE_GPU_INDEX_PENDING = "sm:node:gpu_index:pending:"
CACHE_PREFIX_NODE_GPU_INDEX_SLOT = "sm:node:gpu_index:slot:"
CACHE_TTL_NODE_GPU_INDEX_RESULT = 60
CACHE_TTL_NODE_GPU_INDEX_PENDING = 60
CACHE_TTL_NODE_GPU_INDEX_SLOT = 60

# 通用业务日志多后端存储（owner=core.business_logs）
CACHE_STREAM_BUSINESS_LOGS = "sm:gateway:logs:v1"
CACHE_STREAM_BUSINESS_LOGS_DLQ = "sm:gateway:logs:v1:dlq"
CACHE_GROUP_BUSINESS_LOGS = "log-writers-v1"
CACHE_KEY_BUSINESS_LOGS_ROUTING = "sm:business_logs:routing:v1"
CACHE_TTL_BUSINESS_LOGS_ROUTING = 30
CACHE_PREFIX_BUSINESS_LOGS_PROBE = "sm:business_logs:probe:"
CACHE_TTL_BUSINESS_LOGS_PROBE = 300
CACHE_PREFIX_BUSINESS_LOGS_SEARCH = "sm:business_logs:search:"
CACHE_TTL_BUSINESS_LOGS_SEARCH = 600
CACHE_KEY_BUSINESS_LOGS_DELETION_REV = "sm:business_logs:deletion_rev:v1"
CACHE_TTL_BUSINESS_LOGS_DELETION_REV = 60
CACHE_KEY_BUSINESS_LOGS_HEALTH = "sm:business_logs:health:v1"
CACHE_TTL_BUSINESS_LOGS_HEALTH = 60
CACHE_CHANNEL_BUSINESS_LOGS_ROUTING_NOTIFY = "sm:business_logs:routing:notify"
