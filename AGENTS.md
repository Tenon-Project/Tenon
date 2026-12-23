# AGENTS.md

## 项目概述

基于 Django 5.2 的服务器集群管理系统。代码库以中文为主（注释、日志、模型字段）。支持 LoongArch64 与 X86 平台。

## 技术栈

- **后端**：Django 5.2 + Django REST Framework + Channels（WebSocket）+ Daphne（ASGI 服务器）
- **数据库**：SQLite（调试），PostgreSQL 通过 `DATABASE_URL` 环境变量配置（生产）；OceanBase MySQL 模式通过 `OCEANBASE_URL` 配置
- **时序数据库**：TDengine（节点监控遥测数据 — REST API 端口 6041）
- **缓存 / Channels**：Redis（`REDIS_URL` 环境变量，默认 `redis://localhost:6379`）
- **对象存储**：S3 存储（RustFS 为默认后端实现；集群文件分发 — 使用预签名 URL 供节点直接下载）
- **Worker / 调度器**：`src/apps/workers/` 独立任务队列与 `src/apps/scheduler/` 独立调度进程；模块在本地 manifest 声明 APScheduler cron / 间隔任务
- **SSE**：django-eventstream，用于仪表盘数据流推送
- **前端**：Vue 3 + TypeScript + Vuetify 3 SPA，位于 `web_develop/` git 子模块（独立仓库：Tenon-UI）

## 架构

```
Tenon/          # Django 项目配置（settings、urls、asgi、routing、consumers）
src/                    # 核心 Python 源码包（全仓统一通过 src.* 导入）
  apps/                 # 所有 Django 应用
    core/               # contracts、authn/authz、事件、实时总线、模块注册、工作区运行时等中性能力
    core/guard/         # 统一审批/操作确认：风险管线、预授权、回执、确认、团队审批、消息联动；业务 kind 由 owner app 在本地注册
    agent/              # AI Agent 运行时（会话、运行、审批、审计、用量）
    mcp/                # MCP 服务端（外部 Agent 经 MCP 协议调用宿主工具能力）
    auth/               # 认证（登录、通过插件 Hook 编排 2FA）
    user_manager/       # 用户 CRUD
    permission_manager/ # 权限组与权限项
    node_manager/       # 节点管理 + WebSocket 处理 + 信号
    group/
      manager/          # 节点组（集群）
      commandExecution/ # 集群命令执行
      group_task/       # 定时集群任务
      file_send/        # 集群文件分发
      playbook/         # 命令模板与 Playbook
      drift/            # 配置漂移检测
    workers/            # 独立任务队列、重试与死信处理
    scheduler/          # 独立调度器、分布式锁与任务注册
    performance/        # 请求预算、背压与性能约束
    container_image/    # 容器镜像与仓库账户管理
    install/            # 首次安装与配置向导
    dashboard/          # 总览统计
    audit/              # 审计日志
    message/            # 通知（WebSocket + 邮件）
    setting/            # 系统设置
    cluster_maintenance/ # 集群维护（维护窗口、批次与事件流）
    command_tool/       # 管理命令（install、resetAdmin、admin CLI）
    screen/             # 数据大屏 SSE
    plugin/             # 插件系统（加载、沙箱、数据网关、动态 WS 路由）
    tdengine/           # TDengine 时序数据库访问层（通用，供其他模块调用；含不可用降级主库与回迁）
    s3_storage/         # S3 存储降级层（本地文件系统后端、票据代理端点、恢复回迁）
  middleware/           # 认证、权限、API 调用计数
  util/                 # 共享工具（logger、passwords、shell safety 等）
  plugin_sdk/           # 插件 SDK
  protocol-contract/    # Panel 与 Node 共享协议契约（actions.json 与 JSON schemas）
  tests/                # 跨模块测试、公共基类（base.py）与夹具（fixtures/nodes/）
src/plugins/            # 内置插件根；captcha/oauth2/message/training 四家族组为独立 git 子模块，
                        # 2fa-totp、auth-email-code、device_patrol、duty_records、scm-gitea、site_watch、
                        # install-repair-agent、devtools/example_plugin、test_plugin（系统测试夹具）平铺；
                        # 值班记录、设备巡检等业务功能在此实现
plugins/                # 外置插件根：用户通过上传 / Git 安装的插件运行时目录（平铺、gitignore、可写）；
                        # 内置插件随源码交付于 src/plugins/，禁止经安装/卸载流程覆盖或删除，上传与 Git 安装拒绝与内置插件重名
node/                   # Tenon-Node 配套仓库（git 子模块）
web_develop/            # Vue 3 前端 SPA（git 子模块）
deploy/                 # 部署配置（nginx/、lite/）
```

节点控制形态：

- `src/apps/node_manager/control/consumer.py` 应仅作为薄 consumer，只负责连接 / 认证 / 分发 / 序列化。
- 节点控制服务归属 `src/apps/node_manager/control/`（`registry`、`session`、`terminal`、`process`、`files`、`docker`、`remote_desktop`、`performance`、`overview`）。
- Node 上行连接和多通道 action 的实现归属 `src/apps/node_manager/node_client/`，不得回流到 consumer 或 API 视图中。
- 所有 server→node 派发必须经过 `src/apps/core/realtime/NodeCommandBus`；业务服务不得直接调用 `channel_layer.group_send`。

Tenon-Node 配套仓库：

- Node 客户端仓库位于 `node` 目录中。
- Panel 端 `src/apps/node_manager/node_client/*` 与 Node 端 `node_agent/protocol/*` 必须保持 action 名称、payload schema、关键签名策略同步。
- 修改 WebSocket 协议 action 时，需同时更新两个仓库的 action 注册表，并添加 Panel/Node 注册表对比测试。
- 协议修改的收尾检查为：`python3 scripts/check_action_registry_parity.py --node-repo ./node --contract src/protocol-contract/actions.json --json`。

### 约束

- 契约阶段之后不得保留旧的兼容性包装层。
- 保持敏捷局部性：优先使用模块本地的声明式装饰器 / 构建器，将类型化 spec 注册到本地注册表，再通过 `manifest.py` 导出。不要用远处中心化的手写业务注册表替换本地声明。
- 权限、URL 路由、WebSocket action、仪表盘 provider、调度任务、事件订阅应由实现它们的 app / module 拥有并声明。Core 注册表仅做聚合与校验。
- 避免用运行时反射扫描做注册，如扫描函数 / 类属性、`hasattr(func, "_action")`、或 `getattr(self, handler_name)` 分派。显式冻结注册表是允许的查找机制。
- 复杂跨层 payload 应优先使用冻结的 `dataclass` 对象。
- `getattr()`、`setattr()`、`hasattr()`、`__import__()` 并非全局禁止，但其使用必须集中且可审计。
- 严禁用动态属性访问读写项目 dataclass、协议 DTO、事件 payload、类型化配置、业务请求 / 响应对象、权限定义或模块 manifest。
- 必要的动态用法可用于 Django 元数据检查、第三方对象能力检查、插件沙箱拦截、框架适配器或不可避免的惰性导入。
- API 视图应只做 serializer / permission / service / response 工作；业务逻辑归属 service / repository 模块。
- 多表或多步数据库写入必须在 service / use-case 事务边界（`UnitOfWork` / `transaction.atomic`）内完成。API 视图与 Consumer 不应直接进行多模型写入。
- 不得在数据库事务内执行外部副作用：不发 WebSocket、不写缓存、不调 S3 存储/TDengine、不发 HTTP 请求、不发邮件、不起子进程、不 enqueue 调度任务、不安装插件。使用 `transaction.on_commit()` 或 outbox / worker 路径。
- 敏感写入必须定义幂等与并发行为：唯一约束、`select_for_update()`、乐观版本号或幂等键，按需选择。
- 每个 HTTP 请求体 / 查询参数、WebSocket payload、worker payload、插件 manifest、节点协议 payload 在到达 service 前必须经过类型化 serializer / parser / validator。未知字段默认拒绝。
- 对每个涉及多模型或带外部副作用的 create/update/delete 流程，添加回滚、幂等与验证 / 安全测试。
- 凡涉及认证、权限、API、WebSocket、插件、文件 / 路径、网络、命令、Docker、前端路由或 Node 协议的变更，安全边界测试为强制项。更新 `scripts/generate_security_matrix.py` 覆盖范围，并在 `src/tests`、`web_develop/tests/security` 或 Node 仓库 `src/tests` 下添加测试。
- 提权与 IDOR 回归是发布阻断项。务必测试普通用户、受限管理员、跨组 / 跨节点资源 id、自改角色、WebSocket action 权限 / 签名、插件作用域权限、token / 日志脱敏。
- CSRF 中间件因采用 JWT 认证而有意禁用，但仅 cookie 的状态变更请求、非法 CORS 源、非法 WebSocket 源、非法 Host 头、点击劫持 / frame 策略必须按安全矩阵测试并拒绝。
- `AppConfig.ready()` 不得启动调度任务、写 DB 状态或启动长线程。
- HTTP / WS 请求路径不得执行长耗时外部 IO、缓存轮询等待、`time.sleep()`、临时线程 / 进程创建、大文件哈希、插件安装或依赖安装。按工作负载使用 core worker 队列、有界 executor、进程池或子进程适配器。
- Redis 仅用于缓存、短时协调、队列 / 流、nonce / ticket / 待处理结果状态及最新实时值。持久化业务事实存数据库；时序数据点存 TDengine；大 blob 存 S3 存储。
- 每个 Redis key 必须在缓存 key 注册表中声明 owner、TTL、丢失容忍度与恢复策略。
- 节点命令响应应使用 request id、待处理结果存储与 WebSocket / SSE 更新；不得新增同步缓存轮询循环。
- 调度任务应 enqueue 工作或运行短时有界任务；长任务归属 worker。多个调度进程必须使用单实例锁。
- 修改遥测、节点控制、文件、插件、仪表盘 provider、调度任务或 WebSocket 流时，添加或更新性能、背压、worker 与存储边界测试。
- 前端组件不得创建原始 `WebSocket`、硬编码 `/api/` 或 `/ws/`、直接 import axios、或接收原始 `WebSocket` props。
- 前端 API 模块不得 import UI dialog / toast / Vuetify 组件。
- 前端页面不得对任务 / 节点状态使用高频固定轮询。优先使用 RealtimeClient / SSE；不可避免时必须通过共享轮询客户端，带退避、abort、可见性节流与去重。

当前实现说明：

- 审批与操作确认统一使用 `src/apps/core/guard/`：业务在本地 `manifest.py` 声明 `guard_kinds` 与 handlers，交互式接口通过 `X-Guard-Receipt` 核销回执，异步流程用 `submit` 并让任务以 `paused`/`waiting_approval` 等待 outbox 执行。旧 `src/apps/core/approval/` 已删除，历史数据迁移到 `guard_archive_legacy` 后旧表由 `core_guard.0006` 清理；禁止恢复旧审批模型或 `ctx.approval`。
- 各模块必须在本地 `manifest.py` 声明路由前缀、权限和 `urls_module`，由 `Tenon/urls.py` 通过 `urlpatterns_from_manifests()` 聚合。禁止在全局手写业务路由。全局静态入口保留安装、帮助、SSE、OpenAPI 与内部工作区控制面。
- 静态 WebSocket 路由位于 `Tenon/routing.py`；插件 WebSocket 由 `src/apps/plugin/core/dynamic_ws_router.py` 动态提供，路径为 `/api/plugins/{plugin_id}/ws/{path}`。
- WebSocket consumer 基类位于 `Tenon/consumers/AsyncConsumer.py`，通过类属性 `actions`（`MappingProxyType`）显式映射并分派 action。
- 当前 Panel 端节点 consumer 位于 `src/apps/node_manager/node_client/consumer.py`，节点控制 consumer 位于 `src/apps/node_manager/control/consumer.py`。
- 启动前外部环境检查（preflight）位于 `src/apps/core/preflight.py`：panel（docker-entrypoint 在迁移前）/dev runserver（manage.py 迁移子进程前）/worker/scheduler（`handle()` 顶部）三入口 fail-fast，`database`/`redis` 恒必需，`tdengine`/`s3` 默认仅告警；`SKIP_ENVIRONMENT_CHECK=1` 整体跳过，`TENON_PREFLIGHT_REQUIRED_CHECKS` 调整必需集合。手工执行：`python manage.py check_environment`。
- 禁止新增覆盖 `runserver` 的管理命令。开发启动由 `manage.py` 执行前置检查和同步，ASGI 引导位于 `Tenon/asgi.py`。
- TDengine 降级时写主库，由 `tdengine.recovery_migrate` 每 60 秒尝试按原时间戳回迁，并删除已回迁的行。集群文件使用 S3 预签名 URL，S3 降级时改用本地对象存储和 Panel 限时票据（`/api/s3/storage/object/<ticket>`），STS 直连不可用。恢复后由 `s3.recovery_migrate` 回迁。降级状态存 Redis（`tdengine_degraded`、`s3_degraded`，TTL 300 秒），降级和恢复经域事件通知超管。
- 日志由 `src/util/logger.py` 统一配置 Loguru，标准库日志经 `InterceptHandler` 汇入。使用 `LOG_LEVEL` 控制等级，进程启动时清理过期日志。
- Django settings 位于 `Tenon` — `DJANGO_SETTINGS_MODULE=Tenon.settings`。
- 通用 Runtime 控制面位于 `src/apps/core/runtime_control/`，只负责 Host / Pool / Placement / Lease、注册、心跳、恢复与网关票据等中性能力；Workspace 领域适配器、Runtime Agent、网关和 IDE/Git 数据面全部归属对应插件并以独立进程运行，Django 不代理 IDE、终端、Git 或文件数据。
- `src/apps/auth/services/two_factor.py` 是 auth app 接入 `src/apps/core/two_factor/registry.py` 的唯一入口，负责登录、绑定、解绑和验证，兼容 `/api/auth/otp/*`。`2fa-totp` 提供 TOTP 适配器并持有 `UserTotpBinding`。内置认证适配器由安装流程与 `src/apps/plugin/core/bootstrap.py` 启用，禁止恢复 `2fa-core`、`captcha-core`、`oauth2-core` 插件。

## 命令

```bash
# 初始化（首次运行或模型变更后）
python3 manage.py makemigrations
python3 manage.py migrate

# 首次安装：Web 向导（访问 /install）或无头 CLI
python3 manage.py install --config install.json   # 无头安装（JSON 导入/交互式）
# 升级期同步（新权限码、内置认证适配器、模板、默认账户）由启动自动执行，
# 也可通过 admin CLI 手动触发：python3 manage.py admin permissions sync

# 重置管理员密码
python3 manage.py resetAdmin

# 启动前外部环境检查（数据库/Redis/TDengine/对象存储）；必需依赖失败退出码非 0
python3 manage.py check_environment
SKIP_ENVIRONMENT_CHECK=1 python3 manage.py check_environment   # 跳过

# 开发服务器（每次启动前自动执行 check_environment + makemigrations + migrate + 系统状态同步（均 fail-fast）；首装走 /install 向导）
python3 manage.py runserver 0.0.0.0:8000

# 独立 worker 和调度器
python3 manage.py run_worker
python3 manage.py run_scheduler

# 前端开发服务器
cd web_develop && npm i && npm run dev
```

### Docker（生产）

```bash
# x86_64 / arm64 通用全量编排（arm64 通过 env 覆盖应用镜像与 Dockerfile）
docker compose -f docker-compose.yml up -d

# LoongArch
docker compose -f docker-compose.loongarch.yml up -d

# 最小部署（lite）：单板 / 低配服务器精简编排
docker compose --env-file .env.lite -f docker-compose.lite.yml up -d
```

Docker Compose 部署 PostgreSQL、Redis、RustFS、TDengine、Django、独立 worker / scheduler 和前端反向代理。测试容器使用 `docker-compose.test.yml` 的 `test` profile。

### 常用验证

```bash
# Django 基础与后端测试；显式环境避免 AppConfig.ready() 访问数据库影响收集
DJANGO_SETTINGS_MODULE=Tenon.settings DEBUG=True SKIP_READY_DB_ACCESS=1 python3 manage.py check
DJANGO_SETTINGS_MODULE=Tenon.settings DEBUG=True SKIP_READY_DB_ACCESS=1 python3 -m pytest src/tests/security

# 前端类型、单元与浏览器 E2E
cd web_develop && npm run type-check && npm run test:run && npm run test:e2e

# 涉及插件、SDK、Node 或协议时的发布边界检查
python3 scripts/check_plugin_boundaries.py --repository-root . --companion-root ./node
python3 scripts/check_architecture.py plugin-boundary --companion-root ./node
python3 scripts/check_plugin_sandbox.py   # 沙箱静态扫描；同一 gate 由 .github/workflows/release.yml（Python 3.11）在发布前执行 pytest
python3 scripts/check_action_registry_parity.py --node-repo ./node --contract src/protocol-contract/actions.json --json
```

## 关键约定

- `manage.py runserver` 与 `scripts/docker-entrypoint.sh` 在启动前执行前置检查、迁移与 `src.apps.install.services.system_sync.sync_system_state`。Daphne 直启时由 ASGI 引导完成同步、插件加载和内嵌 worker 启动。Web 向导与 `manage.py install` 共用 `src/apps/install/api/initializer.py`，由该入口建立管理员、站点设置和安装标记。
- **认证**：使用 JWT（HS256），通过 `Authorization: Bearer <token>` 头传递，禁用 session 认证。见 `src/util/jwtUtils.py` 与 `src/middleware/AuthMiddleware.py`。access token 有效期为 2 小时，refresh token 为 7 天。登出时将 JTI 加入 Redis 黑名单。
- **WebSocket 认证**：JWT token 以查询参数 `?token=<access_token>` 传递。见 `src/middleware/JWTWebSocketMiddleware.py`。
- **DRF**：API 端点使用 Django REST Framework。默认认证类为 `JWTAuthentication`。见 `settings.py` 的 REST_FRAMEWORK 配置。
- **节点认证**：使用带时间戳的 HMAC-SHA256 签名获取 JWT（容忍 5 分钟漂移）。`node_token` 从不传输。节点 JWT 包含 `is_node` 和 `node_uuid`，添加节点和重置节点凭证的接口不得返回 `server_token`。
- **WebSocket 消息签名**：双向关键 action（命令、文件操作、终端、任务管理）使用带时间戳和 nonce 的 HMAC-SHA256 签名，校验失败时以 3001 断开连接。见 `src/util/signUtil.py`（Server）与 `utils/signUtil.py`（Node）。
- 文件上传采用分块上传 + 合并模式（见插件实现、node_manager、file_send）。
- 节点遥测入站时校验结构、类型与数值范围。安全敏感设置需 OTP，配置 API 禁止修改 `base.server_token`。

## 数据库

- 调试模式（`DEBUG=True`）：SQLite，路径 `data/db.sqlite3`（settings 的 `SQLITE_DB_PATH` 单一来源）
- 生产：PostgreSQL，通过 `DATABASE_URL` 环境变量配置
- **时序数据**：TDengine，通过 REST API（端口 6041）— 存储节点监控遥测（CPU、内存、磁盘 IO、网络、loadavg）。数据保留由 `KEEP 180d`（自动过期）控制。TDengine 侧无 ORM 模型，读写使用 `src.apps.tdengine.query.TDengineQuery`；TDengine 未配置或不可用时，6 族遥测降级写入主库 `src.apps.tdengine.models` 的降级表（恢复后自动回迁）。
- 迁移文件必须随源码入库：`src/apps/*/migrations/` 与插件 `plugin_migrations/` 下的迁移不再被 gitignore，发布包（`git archive` / 干净检出）必须自带完整迁移链；生成迁移后需一并提交，`scripts/check_migrations_shipped.py --require-submodules`（子模块内迁移按所属仓库分别校验）与 `makemigrations --check --dry-run` 在 CI 阶段拦截漏提交与漏生成
- 禁止在容器启动时动态生成迁移：运行时 `makemigrations` 会造成多副本编号冲突、回滚不可复现，且在存在数据的库上自动生成不可靠
- 模型变更后务必运行 `python manage.py makemigrations && python manage.py migrate`

### TDengine Schema

6 个超级表，每个节点自动创建子表：
- `st_node_usage` — CPU、内存、swap、磁盘 IO、负载平均值（tags：`node_uuid`）
- `st_node_cpu_core` — 每核 CPU 使用率（tags：`node_uuid`、`core_index`）
- `st_node_network` — 每网卡网络统计（tags：`node_uuid`、`port_name`）
- `st_node_accelerator` — 加速器使用率、显存、温度、功耗（tags：`node_uuid`、`accelerator_id`）
- `st_node_accelerator_process` — 按进程加速器采样（tags：`node_uuid`、`accelerator_id`、`pid`、`process_start_time_ns`）
- `st_plugin_metric` — 插件通用高频指标（tags：`plugin_id`、`project_id`、`stream`、`entity_id`）

另有 `st_api_call_count`（API 调用计数，dashboard 落盘）。全部 6 族在 TDengine
未配置/不可用时降级写主库 `src.apps.tdengine.models`（字段镜像、行形状一致），
恢复后由 `tdengine.recovery_migrate` 按原时间戳回迁。

### 数据迁移

```bash
# TDengine 降级表（主库）→ TDengine 回迁：恢复后自动执行，也可手工触发
python manage.py migrate_fallback_to_tdengine                    # 回迁全部待迁数据
python manage.py migrate_fallback_to_tdengine --batch-size 500   # 调整每族每轮行数
python manage.py migrate_fallback_to_tdengine --dry-run          # 只统计不写入
```

## 环境变量

| 变量 | 默认值 | 用途 |
|---|---|---|
| `DEBUG` | `True` | Django 调试模式；控制数据库后端（SQLite vs Postgres） |
| `DATABASE_URL` | — | Postgres 连接串（生产必填） |
| `REDIS_URL` | `redis://localhost:6379` | Redis，用于缓存与 channels 层 |
| `S3_ENDPOINT` | 空（本地文件系统模式） | S3 存储 API 端点；留空即不启用 S3，对象固定写本地（旧名 `RUSTFS_*`/`MINIO_*` 兼容读取，将移除） |
| `S3_ACCESS_KEY` | `rustfsadmin` | S3 存储 access key（旧名 `RUSTFS_*`/`MINIO_*` 兼容读取，将移除） |
| `S3_SECRET_KEY` | `rustfsadmin` | S3 存储 secret key（旧名 `RUSTFS_*`/`MINIO_*` 兼容读取，将移除） |
| `S3_BUCKET` | `file-distribution` | 集群文件分发的 S3 bucket 名（旧名 `RUSTFS_*`/`MINIO_*` 兼容读取，将移除） |
| `S3_SECURE` | `False` | 是否对 S3 存储连接使用 HTTPS（旧名 `RUSTFS_*`/`MINIO_*` 兼容读取，将移除） |
| `S3_LOCAL_ROOT` | `data/objectstore` | S3 未配置/降级时本地文件系统存储根目录（`src/apps/s3_storage`） |
| `S3_PUBLIC_BASE` | — | Panel 对外基址；本地模式票据代理 URL 的 host 来源（缺省回退请求 Host 或 `ALLOWED_HOSTS` 首项） |
| `OCEANBASE_URL` | — | OceanBase MySQL 模式连接串 |
| `TDENGINE_URL` | 空（主库模式） | TDengine REST API 端点；留空即不启用 TDengine，遥测固定写主库降级表 |
| `TDENGINE_USER` | `root` | TDengine 用户名 |
| `TDENGINE_PASSWORD` | `taosdata` | TDengine 密码 |
| `TDENGINE_DB` | `tenon` | TDengine 数据库名 |
| `DJANGO_SETTINGS_MODULE` | `Tenon.settings` | Django settings 模块 |
| `SKIP_ENVIRONMENT_CHECK` | — | 设置即跳过启动前外部环境检查（panel/worker/scheduler 三进程均生效） |
| `TENON_PREFLIGHT_REQUIRED_CHECKS` | `database,redis` | 启动前检查参与阻断判定的依赖集合；`database`/`redis` 恒必需，可加 `tdengine`/`s3` 使其失败时拒绝启动 |
| `LOG_LEVEL` | `INFO` | 日志等级（console 与文件 sink 同口径，含 stdlib 侧）；默认 DEBUG 不落盘不入控制台，排障设 `LOG_LEVEL=DEBUG` |
| `TENON_OUTBOUND_EXEMPT_IPS` | 空 | 插件沙箱出口策略（`apps/plugin/core/network_policy.py`）的豁免 IP/CIDR（逗号分隔）。宿主侧出站路径（安装向导、节点控制、MCP 等经 `network_rules` 的解析）不做 IP 归属限制，本变量对其不生效；仅用于本机代理栈（Surge/Clash 类）把外部域名解析到 Fake-IP 保留段（如 `198.18.0.0/15`）时放行插件出口的场景；格式非法条目告警跳过 |
| `TENON_HOST_DEVICE_AGENT` | `0`（未启用） | 设为 `1` 时允许独立 `run_worker` 进程竞争分布式 leader 锁并启动宿主侧托管子进程 supervisor（`src/apps/core/host_process`） |
| `TENON_PIP_PROXY_INDEX_URL` | 空 | pip 中央代理受控索引入口（Go 网关 `/pip/simple/` 基址，如 `https://<面板域名>/pip/simple`）；留空时 `resolve_index_url` 回落默认源组健康镜像，两者皆无则明确报错不直连公网 |
| `GATEWAY_PIP_ADDR` | 空（未启用） | Go 网关 pip 入口监听地址（如 `:8091`）；留空不启用，启用后 nginx `^~ /pip/` 转发至 `pip_gateway` 上游；配套 `GATEWAY_PIP_BASE_PATH`（默认 `/pip`）与 `GATEWAY_PIP_OBJECT_BASE_URL`（缓存对象对外只读基址，留空时命中缓存也走网关转发） |

## 验收规则

按现有权限模型覆盖系统管理员、普通用户和无对应权限的用户。

### 真实 API

直接调用真实 API，覆盖正常请求、参数缺失、类型错误、非法枚举、资源不存在、无权限、跨项目访问、越权修改、重复请求、幂等、并发、分页、搜索、筛选、排序、大数据量、空数据及本服务、上游和下游插件异常。

检查 HTTP 状态码、统一响应结构、错误码和错误信息。验证数据库最终状态、事件、审计、权限判定、重复执行的副作用，以及失败后的资源回滚或释放。

### 浏览器 E2E

必须在真实页面完成操作。禁止通过直接执行 JavaScript 或伪造状态代替用户操作。

- 完成管理员和普通用户流程，检查不同项目角色的可见性和可操作性、无权限访问和直接输入受限 URL。
- 检查列表、详情、创建、编辑、删除、表单校验、后端错误、加载和空状态。
- 检查长列表、长文本、大量日志、实时更新、刷新恢复、前进后退、重复点击和操作中断。
- 检查移动端、桌面端和深色模式。

### 故障与恢复

- 基础设施覆盖 Scheduler 和 Runner 重启、Redis 数据丢失、事件重复投递或失败、Outbox 堆积、节点离线和 GPU 消失。
- 验证容器启动、Venv 创建、pip 安装、镜像拉取、S3 上传、日志上传及 Gang 部分成员启动各环节失败后的行为。
- 业务流程覆盖运行中取消、取消超时后强制终止、结算失败后重试、数据库事务回滚、浏览器刷新和断线重连。
- 恢复后确认 GPU 分配没有泄漏，容器和进程没有残留，队列条目不会永久卡住，扣费、退费和任务均未重复。Job 状态应与 QueueEntry 和 Runner 一致，已结束任务不得显示为运行中，已取消任务不得再次派发。

## 完整性检查

计划功能完成后，必须对照模型、API、路由、页面、菜单、权限、审计及测试建立功能矩阵并检查：

- 模型有实际业务逻辑，数据库字段有读取路径，已有数据可迁移。前后端字段与枚举一致，文档符合实际行为。
- API 有真实调用方，前端路由可从菜单或页面进入。页面和按钮接通真实后端，普通用户流程可用。禁止保留临时或假数据。
- 权限实际校验，审计实际记录，配置实际生效。事件有消费者和失败处理，Hook 实际触发，周期任务已注册并验证实际执行。
- 所有状态都有进入、退出、失败和恢复路径，异常后清理资源。任务可恢复、取消和结算，Checkpoint 可展示和恢复，Artifact 可下载和清理。插件启用、禁用和重启后功能可恢复。
- 通知通过系统能力送达，Agent 工具校验权限并接通审批和执行。公共能力应复用。
- 搜索 TODO、FIXME、pass、NotImplemented、stub、mock 和临时返回值，清理未实现分支、被注释的关键逻辑、废弃代码和重复实现。
- 验证真实集成链路，再跑一次管理员与普通用户完整 E2E。发现断链或半成品时直接修复。

## 插件安全与开发边界

1. 插件原则上必须运行在沙箱模式，禁止通过关闭沙箱、宿主进程注入、直接执行宿主命令等方式绕过隔离。确有必要时，必须使用 `select` 工具说明原因、风险及替代方案，经确认后再实施。

2. 插件只能通过插件 SDK 提供的能力、`plugin_api`、Hook、事件总线和已授权的公共服务与系统交互，禁止：
   - 跨插件直接访问数据库表或 ORM
   - 直接导入其他插件内部模块
   - 绕过 SDK 访问宿主文件系统、Redis、数据库或进程
   - 调用未声明、未授权的系统接口
   - 依赖宿主内部实现细节

3. 所有插件遵循零信任原则：
   - 不信任前端参数、事件载荷、Hook 参数和其他插件返回值
   - 对调用方身份、最终用户身份、项目归属和资源权限分别校验
   - 所有对象查询必须防止 IDOR 和跨项目访问
   - 所有写操作必须校验权限、状态机、幂等键和并发版本
   - Agent 调用不得继承系统管理员权限或绕过用户权限
   - 高成本、破坏性和敏感操作必须经过审批门控

4. 权限采用最小授权：
   - 插件清单中仅声明实际使用的权限
   - plugin_api 必须限制允许调用的插件和操作范围
   - Secret 只允许按引用注入，禁止读取或返回明文
   - 日志、错误信息和审计记录必须自动脱敏
   - 临时凭证必须设置最小作用域和有效期

5. 所有跨插件调用和安全敏感操作必须记录审计，包括调用插件、最终用户、项目、资源、参数摘要、结果和失败原因。

6. E2E 测试必须覆盖：
   - 未授权插件调用 plugin_api
   - 普通用户伪造管理员身份
   - Agent 越权访问其他用户或项目
   - 修改 URL、资源 ID、事件载荷或 Hook 参数越权
   - 重放审批、事件和幂等请求
   - 插件请求超出已声明权限
   - Secret、Token 和敏感环境变量是否泄漏
   - 插件禁用、重启或异常退出后的资源清理和状态恢复

7. 插件领域代码实行目录所有权，属于某个插件或插件家族的模型、服务、Worker、调度任务、TDengine schema/字段映射、缓存键、配置项、环境变量、节点动作、前端页面、菜单、i18n、预览资源和测试，必须位于该插件自己的插件目录：内置插件位于 `src/plugins/`（分组插件在 `src/plugins/<组>/<插件 id>/`，平铺插件在 `src/plugins/<插件 id>/`），外置插件位于 `plugins/<插件 id>/`；禁止散落到 `src/apps/`、`src/util/`、`src/plugin_sdk/`、`src/tests`、`web_develop/src/`、`web_develop/tests/`、根配置或伴生仓库核心目录。内置插件随源码交付，禁止通过安装/卸载流程覆盖或删除（`delete_plugin` 有内置守卫；禁用/启用操作完全可用）；内置插件可经专用「清除数据」操作（`purge_plugin_data`，`POST api/plugins/<id>/data/purge`）清理运行数据——自动先禁用、按三开关执行、源码目录与插件行保留、结论落生命周期记录；上传与 Git 安装一律落入外置根 `plugins/`，并拒绝与内置插件重名。需要节点侧逻辑时，源码固定放在插件目录的 `node/` 子目录（内置插件为 `src/plugins/<组>/<插件 id>/node/` 或平铺 `src/plugins/<插件 id>/node/`，外置插件为 `plugins/<插件 id>/node/`），并在 `plugin.yaml` 声明 `node_bundle.path`。

   **例外（Agent 运行时）**：AI Agent 运行时不作为插件实现，其模型、服务、工具、消费者、API、前端页面与工具卡属于宿主核心，分别位于 `src/apps/agent/`、`web_develop/src/views/agent/`、`web_develop/src/components/agent/`。理由：Agent 需要调用宿主的节点控制、审批、审计、计量等能力，作为插件实现会形成反向依赖，或迫使宿主为单个插件开特权通道。旧插件 `agent-core`、`agent-ops-module`、`agent-dev-module` 已完成迁移并删除，不得恢复；工具卡映射由 `src/apps/agent/tool_card_registry.py` 声明、前端用 `import.meta.glob` 注册，禁止回到运行时编译插件组件。

   本例外 **仅限 Agent 会话/工具/审批运行时本身**，且仅此一处：其它领域不得以「需要调用宿主能力」为理由把插件实现迁入宿主——那类诉求应通过规则 8 的中性 Port / Hook / 事件总线解决。插件向 Agent 贡献工具的唯一方式是在 `plugin.yaml` 声明 `agent_tools`（由宿主加载器投影成 LLM 可见工具并在卸载时注销），禁止插件之间调用 `register_operation_module` 之类的 Agent 专用 API，也禁止宿主为某个插件增加专用工具分支。

8. 宿主与 Node 核心只能提供中性的 API、Port、Hook、事件总线、注册表和类型化 DTO。禁止为单个插件增加专用分支、插件 ID、领域前缀、任务名、缓存 key、safe flag、环境变量、路径、镜像、协议 payload 或数据表。Tenon-Node 源码仓不得提交任何具体节点插件实现；其 `plugins/` 仅是被 gitignore 的运行时目录，由 Panel 在插件启用或节点上线时通过通用同步动作填充。

9. 插件测试随实现归档。声明 `test_placement: plugin_only` 后，单元、集成、契约、安全、故障恢复、Playwright E2E、Vitest、预览 HTML/TS 与 fixture 全部放在插件目录（内置插件 `src/plugins/<组>/<插件 id>/` 或平铺 `src/plugins/<插件 id>/`，外置插件 `plugins/<插件 id>/`）；插件专属节点测试放在插件目录的 `tests/node/`（内置插件为 `src/plugins/<组>/<插件 id>/tests/node/` 或平铺 `src/plugins/<插件 id>/tests/node/`，外置插件为 `plugins/<插件 id>/tests/node/`），从主仓根目录运行 pytest。Panel 与 Node 公共测试只能验证不点名具体插件的通用框架、同步、安装、沙箱和回滚契约，禁止通过改成中性文件名、字符串拼接、编码或白名单掩盖领域引用。

10. 插件只能通过注册消费宿主能力：宿主发布通用能力，插件在 manifest/Hook/API/Port/事件/Worker 注册点声明使用；宿主不得导入插件模块、查询插件模型、读取插件缓存、识别插件事件前缀或替插件注册领域 handler。Panel 到 Node 的同步动作必须使用节点 HMAC 签名，bundle 本体必须再使用独立 Ed25519 发布密钥签名；Node 必须在下载前验证发布者、时间窗与签名，在安装和每次加载时复验原始签名归档、owner、version、size、SHA-256、归档成员与 manifest。生产环境禁止从 Django `SECRET_KEY` 派生发布私钥，安装必须原子替换，加载失败必须恢复旧目录和旧运行时。

11. 插件边界是发布阻断项。修改主仓、前端、SDK、Worker、TDengine、缓存或 Node 后，必须运行 `python3 scripts/check_plugin_boundaries.py --repository-root . --companion-root ./node` 和 `python3 scripts/check_architecture.py plugin-boundary --companion-root ./node`；检查必须拒绝 Node 仓已跟踪的任何 `plugins/<plugin-id>/` 源码。内置插件根 `src/plugins/` 的分组插件仓（captcha/oauth2/message/training）以 git 子模块挂载，边界检查覆盖 `src/plugins/` 内置根与 `plugins/` 外置根双根。发现违规必须迁回 Panel 插件或抽象为真正通用契约，不得加排除项绕过。

12. 生产节点连接必须支持并优先启用双向 TLS：Panel 校验节点客户端证书链并把证书 SHA-256 指纹绑定到节点身份，Node 校验 Panel 主机名与 CA；证书头只能接受显式可信反向代理 CIDR，并同时校验独立的反代共享密钥，禁止信任客户端直传头。节点客户端证书不得发送给第三方对象存储；预签名制品 URL 默认必须使用 HTTPS，并继续依靠短期 URL、内容哈希和 Ed25519 签名保护。仅受信私网实验环境可显式开启通用明文下载开关，禁止默认放行。

13. 插件实例可以声明多个逻辑通道，但通道必须由宿主统一管理。插件只能把 action 注册到 `control`、`telemetry`、`command` 三类系统托管通道，禁止创建 WebSocket、监听端口、占用 `terminal` 或声明自定义物理通道；宿主必须限制每插件 action 数、通道数、全局/单通道速率、并发数、payload 大小和超时，插件不得提高这些上限。

14. Node 插件必须在宿主外独立进程执行，使用隔离解释器、净化环境、最小导入白名单、受限 builtins、降权用户、资源上限和平台 OS 沙箱；生产默认要求 Linux seccomp 或 macOS sandbox 可用，否则拒绝加载。插件只能通过显式 Runtime Port 和已声明 action 访问宿主，禁止 `requirements.txt`、在线 pip、任意网络、宿主文件、任意子进程、关闭沙箱或读取宿主配置。

15. 插件崩溃不得影响节点宿主。宿主必须终止整个插件进程组、限制自动重启次数并在连续崩溃后熔断隔离；stdout/stderr 必须脱敏、截断、限流后通过通用签名日志 action 回传 Panel，禁止插件自定义日志传输通道。插件禁用、卸载、升级失败和节点重连都必须清理旧进程、动态 action 和 Runtime Port 资源。

16. 节点插件安全测试是发布阻断项，至少覆盖：未知发布者、签名篡改/过期、归档与安装文件篡改、预签名 URL 劫持、mTLS 伪造头/错证书/无证书、路径穿越/链接/压缩炸弹、网络与子进程逃逸、反射和动态代码、未声明 action、跨插件 owner、通道与速率滥用、payload/协议畸形、日志泄密/洪泛、工作进程超时/崩溃/熔断、宿主进程存活及旧版本回滚。

17. 插件帮助文档只能在 `plugin.yaml` 中通过 `docs.directory` 声明插件实例内的一个 Markdown 目录；顶层 `help` 不属于文档注册契约，禁止复用或猜测其历史语义。目录结构参考 Docsify，使用 `_sidebar.md` 管理导航，图片和附件只允许相对路径并由系统转换为受权资源 URL；禁止路径穿越、绝对资源路径、符号链接、远程图片、自定义 JavaScript、活动 HTML、自定义渲染器和插件提供的 CSS。插件文档注册后只能作为“系统文档”下的插件分组展示，插件禁用或卸载时必须同时注销。文档权限按最终用户过滤；Agent 只能检索有权文档并执行系统定义的 `navigate`、`highlight`、`focus` 动作，插件不得提供选择器、脚本或 DOM/CSS 改写。插件专属文档及其测试必须留在插件目录，公共测试仅验证通用文档注册、安全扫描和权限契约。

发现依赖关闭沙箱、直接访问宿主内部资源或绕过插件 SDK 的现有实现时，必须优先整改，不得在其上继续增加功能。

## 开发新功能前需检查

规划前检查现有架构、插件 SDK、公共服务、类似功能、权限体系和前后端实现。通知、Webhook、审批、审计、Secret、Realtime、任务调度等通用能力由宿主提供，插件不得重复实现。插件适用本文件的「插件安全与开发边界」。

如果功能范围、交互方式、技术选型、插件归属或兼容策略存在关键歧义，使用 `select` 工具集中询问我，并给出推荐方案；能从现有代码确定的内容自行判断，不要频繁中断。

最终输出一份可直接执行的规划，至少包含：

1. 功能目标、用户场景和非目标
2. 当前能力与缺口分析
3. 系统公共能力复用方案
4. 插件边界和模块归属
5. 数据模型及迁移设计
6. API、plugin_api、Hook 和事件设计
7. 前端页面、入口和交互流程
8. 权限、审批、审计和安全设计
9. 状态机、幂等、并发和异常恢复
10. 与现有功能的兼容及影响范围
11. 分阶段实施顺序和依赖关系
12. 管理员、普通用户及不同角色的 E2E 测试场景
13. 浏览器测试、直接 API 测试和故障恢复测试
14. 风险、待确认事项及验收标准

规划必须具体到模型、接口、页面和调用链，不要只给概念性建议；同时检查是否会产生只有后端、只有页面、事件无消费者或流程无法接通的半成品设计。

## UI 工程规范

### 核心原则

界面的首要目标是降低操作成本、避免错误、快速定位信息，而不是追求装饰性。

开始编码前必须先明确：

- 当前用户角色；
- 用户进入页面的目的；
- 主要任务；
- 高频操作；
- 危险操作；
- 数据量级；
- 权限限制；
- 页面状态。

### 禁止事项

- 禁止要求用户手动输入 UUID、哈希、内部主键、对象存储 Key。
- 禁止让用户记忆资源 ID。
- 禁止用自由文本代替资源选择器。
- 禁止把所有内容都放进独立卡片。
- 禁止无意义的渐变、玻璃拟态、巨大标题和大面积留白。
- 禁止隐藏高频操作只保留图标。
- 禁止仅实现正常状态。
- 禁止为了视觉对称改变信息优先级。
- 禁止在表格每一行堆放大量同等权重按钮。

内部标识必须通过搜索选择器、名称选择器、级联选择器或上下文自动推导获得。

### 页面状态

每个异步页面必须设计：

- 初始加载；
- 局部加载；
- 空数据；
- 搜索无结果；
- 请求失败；
- 权限不足；
- 部分数据不可用；
- 操作成功；
- 操作冲突；
- 长时间任务执行中。

### 表单

- 提供合理默认值。
- 优先使用选择器、自动补全和结构化输入。
- 校验信息显示在对应字段附近。
- 明确必填项和可选项。
- 高级设置默认折叠。
- 配置项使用用户能够理解的业务名称。
- 提交失败后保留用户输入。
- 依赖字段必须联动。
- 不显示当前用户无权修改的字段。

### 表格与列表

根据实际需要提供：

- 搜索；
- 筛选；
- 排序；
- 分页或虚拟滚动；
- 列显示控制；
- 批量操作；
- 行选择；
- 状态解释；
- 空状态；
- 快速查看详情。

高频操作直接显示，低频操作放入更多菜单，危险操作必须与普通操作分离。

### 危险操作

删除、停止、回滚、覆盖、撤销审批等操作必须：

- 明确说明影响范围；
- 显示受影响对象；
- 防止重复提交；
- 提供二次确认；
- 能撤销时优先提供撤销；
- 长时间操作显示实时进度；
- 失败后提供可执行的恢复方式。

### 验证

完成后必须使用 Playwright：

- 检查桌面与移动端；
- 检查所有页面状态；
- 验证键盘操作；
- 检查文本溢出；
- 检查弹窗和下拉菜单遮挡；
- 检查表格在大量数据下的表现；
- 截图进行视觉复核；
- 修复后再次验证。

## Vuetify UI 开发规范

项目使用 Vue 3、TypeScript 和 Vuetify 3。

设计或修改 UI 时必须：
。
1. 使用 Vuetify MCP 查询组件 API，不得凭记忆编造 props、slots 或 events。
2. 优先使用现有 Vuetify 组件，不重复实现已有组件。
3. 禁止要求用户手动输入 UUID、哈希、数据库主键或内部路径。
4. 资源关联必须使用 v-autocomplete、v-select、树形选择器或搜索对话框。
5. 表单使用 v-form，并提供字段级校验和提交失败反馈。
6. 数据页面必须设计 loading、empty、error、permission denied 和 partial failure 状态。
7. 所有 UI 修改完成后，必须使用 Playwright 在真实浏览器中验证。

### Vuetify 组件选择

- 简单选择：v-select
- 远程搜索或大量数据：v-autocomplete
- 布尔配置：v-switch 或 v-checkbox
- 页面级主要操作：明确文字的 v-btn
- 行级低频操作：v-menu
- 数据展示：v-data-table-server
- 危险操作：v-dialog 二次确认
- 状态展示：v-chip
- 临时反馈：v-snackbar
- 页面加载：v-skeleton-loader 或 v-progress-linear
- 复杂配置：分组表单，不得全部堆入卡片

使用 v-data-table-server 时必须实现：

- 服务端分页；
- 服务端排序；
- 搜索与筛选；
- 加载状态；
- 空状态；
- 请求失败状态；
- 行操作；
- 批量操作需要明确选择状态。

## 其他说明

- 使用 agent 提供的文件编辑工具，优先做局部修改。
所有的前端/后端信息都需要使用i18n，至少支持zh-cn和en-us。
所有的方法/类等必须带上标准等python文档注释（使用中文），所有类型都需要带上类型注解（不允许使用Any这种宽泛的注解）。
修改完插件框架后需要及时更新插件开发手册。
所有开发完成后都需要编写单元测试（正向/反向测试都需要，而且需要验证实际数据是否符合需求），功能点还需要编写对应的端到端测试和场景流程测试
插件专属测试应全部留在各自插件目录的 `tests/`（内置插件 `src/plugins/<组>/<id>/tests/` 或平铺 `src/plugins/<id>/tests/`，外置插件 `plugins/<id>/tests/`，从主仓根目录运行 pytest），Django app 专属测试应留在各自的 `src/apps/<id>/tests/`。
除类似 setting 包的必要场景外，类（包括 dataclass）调用不允许使用 `getattr`、`setattr`、`hasattr`、`__setattr__`、`__getattr__`、`__hasattr__` 或反射调用，请使用直接属性访问。
多次复用的字符串（特别是跨文件 / 跨包）应尽量提取为常量；插件常量归属插件，app 常量归属 app。
个人AGENTS设置保存在AGENTS.local.md，每次新会话前必须读取
不允许将插件代码留在主项目中，主项目仅允许留可以复用/共享的实用工具
Web 源码使用 `@/` 别名，不新增相对路径导入风格；图标使用 Material Design Icons，不允许使用 Emoji 代替功能图标。
已有改动必须先检查并保留；未经用户明确要求，不得使用 `git reset`、`git checkout`、清理或覆盖工作区内容。
非必要禁止使用固定的宽高，应使用自适应
修改完成后应及时提交所修改的内容

### 界面布局与交互一致性

- 各模块的列表、表格和卡片使用一致的操作密度：常用操作直接展示，低频操作收进“更多”；操作区优先保留信息/详情、删除和更多入口，权限与危险操作确认仍按真实契约执行。
- 状态标签在表格单元格和卡片行内垂直居中；并列状态要明确区分可用性与最近验证结果等不同语义，避免文案相互矛盾。
- 侧拉面板沿用产品已有样式，重复使用的面板结构优先抽成共享组件、样式基类或设计令牌，避免各页面各自实现而产生风格差异。
- 避免无明确层级需要的卡片套卡片；内容分组应符合现有页面的信息层级。
- 设计与浏览器验收时检查各视口、内容长度和交互状态下的挤占、溢出、遮挡及元素重叠，尤其检查长文案、状态标签、行内操作与侧拉面板；以布局稳定后的真实页面为验收依据。

执行新任务前请先制定计划并完成开发。完成后，启动一个独立审查线程，不要直接修改代码，只负责从需求完整性、逻辑正确性、边界情况、代码质量、测试覆盖和实际运行结果六个方面验证。
请把发现的问题整理成修复清单交回主线程。主线程修复后，再让审查线程复验。持续循环，直到通过验证，或者明确说明还卡在哪里。  
不得跳过、屏蔽、删除或篡改测试用例，不得通过修改断言、伪造测试结果、降低测试覆盖范围等方式规避失败。  
不得仅凭进程退出码为 0 判定测试通过。必须完整阅读测试日志，检查失败、错误、警告、跳过项及异常输出，确认测试结果真实可靠。  
对测试中发现的错误和警告进行根因分析，修复实际问题，而非仅消除表面症状。修复后重新运行相关测试及完整测试集，检查是否引入回归问题。
不得通过过滤日志、禁用警告、忽略异常、修改测试配置或添加无意义的异常捕获来隐藏问题。确属第三方依赖或运行环境产生、无法直接修复的警告，应提供来源、影响和处理依据，不得伪装成无警告。  
不得为了让测试通过而削弱业务校验、改变预期行为或添加针对测试的特殊逻辑。测试本身存在错误时，可以修正，但必须说明依据，并保留原有验证目标。  
遵循语言生态的官方约定。Python 优先采用 PEP 257 风格的 Docstring，JavaScript 使用 JSDoc 规范。只为必要的接口契约、参数、返回值及非显而易见的实现逻辑添加注释。  
禁止在代码中堆砌防御性说明、重复描述代码行为、记录用户要求、解释修改动机或添加无实际维护价值的文字。任务说明和修复报告应放在最终回复中，而非业务代码注释中。  
最终说明实际执行的测试命令、通过与失败数量、警告和跳过情况、修复内容及遗留问题。无法执行或未验证的测试必须明确标注，不得声称全部通过。  

遵循 Shift Left 原则，每当我纠正你的错误或你主动发现问题时，不要仅仅修复当前问题，还要分析错误产生的根本原因，将纠错机制前置到工作流程中，优先通过架构设计、数据结构和类型约束消除错误，其次通过自动化测试、静态检查和前置校验拦截错误，再考虑将经验沉淀至 AGENTS.md 或 Skill，在避免过度工程化的前提下，建立能够长期生效、重复执行且可验证的防错机制，尽可能避免同类错误再次发生