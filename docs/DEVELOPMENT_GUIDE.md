# Tenon 项目开发指南

本文是给后续开发者看的实操手册。看完后你应该知道：怎么加 API、怎么加 WebSocket action、怎么加权限、怎么加前端页面、怎么写测试。

---

## 目录

1. [环境搭建](#1-环境搭建)
2. [项目架构一览](#2-项目架构一览)
3. [后端开发规范](#3-后端开发规范)
4. [前端开发规范](#4-前端开发规范)
5. [Node 端开发规范](#5-node-端开发规范)
6. [测试规范](#6-测试规范)
7. [常见场景速查](#7-常见场景速查)

---

## 1. 环境搭建

```bash
# 后端
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python manage.py makemigrations && python manage.py migrate
python manage.py runserver 0.0.0.0:8000
# 首次启动访问 /install 完成安装向导；runserver 启动时会自动执行系统状态同步

# 前端
cd web_develop && npm install && npm run dev

# Node 端（以下命令均在主仓根目录执行）
cd node
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
python main.py  # 首次运行生成 config.toml 后退出
```

---

## 2. 项目架构一览

```
Tenon/
  apps/
    core/               # 框架层（不放业务逻辑）
      contracts/         # frozen dataclass 契约
      authz/             # 鉴权服务
      events/            # 事件总线
      realtime/          # NodeCommandBus + Channels adapter
      persistence/       # UnitOfWork + Outbox + Idempotency
      validation/        # 通用校验器
      config/            # 配置 schema + registry
      modules/           # 模块 manifest registry
      audit/             # AuditPublisher + snapshot
    node_manager/        # 节点管理（示例 app）
      manifest.py        # 模块声明
      permissions.py     # 权限声明
      api/               # HTTP API views
      serializers.py     # DRF serializer
      services/          # 业务逻辑
      repositories/      # 数据访问
      control/           # 节点控制 WebSocket consumer
      node_client/       # 节点连接 WebSocket consumer
      protocol/          # 协议定义
    ...其他 app 同样结构
    workers/             # 任务队列 worker
    scheduler/           # 定时任务调度
    performance/         # 性能预算/背压
  Tenon/consumers/ # WebSocket 基类
  middleware/            # JWT 认证、RequestContext
  util/                  # 通用工具
  scripts/               # 静态检查脚本
  tests/                 # 测试目录
  src/plugins/           # 内置插件根（随源码交付、git 跟踪、只读）：captcha/ oauth2/ message/ training/ 四个分组为 git 子模块，
                         # 另有平铺单插件（2fa-totp、auth-email-code、device_patrol、duty_records、scm-gitea、site_watch、install-repair-agent）、
                         # devtools/example_plugin 开发样例、_builtin_runtime_profiles.json 受信内置插件注册表与 conftest.py 测试共享夹具
  plugins/               # 外置插件根：用户通过上传 / Git 安装的插件运行时目录（平铺、gitignore、可写）

web_develop/src/
  app/                   # 应用层（router、module registry）
  shared/                # 共享层（api、auth、realtime、upload、plugin-sdk）
  modules/               # 业务模块（每个模块有 manifest.ts）

Tenon-Node/        # 配套节点仓库，作为本仓 node/ 子模块检出
  node_agent/
    config/              # 配置 schema + loader
    protocol/            # action registry + 签名 + 解析
    transport/           # WebSocket 客户端 + dispatcher
    services/            # 业务 service
    plugins/             # 插件运行时（gitignore；Panel 按 src/plugins 内置 / plugins 外置双根同步填充）
    platform/            # 平台适配器
    security/            # 路径/命令/token 安全
    runtime/             # 背压 + 线程池
```

**依赖方向**：`core` ← `业务 app` ← `API views`。core 不 import 业务 app。

---

## 3. 后端开发规范

### 3.1 新增一个 API 端点

以"创建节点"为例，完整流程：

**Step 1：声明权限** — `apps/node_manager/permissions.py`

```python
from apps.core.contracts.modules import PermissionSpec

PERMISSIONS = (
    PermissionSpec(
        code="editNode",
        module_id="node_manager",
        label_key="permission.node.edit",
        description_key="permission.node.edit.desc",
        category_id="nodes",
        risk_level="write",
        default_roles=("admin",),
    ),
)
```

**Step 2：注册路由** — `apps/node_manager/manifest.py`

```python
MODULE_MANIFEST = ModuleManifest(
    module_id="node_manager",
    label="节点管理",
    url_prefix="api/nodes/",
    urls_module="apps.node_manager.urls",
    permissions=PERMISSIONS,
    routes=(
        RouteSpec("node-create", "create/", methods=("POST",), permission=PermissionRequirement.all("editNode")),
    ),
)
```

**Step 3：写 Serializer** — `apps/node_manager/serializers.py`

```python
class NodeCreateSerializer(serializers.Serializer):
    node_name = serializers.CharField(max_length=128, help_text="节点名称")
    node_description = serializers.CharField(max_length=1024, required=False, default="")
    node_tags = serializers.ListField(child=serializers.CharField(max_length=64), required=False, default=list)
    node_group = serializers.IntegerField(required=False, allow_null=True)
```

规则：
- 用 `serializers.Serializer`，不用 `ModelSerializer`（显式控制字段）
- 每个字段声明类型、长度、默认值
- 未知字段默认拒绝

**Step 4：写 Command/Result** — `apps/node_manager/services/node_lifecycle.py`

```python
@dataclass(frozen=True)
class CreateNodeCommand:
    name: str
    description: str
    tags: list[str]
    group_id: int | None

@dataclass(frozen=True)
class CreateNodeResult:
    node_uuid: str
    token: str
```

**Step 5：写 Service**

```python
class NodeLifecycleService:
    @staticmethod
    def create_node(cmd: CreateNodeCommand, *, creator, server_host: str) -> CreateNodeResult:
        # 1. 校验
        if NodeRepository.exists_by_name(cmd.name):
            raise ValueError("节点名已存在")

        # 2. 事务内写入
        with transaction.atomic():
            node = NodeRepository.create_node(name=cmd.name, ...)
            NodeRepository.replace_tags(node, cmd.tags)
            # ...

            # 3. 事务提交后执行副作用
            transaction.on_commit(lambda: default_audit_publisher.write_audit(...))

        return CreateNodeResult(node_uuid=str(node.uuid), token=token)
```

规则：
- 输入用 frozen `*Command`，输出用 frozen `*Result`
- 多表写入包在 `transaction.atomic()` 里
- 事务内不做 WebSocket/cache/S3存储/email/subprocess
- 副作用用 `transaction.on_commit()` 或 Outbox

**Step 6：写 API View**

```python
@api_permission(PERM_EDIT_NODE)
def add_node(req):
    serializer = NodeCreateSerializer(data=req.data)
    serializer.is_valid(raise_exception=True)
    result = NodeLifecycleService.create_node(
        CreateNodeCommand(**serializer.validated_data),
        creator=req.user,
        server_host=settings.SERVER_HOST,
    )
    return api_success(data={"node_uuid": result.node_uuid})
```

规则：
- `@api_permission()` 做权限校验
- view 只做 serializer → service → response
- 不在 view 里直接写 ORM

### 3.2 新增一个 WebSocket Action

以"终端输入"为例：

**Step 1：在协议注册表注册** — `apps/node_manager/protocol/schemas.py`

```python
TERMINAL_INPUT = "terminal:input"
```

**Step 2：在 Consumer 注册 action** — `apps/node_manager/control/consumer.py`

```python
from apps.node_manager.control import terminal

class node_control(AsyncBaseConsumer):
    actions = MappingProxyType({
        "terminal:input": terminal.terminal_input,
        # ...
    })
```

**Step 3：写 handler** — `apps/node_manager/control/terminal.py`

```python
async def terminal_input(self, data: dict):
    # 1. 解析 payload
    session_id = data.get("session_id")
    input_data = data.get("data")

    # 2. 权限检查
    if not await check_permission(self.scope["user"], "editNode"):
        return await self.send_json({"action": "terminal:input:error", "error": "无权限"})

    # 3. 通过 NodeCommandBus 下发
    await default_node_command_bus.send_channel_message(NodeChannelMessage(
        node_uuid=self.node_uuid,
        action="terminal:input",
        payload={"session_id": session_id, "data": input_data},
    ))
```

规则：
- 用 `MappingProxyType` 注册 action，不用装饰器反射
- 所有节点下发走 `NodeCommandBus`，不直接调 `channel_layer.group_send`
- 每个 action 都要校验权限

### 3.3 新增一个权限

1. 在所属 app 的 `permissions.py` 声明 `PermissionSpec`
2. 在 `manifest.py` 导出
3. 在 API view 用 `@api_permission(PERM_XXX)` 或 DRF permission class
4. 在 WebSocket handler 里检查
5. 重启开发服务器（runserver 启动同步会增量补入新权限码）或运行 `python manage.py admin permissions sync`

**不要**在命令或脚本里硬编码权限码；权限码只能来自模块 manifest 声明。

### 3.4 跨 app 通信

| 场景 | 用什么 | 不要用 |
|---|---|---|
| 获取用户权限 | `AuthorizationService` | `User.permission` 直接读 |
| 发布业务事件 | `DomainEventBus.publish()` | 直接 import 其他 app 的函数 |
| 写审计 | `AuditPublisher` | `auditTools.write_audit()` 直接调 |
| 下发节点命令 | `NodeCommandBus` | `channel_layer.group_send` |
| 推送前端消息 | `channels_adapter` | 直接操作 channel_layer |
| 定时任务 | `SchedulerRegistry` | `AppConfig.ready()` 里启动 |

### 3.5 数据校验

**HTTP 请求**：DRF serializer，未知字段拒绝

**WebSocket payload**：显式 parser → frozen dataclass

```python
def parse_terminal_input(data: dict) -> TerminalInputRequest:
    if "session_id" not in data:
        raise ValueError("缺少 session_id")
    return TerminalInputRequest(
        session_id=data["session_id"],
        input=data.get("data", ""),
    )
```

**安全校验**（路径、URL、命令、文件）：

```python
from apps.core.validation.file_rules import resolve_allowed_path
from apps.core.validation.network_rules import validate_public_endpoint
from apps.core.validation.command_rules import validate_command_argument

# 路径防逃逸
safe_path = resolve_allowed_path("/data/files", user_path)

# URL 防 SSRF
validate_public_endpoint(user_url)

# 命令防注入
validate_command_argument(user_command)
```

---

## 4. 前端开发规范

### 4.1 新增一个页面

**Step 1：创建 Vue 组件** — `web_develop/src/modules/nodes/views/NodeList.vue`

**Step 2：注册到模块 manifest** — `web_develop/src/modules/nodes/manifest.ts`

```typescript
export const nodesModule = defineModule({
  id: 'nodes',
  routes: [{
    path: '/node_manager/nodeList',
    name: 'nodeList',
    components: { default: () => import('../../views/node/NodeList.vue') },
    meta: {
      titleKey: 'routes.nodeList',
      permission: canAny('viewAllNode', 'editNode'),
      menu: { id: 'nodes.list', icon: 'mdi-server', order: 10 },
    },
  }],
  menuItems: [{ id: 'nodes.list', label: '节点列表', route: '/node_manager/nodeList', permission: 'viewAllNode', order: 10 }],
  permissions: ['viewAllNode', 'editNode'],
})
```

**Step 3：注册模块** — `web_develop/src/app/modules/registry.ts`

```typescript
import { nodesModule } from '../../modules/nodes/manifest'
registerModule(nodesModule)
```

路由和菜单自动生成，不需要手动改 `router/index.ts`。

### 4.2 调用 API

```typescript
import httpClient from '@/shared/api/http'

// GET
const { data } = await httpClient.get('/api/nodes/')

// POST
const { data } = await httpClient.post('/api/nodes/create/', { node_name: 'test' })
```

规则：
- 不在组件里写 `/api/` 硬编码路径（逐步迁到 `shared/api/endpoints.ts`）
- 不在组件里 import axios
- 错误处理在组件层，不在 httpClient 层弹 toast

### 4.3 权限判断

```typescript
import { canAny, canAll, hasPermission } from '@/shared/auth/permission'
import { useUserStore } from '@/stores/userStore'

const userStore = useUserStore()
const granted = userStore.permissions  // string[]
const isSuperUser = userStore.isSuperUser

// 判断
if (hasPermission(canAny('viewAllNode', 'editNode'), granted, isSuperUser)) {
  // 显示节点菜单
}
```

### 4.4 WebSocket

```typescript
import { useRealtimeClient } from '@/shared/realtime/client'

const client = useRealtimeClient()
await client.connect(wsUrl)

client.on('terminal:output', (data) => {
  // 处理终端输出
})

client.send('terminal:input', { session_id: '...', data: 'ls\n' })
```

规则：
- 只有 `shared/realtime/client.ts` 创建 WebSocket
- 子组件不接收裸 WebSocket prop
- 长操作用 request_id 订阅结果，不用短间隔轮询

---

## 5. Node 端开发规范

### 5.1 新增一个 Action

**Step 1：注册 action** — `node_agent/protocol/actions.py`

```python
register(ActionSpec(
    action="terminal:create_session",
    direction="panel_to_node",
    critical=True,
    safe_flag="connect_terminal",
))
```

**Step 2：写 parser** — `node_agent/protocol/parsers.py`

```python
def parse_terminal_create_session(data: dict) -> dict:
    if "cols" not in data or "rows" not in data:
        raise ValueError("缺少终端尺寸")
    return {"cols": int(data["cols"]), "rows": int(data["rows"])}
```

**Step 3：写 service** — `node_agent/services/terminal.py`

```python
class TerminalService:
    async def create_session(self, payload: dict) -> dict:
        # 业务逻辑
        pass
```

**Step 4：在 dispatcher 注册** — `node_agent/transport/action_dispatcher.py`

```python
self._actions["terminal:create_session"] = self._handle_terminal_create
```

### 5.2 安全规范

- 所有文件路径必须过 `safe_join()`
- 所有命令必须过 `is_dangerous_command()`
- token 不落日志，用 `mask_token()` 脱敏
- critical action 必须 HMAC 签名
- config.toml 权限设为 `0600`

---

## 6. 测试规范

### 6.1 测试目录结构

```
tests/
  unit/core/           # core 层单元测试
  integration/api/     # API 集成测试
  integration/transactions/  # 事务回滚测试
  integration/migrations/    # 迁移测试
  security/            # 安全测试
  contract/            # Panel↔Node 契约测试
  e2e_dual/            # 双端连调测试
```

### 6.2 写一个事务回滚测试

```python
@pytest.mark.integration
class NodeTransactionTest(TestCase):
    @pytest.mark.django_db
    def test_create_node_rolls_back_on_tag_failure(self):
        """tag 写入失败时整个创建回滚"""
        with patch("apps.node_manager.repositories.node_repository.NodeRepository.replace_tags",
                    side_effect=RuntimeError("tag write failed")):
            with self.assertRaises(RuntimeError):
                NodeLifecycleService.create_node(
                    CreateNodeCommand(name="test", ...),
                    creator=self.user, server_host="http://localhost",
                )
        self.assertFalse(Node.objects.filter(name="test").exists())
```

### 6.3 写一个安全测试

```python
@pytest.mark.security
class AuthorizationEscalationTest(TestCase):
    @pytest.mark.django_db
    def test_normal_user_cannot_call_admin_api(self):
        users, groups = create_security_fixtures()
        user = users["sec_ordinary_user"]
        perms = get_permissions(user.id)
        self.assertNotIn("all", perms)
```

### 6.4 运行测试

```bash
# 全部
python3 -m pytest tests/ -q

# 指定目录
python3 -m pytest tests/security/ -q

# 指定文件
python3 -m pytest tests/integration/transactions/test_node_transactions.py -q

# Worker handler 注册完整性测试
python3 -m pytest tests/unit/core/test_worker_handler_registration.py -v

# Node 端（node/ 子模块；命令从主仓根目录执行）
cd node
python3 -m pytest tests/ -q
```

### 6.5 Worker handler 注册完整性检查

在插件中声明 ``scheduler_job`` 时，必须同时通过 ``host_register_worker_handler``
注册对应的 worker handler，否则任务入队后会报 ``no handler for task_type`` 警告。

测试文件：`../src/tests`

- **静态检查**：扫描插件源码，确保每个 ``scheduler_job`` 声明的 ``task_type``
  都有对应的 ``host_register_worker_handler`` 注册。
- **运行时检查**：验证内置 handler（如 ``telemetry:batch_write``）已正确加载，
  且所有已注册 handler 都是可调用对象。
- **边界测试**：验证 ``WorkerRunner`` 对未知 ``task_type`` 返回 ``None`` 并记录
  warning 日志，对已知 ``task_type`` 正确调用 handler。

新增插件或修改 scheduler_job 后，务必运行上述测试确保注册完整性。

### 6.6 Plugin API 注册完整性检查

插件间通过 ``call_plugin_api`` 调用其他插件的 API 时，必须确保目标插件
已声明对应的 ``@plugin_api``，否则会出现 "插件未注册 API" 运行时错误。

测试文件：`../src/tests`

- **声明检查**：扫描 training-core 的 ``hooks.py``（含调度器子包
  ``backend/scheduler/hooks.py``），确保所有 ``@plugin_api`` 声明都有对应的
  函数实现。
- **调用方检查**：扫描仍以独立插件存在的调用方（如 `training-workspace`、
  `training-runner-*`），确保它们调用的 training-core API 都有对应的
  ``@plugin_api`` 声明；已并入 training-core 的调度器与 Agent 工具子包
  （`backend/scheduler/`、`backend/agent_optimizer/`）进程内调用
  （``call_training_core`` / ``call_core_api``）必须命中
  ``backend/inprocess_api.py`` 的显式注册表。
- **全局检查**：确保所有插件调用的 training-core API 都有声明。

新增 plugin_api 或修改跨插件调用后，务必运行上述测试确保注册完整性。

### 6.7 插件沙箱导入合规性检查

插件代码不能直接导入 Django ORM，也不能通过 SDK 取得 ORM 表达式、事务或模型类。
数据访问必须在 ``plugin.yaml`` 的 ``data.models`` 中声明模型、字段、操作、过滤器、
关系与 scope，然后通过 ``ctx.data.repository(...)`` 和不可变 DTO 执行。静态源码扫描
无法发现函数体内部的局部 import，因此仍必须通过运行时测试覆盖。

测试文件：`../src/tests`

- **运行时导入测试**：激活插件沙箱导入守卫，在插件上下文中实际导入各插件模块，
  验证所有导入操作均符合沙箱策略。
- **覆盖范围**：training-core 的所有服务模块、API 模块、hooks 模块和 ``__init__`` 模块。
- **SDK 验证**：验证声明式仓储 DTO 可导入，同时确认旧数据库兼容模块不存在。

**为什么需要这个测试？**

静态源码扫描（如 ``test_worker_handler_registration.py``）只能检查模块顶层的导入语句，
无法发现函数体内部的 ``from django.db.models import ...`` 局部导入。
而插件沙箱会在运行时拦截这些导入，导致 ``ImportError: 插件无权直接导入: django.db.models``。

**常见修复方式：** 把自由 ORM 查询改写为 manifest 中允许的 ``filters``、``ordering``、
``named_queries``、``atomic_updates`` 或声明关系；插件代码只组合 ``DataQuery``、
``DataFilter``、``CreateRecord``、``UpdateRecord`` 等 SDK DTO。无法由这些受限操作表达的
通用能力应先设计成宿主 Port 或系统服务，不能恢复 ORM 逃生口。

新增插件或修改服务层导入后，务必运行上述测试确保沙箱合规。

### 6.8 静态检查

```bash
# 后端架构检查
python3 scripts/check_architecture.py all --report-only

# 安全矩阵
python3 scripts/check_security.py generate-matrix --report-only

# 前端边界检查
cd web_develop && node scripts/check-frontend-boundaries.mjs

# CodeQL
codeql database create /tmp/codeql-db --language=python
codeql database analyze /tmp/codeql-db --format=sarif-latest --output=results.sarif
```

---

## 7. 常见场景速查

### 场景 A：新增一个业务 app

1. 创建 `apps/myapp/` 目录
2. 写 `manifest.py`、`permissions.py`
3. 写 `api/`、`serializers.py`、`services/`、`repositories/`
4. 在 `apps/core/modules/loader.py` 的 `MODULE_MANIFEST_PATHS` 加一行
5. 运行 `python manage.py makemigrations && python manage.py migrate`

### 场景 B：新增一个 dashboard 卡片

1. 在所属 app 写 `dashboard.py`，注册 provider
2. 在 `manifest.py` 的 `dashboard_providers` 导出
3. 前端在对应模块加载 provider 数据

### 场景 C：新增一个定时任务

1. 在所属 app 写 job 函数
2. 在 `manifest.py` 的 `scheduler_jobs` 注册 `SchedulerJobSpec`
3. job 函数只 enqueue worker task，不直接执行长任务

### 场景 D：新增一个插件

参考 `docs/PLUGIN_DEVELOPMENT_GUIDE.md`。关键点：
- manifest 必须声明 `manifest_version: 1` 和 `api_version: 1`
- 权限通过 `PermissionSpec` 声明
- 数据库迁移通过 `PluginSchemaVersion` 管理

### 场景 E：修改 WebSocket 协议

1. 同时更新 Panel `apps/node_manager/protocol/` 和 Node `node_agent/protocol/`
2. 更新 `protocol-contract/actions.json`
3. 运行 `scripts/compare_action_registry.py` 确认两端一致
4. critical action 保持签名策略

---

## 附录：全局单例

| 名称 | 位置 | 用途 |
|---|---|---|
| `default_event_bus` | `apps/core/events/bus.py` | 事件发布/订阅 |
| `default_node_command_bus` | `apps/core/realtime/node_command_bus.py` | 节点命令下发 |
| `default_unit_of_work` | `apps/core/persistence/unit_of_work.py` | 事务管理 |
| `default_audit_publisher` | `apps/core/audit/publisher.py` | 审计写入 |
| `default_authorization_service` | `apps/core/authz/service.py` | 权限校验 |
| `default_module_registry` | `apps/core/modules/registry.py` | 模块注册 |
| `default_outbox_publisher` | `apps/core/persistence/outbox.py` | 事件可靠投递 |

## 附录：禁止事项

| 禁止 | 替代方案 |
|---|---|
| API view 直接写 ORM | 调 Service |
| `channel_layer.group_send` | 用 `NodeCommandBus` |
| `User.permission` 直接读 | 用 `AuthorizationService` |
| `auditTools.write_audit()` 直接调 | 用 `AuditPublisher` |
| 组件里 `/api/` 硬编码 | 用 `shared/api/endpoints.ts` |
| 组件里 `new WebSocket()` | 用 `shared/realtime/client.ts` |
| `AppConfig.ready()` 启动 scheduler/线程 | 用 `run_scheduler` 命令 |
| 事务内做 WebSocket/cache/HTTP/email | 用 `transaction.on_commit()` |
| `getattr/setattr` 读写 dataclass | 显式字段访问 |
| 裸 dict 进入 service | 用 frozen dataclass |
