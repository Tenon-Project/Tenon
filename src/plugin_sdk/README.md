# Tenon Plugin SDK

Tenon 插件的推荐 SDK，提供类型化、沙箱安全的能力注入模型。

## 快速入门

权限、设置与审计定义随插件声明同步。首次注册会保存合法的默认值；重复注册相同定义不重复写入。宿主仅在事务提交后缓存同步结果，重新同步或注销时会失效该插件的完整与增量缓存；失败回滚后可以安全重试。

### 1. 创建和准备插件

```bash
python -m src.plugin_sdk.tools.cli new plugins/my-plugin
python -m src.plugin_sdk.tools.cli typegen plugins/my-plugin --write
python -m src.plugin_sdk.tools.cli doctor plugins/my-plugin
```

`typegen --write` 会写入插件本地 TypeScript、Volar、Pyright 和 VS Code 配置，让 `@/` 指向当前插件 `frontend/`，并声明 `@tenon/plugin-sdk` / `@tenon/plugin-ui` 虚拟模块。生成的开发文件在打包时会被排除。

### 2. 定义插件

```python
from src.plugin_sdk import Plugin


plugin = Plugin("my-plugin")


@plugin.lifecycle("load")
def on_load(ctx):
    ctx.log.info("Plugin loaded")
```

### 3. 声明路由

```python
from src.plugin_sdk import resp_ok

@plugin.route(path="items", methods=["GET"], required_permission="plugin.my-plugin.read")
def list_items(ctx, request):
    return resp_ok(data={"items": []})
```

### 4. 声明数据访问

模型只在 `plugin.yaml` 中声明；插件代码不定义 ORM 模型，也不接触 `QuerySet` 或 SQL。

```yaml
api_version: 2
sdk_version: "^3.0"

database_models:
  - name: Session
    table: my_plugin_session
    fields:
      title: { type: str, max_length: 200 }
      version: { type: int, default: 1 }
      idempotency_key: { type: str, max_length: 128, unique: true }
    access:
      operations: [get, list, create, update]
      readable_fields: [id, title, version]
      writable_fields: [title]
      filters: { id: [eq], title: [startswith] }
      ordering: [id]
      max_page_size: 100
      scope: { kind: plugin }
      concurrency: { version_field: version, idempotency_field: idempotency_key }
    relations: []
```

```python
from src.plugin_sdk import CreateRecord, DataFilter, DataQuery

@plugin.handler("create_session")
def create_session(ctx, title: str, idempotency_key: str):
    with ctx.data.transaction() as transaction:
        sessions = transaction.repository("Session")
        return sessions.create(
            CreateRecord({"title": title}),
            idempotency_key=idempotency_key,
        )

@plugin.handler("list_sessions")
def list_sessions(ctx, title_prefix: str):
    return ctx.data.repository("Session").list(DataQuery(
        filters=(DataFilter("title", "startswith", title_prefix),),
        page_size=50,
    ))
```

### 5. 声明事件订阅

```python
from src.plugin_sdk import Plugin, event

@event(name="sample.job.settled")
def on_job_settled(payload, ctx):
    ctx.log.info(f"Job settled: {payload}")
```

## 核心能力

| 能力 | 装饰器 / 入口 | 说明 |
|------|--------------|------|
| HTTP 路由 | `@plugin.route(path, methods, required_permission)` | 声明式 API 路由，自动注册到 `/api/plugins/{plugin_id}/...` |
| WebSocket 路由 | `@ws_route(path, required_permission)` | 声明式 WS 路由 |
| 声明数据模型 | `plugin.yaml` 的 `database_models` + `ctx.data.repository()` | 固定字段、操作、作用域、关系和并发合同；插件不接触 Django ORM |
| 事件订阅 | `@event(name)` | 订阅领域事件，payload 经类型校验 |
| 定时任务 | `@scheduler_job(id, task_type, interval)` | 声明 APScheduler 间隔/cron 任务 |
| Plugin API | `@plugin_api(name)` | 暴露给其他插件调用的 scoped API |
| Plugin Hook | `@plugin_hook(name)` | 注册为其他插件 Hook 的消费者 |
| 审计动作 | `@audit_action(action, module)` | 声明审计动作，自动脱敏 |
| 前端组件 | `@frontend_component(component_type)` | 声明前端组件入口 |
| Node Action | `@node_action(name)` | 声明 Panel→Node 协议 action |
| 系统文档检索 | `ctx.help.search(query, ...)` | 按最终用户权限检索系统与插件 Markdown 文档 |
| 测试宿主 | `FakeHost` | Mock ctx、capability、stream、secret、task、固定时间和随机数 |
| 开发工具 | `plugin dev/test/analyze/profile/release` | 本地快速反馈、契约测试、包体积预算和发布元数据 |

## PluginContext API

插件通过 `PluginContext` (简称 `ctx`) 访问宿主能力：

```python
ctx.log.info("...")          # 日志（自动带插件上下文）
ctx.users.get_current_profile()  # 固定的、已声明的系统用户读取
ctx.data.repository("MyModel")  # 已声明插件模型的受限仓储
ctx.cache.namespace("state")    # 已声明的逻辑缓存命名空间
ctx.events.publish("my.event", payload)  # 发布事件
await ctx.events.publish_async("my.event", payload, strict=True)  # 协程等待订阅完成，失败时抛出 EventDeliveryError
ctx.tasks.enqueue("plugin", "my_task", payload)  # 投递 worker 任务
ctx.approval_execution.request(...)  # 请求 Guard 委托审批（SDK 4.0）
guard.preflight(kind="power_control", payload={...})  # 插件自有 Guard 类型
@guard.executor("power_control")  # 在插件后端注册 Guard 执行器
ctx.command.execute_on_node(actor, node_uuid, "uptime")  # 发送节点命令
ctx.scheduler.register_job(...)  # 注册调度任务
ctx.secrets.describe("default", "my_secret")  # 读取 SecretRef 摘要，不返回明文
ctx.settings.get("my_setting")  # 读取配置
ctx.permissions.check(user_id, "plugin.my-plugin.read")
ctx.capabilities.require("preferences", version="1")
ctx.user_preferences.set(user_id, "columns", ["name"], namespace="table")
ctx.stream.open("plugin/my-plugin/logs", owner_user_id=user_id)
ctx.debug.event("items.loaded", {"count": 3})
ctx.help.search("怎么创建任务", user_id=user_id, language="zh-CN", limit=5)
ctx.git_push.issue(...)      # 签发短期 Git push Token（需 host.git.push）
ctx.git_push.status(...)     # 查询推送状态与成功回执
```

API v2 / SDK 3 不提供 `ctx.db_model()`、Django 模型、`QuerySet`、SQL、表达式、Redis 客户端或物理缓存键。插件必须在 `plugin.yaml` 中声明 `database_models` 的字段/操作/作用域/并发约束，以及 `cache_namespaces` 的类型化键、TTL、容量和恢复策略。创建或 upsert 模型必须使用唯一 `idempotency_key`；CAS 更新或删除必须使用当前记录的 `version`；外部副作用只能发生在 `ctx.data.transaction()` 成功退出后。

Secret Port 的数据库写入与成功审计属于同一事务。SQLite 锁争用及 PostgreSQL 序列化冲突或死锁在完整回滚后返回可重试的 `PluginConflictError`，其他数据库操作故障返回 `PluginUnavailableError`；错误不包含数据库路径、SQL 或 Secret 材料。Worker 可按既有重试策略重放原请求，claim token、claim ID 与 generation 必须保持原有围栏，不得为重试另发幂等键。

`ctx.call_capability("runtime.control.renew", payload)` 沿现有 `runtime.control` 授权和租约绑定执行。Gateway 协议使用整数秒到期时间；同一秒内重复续租时，逻辑续租时间至少前进一秒，Gateway 提案和数据库最终期限保持一致。调用方仍须提交当前 Resource、Lease、fencing epoch 与 Placement version，不能借重试改变资源归属。

### 逻辑缓存与恢复

```yaml
cache_namespaces:
  - name: session_state
    operations: [get, set, add, delete]
    key_fields:
      - { name: session_id, type: uuid }
      - { name: generation, type: int, minimum: 1 }
    default_ttl_seconds: 300
    max_ttl_seconds: 900
    max_value_bytes: 8192
    sensitive: true
    loss_tolerance: rebuildable
    recovery: rebuild_session_from_repository
```

```python
from src.plugin_sdk import CacheKey


state = ctx.cache.namespace("session_state")
key = CacheKey({"session_id": session_id, "generation": generation})
cached = state.get(key=key)
if cached is None:
    cached = rebuild_session_from_repository(ctx.data, session_id)
    state.set(key=key, value=cached, ttl_seconds=300)
```

宿主生成并隔离物理键；插件不能列举、扫描或构造 Redis key。`sensitive: true` 的值由宿主加密后存储。缓存丢失必须走 manifest 指定且有测试覆盖的恢复函数；缓存只能保存可丢失、可重建或可安全失败的状态，不能作为唯一业务事实。TTL、值大小、操作和键字段都按声明校验。

### 对象存储地址

浏览器可直接使用 `ctx.object_storage.presigned_get()` 和 `presigned_put()` 返回的地址。地址要交给远端执行进程时，传入 `absolute=True`。S3 可用时使用存储服务的签名地址，回退到本地时使用 `S3_PUBLIC_BASE` 配置的 Panel 对外地址和受限票据。`read()` 读取不到对象时抛出 `FileNotFoundError`。

### 跨模型关系访问

跨模型读取只能沿 `database_models[].relations` 中冻结的关系进行。声明同时固定关系方向、两端字段、目标模型、基数、可读操作、允许过滤/排序和单条记录的最大返回量：

```yaml
database_models:
  - name: Record
    fields:
      title: { type: str, max_length: 256 }
    access:
      operations: [get]
      readable_fields: [id, title]
      writable_fields: []
      filters: {}
      ordering: [id]
      max_page_size: 100
      scope: { kind: plugin }
    relations:
      - name: record_images
        target: RecordImage
        direction: reverse
        local_field: id
        remote_field: record_id
        cardinality: many
        operations: [read]
        filters: {}
        ordering: [position]
        max_page_size: 20
  - name: RecordImage
    fields:
      record_id: { type: int }
      image_id: { type: int }
      position: { type: int }
    access:
      operations: [list]
      readable_fields: [id, record_id, image_id, position]
      writable_fields: []
      filters: { record_id: [eq] }
      ordering: [position]
      max_page_size: 100
      scope: { kind: plugin }
    relations:
      - name: image
        target: Image
        direction: forward
        local_field: image_id
        remote_field: id
        cardinality: one
        operations: [read]
        filters: {}
        ordering: []
        max_page_size: 1
  - name: Image
    fields:
      image_hash: { type: str, max_length: 64 }
    access:
      operations: [get]
      readable_fields: [id, image_hash]
      writable_fields: []
      filters: {}
      ordering: [id]
      max_page_size: 100
      scope: { kind: plugin }
    relations: []
```

插件可以在运行时从自己的已声明关系集合中选择关系名，但不能把调用方传入的任意字段、ORM 关联名或跨插件模型当作关系路径：

```python
from src.plugin_sdk import DataQuery, RecordKey, RelationPath

records = ctx.data.repository("Record")
relation_name = "record_images"  # 运行时选择，但必须命中 manifest 冻结名称

related_images = records.related(
    key=RecordKey(record_id),
    relation=relation_name,
    query=DataQuery(page=1, page_size=20),
)
record = records.get(
    key=RecordKey(record_id),
    include=(RelationPath((relation_name, "image")),),
)
```

`related()` 对 `many` 返回 `PageDTO`，对 `one` 返回 `RecordDTO | None`。`RelationPath` 最多两段，目标模型的作用域、读取授权、过滤/排序白名单、单关系页大小和总展开预算会再次执行；未知关系名或路径段统一拒绝为 `PluginPermissionError`。

标准错误模型：

```python
raise ctx.errors.PluginValidationError(
    "参数错误",
    field_errors={"name": ["不能为空"]},
    code="MY_PLUGIN_NAME_REQUIRED",
)
```

错误响应包含 `code`、`message`、`retryable`、`retry_after`、`trace_id`、`field_errors`、`details` 和 `docs_url`，前端 SDK 会把权限、校验、冲突、限流和不可用错误映射到默认 UI 状态。

## 插件系统文档

插件只声明一个实例内 Markdown 目录，宿主负责扫描、渲染、权限过滤和资源分发：

```yaml
docs:
  directory: docs/help
  group:
    id: my-plugin
    title: { zh-CN: 我的插件, en-US: My Plugin }
    icon: mdi-book-open-page-variant-outline
    order: 500
  required_permissions:
    - plugin.my-plugin.read
```

目录按 Docsify 习惯组织，可使用语言目录和 `_sidebar.md`。文档、图片和附件必须使用相对路径；宿主会把资源转换为受控 URL，并拒绝路径穿越、符号链接、远程图片、绝对资源路径、活动 HTML 和脚本文件。插件不能提供自定义 JavaScript、CSS 或 Markdown renderer。

文档 front matter 可以声明系统定义的 `navigate`、`highlight`、`focus` 动作。高亮和聚焦只接受插件页面自身的稳定 `data-help-id`，不接受 CSS 选择器、脚本或任意 DOM 操作。Agent 使用 `ctx.help.search()` 时必须传递最终用户身份，结果只包含该用户有权访问的文档和动作。

## 前端 SDK 和 UI

插件前端使用公共虚拟模块，不直接依赖宿主内部路径：

```ts
import { usePluginHttp, usePluginPagedQuery, usePluginUserPreference } from '@tenon/plugin-sdk'
import { PluginPageShell, PluginDataTable, PluginSchemaForm } from '@tenon/plugin-ui'
```

约束：

- `@/x` 只解析到当前插件 `frontend/x`。
- 禁止直接创建 `WebSocket` / `EventSource`，改用 `usePluginWebSocket` / `usePluginSSE` / `usePluginStream`。
- 禁止直接 import `axios` 或硬编码 `/api/`、`/ws/`，改用 `usePluginHttp`。
- `usePluginHttp` 只允许相对路径或同插件前缀 `/api/plugins/{plugin_id}/...`；宿主 `/api/...`、其他插件 API、外部 URL 和协议相对 URL 默认拒绝。
- `raw` / `axios.raw` 仅限宿主内部显式创建 SDK 且开启 `allowRawHostAccess` 的场景；第三方插件前端默认不能直连宿主原始 HTTP client。
- 用户偏好只允许存当前用户本插件数据；凭据等敏感值由插件后端经宿主凭据托管，前端不持有明文，也不提供 secretRef 填写入口。

## CLI 开发工具链

```bash
python -m src.plugin_sdk.tools.cli dev plugins/my-plugin --watch --typegen --host http://localhost:8000 --token TOKEN
python -m src.plugin_sdk.tools.cli dev plugins/my-plugin --hmr --hmr-port 5173
python -m src.plugin_sdk.tools.cli test plugins/my-plugin unit
python -m src.plugin_sdk.tools.cli test plugins/my-plugin component
python -m src.plugin_sdk.tools.cli test plugins/my-plugin contract
python -m src.plugin_sdk.tools.cli test plugins/my-plugin e2e
python -m src.plugin_sdk.tools.cli test plugins/my-plugin security
python -m src.plugin_sdk.tools.cli test plugins/my-plugin a11y
python -m src.plugin_sdk.tools.cli analyze plugins/my-plugin
python -m src.plugin_sdk.tools.cli profile plugins/my-plugin
python -m src.plugin_sdk.tools.cli release plugins/my-plugin --write-metadata
python -m src.plugin_sdk.tools.cli debug api-probe plugins/my-plugin --route-path health
```

`dev --watch` 会监听 `plugin.yaml`、后端源码、前端源码、contracts 和类型文件；变化后执行清单校验、可选 typegen，并可调用宿主 reload。宿主 reload 失败时不会删除旧运行时，开发者可以继续使用上一版插件。

`dev --hmr` 会在插件 `frontend/` 下启动包管理器的 `dev` 脚本，提供 Vue/Vite HMR。CI 或调试脚本可以加 `--hmr-dry-run` 只验证启动命令，不启动长期进程。

`test` 默认输出测试计划并执行静态契约校验；加 `--run` 后才启动 pytest 或 npm 脚本。显式目标会校验对应测试宿主是否存在：`unit` 需要 `tests/`，`security` 需要 `tests/security/`，`component/e2e/a11y` 分别需要 `scripts.test:component`、`scripts.test:e2e`、`scripts.test:a11y`。缺失时显式目标失败，`all` 只给 warning/skip。

`release --write-metadata` 会生成包、SHA-256、SBOM 摘要、source map 索引、供应链扫描摘要和 build metadata。开发文件、编辑器配置、生成类型声明会被排除在发布包之外。

发布包供应链扫描会阻断软链接、特殊文件、路径穿越、异常 zip 压缩比，以及 `curl|wget | sh`、`eval(fetch(...))`、`importScripts(http...)` 等高置信隐藏运行时代码下载逻辑。`package_format: 2` 的前端插件应提交 lockfile；未提交时默认给 warning，`--strict` 或 `allow_warnings=False` 会阻断打包。

`test contract` 会读取 `plugin.yaml`、`backend/**/*.py` 和 `contracts/{api,events,hooks,plugin-api}/*.schema.json`，检查 manifest 声明的 API/Event/Hook/plugin_api 是否有真实 handler，契约文件中的 method、handler、required_permission、request/response schema 是否与 manifest 一致。事件契约支持 `direction: producer` / `direction: consumer`，分别要求源码中存在 `ctx.events.publish(...)` 或事件订阅装饰器/调用。跨插件 `ctx.plugins.call_api(...)` / `self.call_plugin_api(...)` 会检查 `dependencies`、`plugin.api` 和 `plugin.api:{target}.{api}`；Hook 调用同理检查 `plugin.hook` 与 scoped permission。旧插件没有 `contracts/` 时只给 warning；一旦声明 `contracts:` 或存在契约文件，不一致会作为错误阻断。

宿主开发者工作台的 API Probe 会读取 route 装饰器、manifest 和 `contracts/api/*.schema.json` 中的 `request_schema`、`query_schema`、`response_schema` 自动生成请求体、查询参数和路径参数输入。缺少 schema 时只会生成 `{}` 并提示补契约；源码索引/Source Map 仅作为 Trace 和异常定位辅助能力，不再作为主工作台空 tab 展示。

## Fake Host 测试

```python
from src.plugin_sdk import FakeHost

host = FakeHost(plugin_id="my-plugin")
host.gateway.capabilities["preferences"] = "1"
host.grant("plugin.my-plugin.read").with_user(1, permissions=["plugin.preference.write"])
ctx = host.context()

assert ctx.capabilities.available("preferences") is True
assert ctx.permissions.check(1, "plugin.my-plugin.read") is True
```

Fake Host 同时提供日常单元测试需要的 fixture 和轻量内存测试库：

```python
from src.plugin_sdk import CreateRecord, DataFilter, DataQuery


host = FakeHost(plugin_id="my-plugin").declare_model(
    "Item",
    fields={"id": "uuid", "status": "str", "version": "int", "idempotency_key": "str"},
    operations=("list", "create"),
    readable_fields=("status", "version", "idempotency_key"),
    writable_fields=("status",),
    filters={"status": ("eq",)},
    ordering=("id",),
    scope="plugin",
    idempotency_field="idempotency_key",
).freeze_time(1800000000).seed_random(99)
request = host.request("post", "/api/plugins/my-plugin/items", data={"name": "demo"})
event = host.event("node.online", {"node_uuid": "node-1"})
hook_call = host.hook_call("auth.challenge", {"method": "totp"})
api_call = host.plugin_api_call("list_tools", {"limit": 10})

items = host.context().data.repository("Item")
items.create(CreateRecord({"status": "queued"}), idempotency_key="item-1")
assert items.list(DataQuery(filters=(DataFilter("status", "eq", "queued"),))).total == 1
assert request.method == "POST"
assert event.timestamp == 1800000000
assert hook_call.payload["method"] == "totp"
assert api_call.payload["limit"] == 10
```

## 权限声明

在 `plugin.yaml` 的 `permissions` 和 `permission_items` 中声明：

```yaml
permissions:
  - permission: "plugin.preference.read"
    purpose: { zh-CN: "读取当前用户插件偏好" }
    effect: { zh-CN: "插件可以读取当前用户在本插件命名空间下的偏好" }
  - permission: "plugin.preference.write"
    purpose: { zh-CN: "写入当前用户插件偏好" }
    effect: { zh-CN: "插件可以写入当前用户在本插件命名空间下的偏好" }
  - permission: "plugin.debug"
    purpose: { zh-CN: "写入开发调试事件" }
    effect: { zh-CN: "插件可以写入脱敏 Trace 事件用于本地调试" }
```

权限命名规范：`plugin.{plugin_id}.{action}`。

## 迁移指南

从旧 `pluginsdk` 迁移到新 SDK：

| 旧导入 | 新导入 |
|--------|--------|
| `from pluginsdk.logger import Log` | `from src.plugin_sdk import Log` 或 `ctx.log` |
| `from pluginsdk.response import api_success` | `from src.plugin_sdk import api_success` |
| `from pluginsdk.request import RequestLoadJson` | `from src.plugin_sdk import load_json` |
| `from pluginsdk.cache import cache` | `ctx.cache.namespace("已声明命名空间")` + `CacheKey` |
| `from pluginsdk.database.transaction import transaction` | `with ctx.data.transaction() as transaction` |
| `from pluginsdk.database.expressions import Q, F` | `DataPredicate` 或 manifest 声明的 `atomic_updates` |
| `from pluginsdk.database import Model, CharField` | `plugin.yaml` 的 `database_models` + `ctx.data.repository("模型名")` |
| `from pluginsdk.runtime import get_plugin` | SDK handler 注入的 `ctx` |

## 安全边界

- 插件运行在沙箱中，禁止直接 `import django`、`import apps.*` 或 `import util.*`
- 所有宿主能力通过 `PluginContext` 注入，不得绕过
- 集群命令必须通过 SDK/插件 API 调用宿主命令服务，统一经过权限、审批、队列、审计和事件链路；不得直接创建命令记录或调用宿主内部执行函数
- Secret 只允许按引用注入，禁止读取或返回明文
- 跨插件交互仅通过 Plugin API / Hook / 事件，禁止直接访问其他插件数据库表
- 所有写入操作必须校验权限、状态机、幂等键和并发版本

## 详细文档

完整插件开发指南见 `docs/PLUGIN_DEVELOPMENT_GUIDE.md`。
