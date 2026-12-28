# Tenon 插件开发手册

## 目录

1. [概述](#1-概述)
2. [快速开始](#2-快速开始)
3. [插件目录结构](#3-插件目录结构)
4. [插件清单 (plugin.yaml)](#4-插件清单-pluginyaml)
5. [后端开发](#5-后端开发)
6. [事件系统](#6-事件系统)
7. [节点动作](#7-节点动作)
8. [前端组件](#8-前端组件)
9. [API 路由](#9-api-路由)
10. [沙箱与安全](#10-沙箱与安全)
11. [权限系统](#11-权限系统)
12. [安装方式与生命周期](#12-安装方式与生命周期)
13. [节点端插件](#13-节点端插件)
14. [最佳实践](#14-最佳实践)
15. [常见问题](#15-常见问题)
16. [API 参考](#16-api-参考)
17. [集群扩展功能 API](#17-集群扩展功能-api)
18. [节点端插件 API 扩展](#18-节点端插件-api-扩展)
19. [安全最佳实践](#19-安全最佳实践)
20. [0 信任沙箱改造指南](#20-0-信任沙箱改造指南)

---

## 1. 概述

Tenon 插件系统允许开发者在不修改核心代码的情况下扩展系统功能。插件可以：

- **订阅和发布事件**：响应系统事件（节点上线、告警、集群变更、命令执行、文件分发等），或定义自定义事件
- **注册节点动作**：向节点发送自定义命令并处理响应
- **添加前端组件**：提供 Vue 组件，扩展前端页面和功能
- **注册主界面模块**：把插件自己的 Vue 组件注入首页/仪表盘，并由用户自定义显示、排序和尺寸
- **注册 API 路由**：添加自定义 REST API 端点
- **节点控制**：获取节点使用率、事件、告警、性能数据、进程管理
- **集群管理**：创建/编辑/删除集群，管理集群节点
- **集群控制**：在集群上执行命令，获取执行结果
- **集群分发**：创建文件分发任务，跟踪分发进度
- **热加载/热卸载**：无需重启服务器即可加载、卸载、重载、删除插件

### 1.1 0 信任开发原则

Tenon 的插件模型按 0 信任方向演进：插件代码、依赖包、前端资源和 manifest 都默认不可信。插件只能使用 manifest 声明且经过审批的能力，未声明的数据库、文件、网络、节点、缓存、跨插件调用和系统内部模块都不可见。

开发新插件时按以下规则写：

- 通过 `plugin.yaml` 声明权限、资源范围、数据库模型、外部模型访问、API 路由、Hook、前端入口和审计项。
- 每个权限都写 `purpose` 和 `effect`，否则清单校验会失败。
- 目标第三方插件只导入独立 SDK（目标包名建议为 `src.plugin_sdk`）和已审批依赖，不直接导入 `apps.*`、`django.*`、`util.*`、`apps.plugin.base` 或其他插件后端模块。
- 所有插件必须声明 `api_version: 2` 与 `sdk_version: "^4.0"`（过渡期接受 `^3.0`）。API v1、旧 `pluginsdk.*` 数据/缓存模块和 `BasePlugin` 数据兼容方法已经删除，不存在发布时回退路径。
- 宿主能力只能通过 Hook/API/SDK 协议暴露：插件使用 `ctx.settings`、固定系统客户端（例如 `ctx.users`）、`ctx.data` 和 `ctx.cache`；宿主只调用 manifest 声明的插件 Hook/API。
- 固定设置、权限项、审计项优先写在 manifest，不在 `on_load()` 中临时注册。
- 外部系统访问必须走受控能力：插件自有数据通过 `database_models` 的固定操作访问，系统数据通过固定客户端访问，缓存通过 `cache_namespaces` 访问；文件和网络也必须分别使用已声明的 Port。

#### 1.1.1 API v2 / SDK 3 声明式数据访问

API v2 不向插件暴露 Django 模型、`QuerySet`、SQL、表达式、Redis 客户端、物理缓存键或泛型系统数据库调用。系统数据必须使用已声明的固定客户端，例如 `ctx.users.get_current_profile()`；插件自己的持久化数据只能使用 `ctx.data.repository("模型名")`；缓存只能使用 `ctx.cache.namespace("命名空间")`。

写模型必须声明幂等和并发字段。创建或 upsert 必须有唯一的 `idempotency_key`，更新或删除必须携带读取到的 `version`。每个 `database_models` 条目只列出实际需要的读写字段、过滤条件、排序、作用域、关系和命名查询；不能以“通用模型访问”代替这些声明。

```yaml
api_version: 2
sdk_version: "^4.0"

system_services:
  users:
    - operation: profile.read
      purpose: { zh-CN: 读取当前最终用户资料 }

database_models:
  - name: Task
    table: my_plugin_task
    fields:
      id: { type: uuid, primary_key: true }
      title: { type: str, max_length: 200 }
      version: { type: int, default: 1 }
      idempotency_key: { type: str, max_length: 128, unique: true }
    access:
      operations: [get, list, create, update, delete]
      readable_fields: [id, title, version, idempotency_key]
      writable_fields: [title]
      filters: { id: [eq], title: [startswith] }
      ordering: [id]
      max_page_size: 100
      scope: { kind: plugin }
      concurrency: { version_field: version, idempotency_field: idempotency_key }
    relations: []

cache_namespaces:
  - name: task_summary
    operations: [get, set]
    key_fields:
      - { name: scope, type: enum, enum_values: [global] }
    default_ttl_seconds: 60
    max_ttl_seconds: 300
    max_value_bytes: 4096
    loss_tolerance: acceptable
    recovery: rebuild_from_tasks
    sensitive: false
```

```python
from src.plugin_sdk import (
    CacheKey, CreateRecord, DataFilter, DataQuery, RecordKey, UpdateRecord,
)


def create_task(ctx, title: str, request_id: str):
    profile = ctx.users.get_current_profile()
    with ctx.data.transaction() as transaction:
        tasks = transaction.repository("Task")
        created = tasks.create(
            CreateRecord({"title": title}),
            idempotency_key=request_id,
        )
    ctx.cache.namespace("task_summary").set(
        key=CacheKey({"scope": "global"}),
        value={"latest_task_id": str(created.key.id), "actor_id": profile.user_id},
        ttl_seconds=60,
    )
    return created


def rename_task(ctx, task_id: str, title: str):
    tasks = ctx.data.repository("Task")
    current = tasks.get(key=RecordKey(task_id))
    if current is None:
        return None
    return tasks.update(
        current.key,
        UpdateRecord({"title": title}),
        expected_version=current.version,
    )
```

事务中只能做同一插件声明数据的读写；缓存、网络、WebSocket、邮件、Worker、节点命令和跨插件调用必须在事务成功退出后执行。关系名只能来自 manifest 的冻结声明，关系展开最多两层，分页每页最多 500 条。插件禁用时不得初始化模型或缓存。

### 受控 Git 源码归档

后台 Worker 通过 `PluginService.host_create_git_source_archive()` 创建固定引用的源码归档。调用插件须声明并获批 `plugin.source.archive.create` 和 `plugin.storage.write`，通过 `egress` 指定已声明的网络出口。SDK 经宿主能力网关传递归档前缀、仓库地址、引用和可选 Secret 引用；宿主绑定当前插件身份，只接收内置字典和字符串，拒绝未知字段，不允许调用方覆盖 owner，也不允许在声明式数据事务内执行归档。归档目标受出口主机、协议、端口和私网策略约束；Git使用校验后的固定DNS地址，禁用HTTP重定向、代理和用户Git/SSH配置。SSH必须使用带known_hosts的Secret引用。

结果包含相对对象键、SHA-256、字节数、实际提交 SHA，以及 `commit_subject`、`commit_author`、`committed_at`。主题最多 1000 字符、作者名最多 255 字符，空白规范化后校验；时间为带时区 ISO 8601。结果不含作者邮箱或 Secret 明文。插件自行保存业务元数据，并按项目和最终用户权限提供读取；上传包不可生成虚构的 Git 摘要。

### 1.2 非侵入式边界（强制）

插件与宿主必须保持**双向隔离**：插件不能侵入宿主，宿主也不能反向依赖某个具体插件领域。

- 插件只能通过 SDK Port、`plugin_api`、Hook、事件和显式 Worker/调度注册与宿主协作；禁止直接导入 `apps.*`、`util.*`、`django.*` 或其他插件后端。
- 宿主只实现通用能力，例如源码归档 Port、通用 telemetry 流、Worker 注册表和节点硬件事件；禁止在 `apps/`、`util/`、`src/plugin_sdk/` 中出现特定插件模型、任务类型、缓存键、TDengine 表或 `plugins.<领域插件>` 导入。
- 声明 `test_placement: plugin_only` 的插件，其领域模型、Worker handler、TDengine 字段映射、缓存键、API 页面以及单元、集成、E2E 和安全测试都归属插件目录；公共测试树只能保留不点名该插件的通用框架、协议与 Port 测试。边界检查同时扫描测试文件名和正文，并阻断同族插件共享的事件/任务命名空间泄漏，不能通过把领域断言改成中性文件名绕过。
- 前端测试、Playwright 场景、Vitest 用例、预览 HTML/TS、fixture、截图基线和插件专属 i18n 也属于插件实现，必须放在插件目录（内置插件位于 `src/plugins/<组>/<插件 id>/` 或平铺 `src/plugins/<插件 id>/`，外置插件位于 `plugins/<插件 id>/`）；宿主前端只负责动态路由、manifest 菜单、组件装载和通用 UI SDK。
- Node 核心只能提供中性的受控工作区、workload 标识、容器、进程、对象下载、插件同步与遥测契约。插件专属节点源码放在 Panel 插件的 `node/` 目录，专属测试放在同一 Panel 插件的 `tests/node/`；Tenon-Node 源码仓不得提交具体插件实现。
- 边界禁止项覆盖源码与配置正文、文件名、事件/任务前缀、缓存 key、环境变量和路径。不得通过字符串拼接、编码、中性文件名、兼容包装层或扫描白名单规避检查。
- 新通用能力先定义 Port DTO、manifest 权限与审计边界，再由插件声明使用；不得为了单一插件在宿主追加专用分支。

提交前必须运行：

```bash
python scripts/check_plugin_boundaries.py --companion-root node
python scripts/check_architecture.py plugin-boundary --companion-root node
python scripts/check_plugin_sandbox.py
```

任一命令报告具体插件标识出现在宿主生产目录、公共 SDK 或宿主测试树时，必须先迁回插件或改成真正通用的中性夹具，不能以白名单绕过。

### 1.3 系统文档目录（强制）

插件可以把实例目录内的一个 Markdown 目录注册到“系统文档”，但不能注册页面脚本、渲染器或任意前端代码：

```yaml
docs:
  directory: docs/help
  group:
    id: my-plugin
    title:
      zh-CN: 我的插件
      en-US: My Plugin
    icon: mdi-book-open-page-variant-outline
    order: 500
  required_permissions:
    - plugin.my-plugin.read
```

- `docs.directory` 必须是插件实例内唯一的相对目录，不得是绝对路径、符号链接或越过插件根目录。顶层 `help` 不参与文档注册，宿主不会猜测旧字段语义。
- 文档使用 UTF-8 Markdown；可按 `zh-CN/`、`en-US/` 等语言目录组织，并用每个语言目录下的 `_sidebar.md` 声明导航顺序和标题。
- Markdown 图片、附件和文档链接必须使用相对路径。宿主在注册时解析并转换路径，资源请求再次校验插件所有者、最终用户权限、引用关系、扩展名和大小。
- 禁止 `.js`、`.mjs`、`.cjs`、`.ts`、`.tsx`、`.jsx`、活动 HTML、内联事件、`javascript:`、协议相对地址、远程图片和绝对资源路径。插件不能提供自定义 JavaScript、CSS、Markdown renderer 或 DOM 选择器。
- 文档 front matter 只允许系统定义的元数据与 `navigate`、`highlight`、`focus` 动作。`highlight`/`focus` 的 target 必须对应插件页面自己声明的稳定 `data-help-id`；宿主不会执行任意选择器、脚本或样式改写。
- 文档权限始终以最终用户为准；Agent 的 `ctx.help.search()` 不继承插件或系统管理员权限。插件禁用、卸载或重载失败后，分组、搜索结果和资源必须立即不可用。
- 插件专属 Markdown、图片和测试放在插件目录的 `docs/` 与 `tests/`（内置插件位于 `src/plugins/<组>/<插件 id>/` 或平铺 `src/plugins/<插件 id>/`，外置插件位于 `plugins/<插件 id>/`）。宿主测试只能覆盖通用扫描器、注册表、权限和资源服务。

边界检查会扫描所有插件目录，包括当前未启用的插件；目录内出现脚本、活动内容、越界路径或非法资源会阻断发布。

### 架构概览

```
┌─────────────────────────────────────────────────┐
│                  Tenon                   │
│  ┌──────────┐  ┌──────────┐  ┌──────────────┐  │
│  │ 事件总线  │  │ 插件注册表│  │  沙箱执行器   │  │
│  └────┬─────┘  └────┬─────┘  └──────┬───────┘  │
│       │              │               │           │
│  ┌────┴──────────────┴───────────────┴───────┐  │
│  │              插件管理器                     │  │
│  └──────────────────┬────────────────────────┘  │
│                     │                            │
│  ┌──────────────────┼────────────────────────┐  │
│  │    Plugin A     │    Plugin B     │ ...    │  │
│  │  (events, api,  │  (node actions, │        │  │
│  │   frontend)     │   frontend)     │        │  │
│  └─────────────────┴─────────────────┴────────┘  │
└─────────────────────────────────────────────────┘
                      │ WebSocket
┌─────────────────────────────────────────────────┐
│              Tenon-Node                  │
│  ┌───────────────────────────────────────────┐  │
│  │            节点插件管理器                   │  │
│  │  ┌──────────┐  ┌──────────┐  ┌────────┐  │  │
│  │  │ Plugin A │  │ Plugin B │  │ ...    │  │  │
│  │  └──────────┘  └──────────┘  └────────┘  │  │
│  └───────────────────────────────────────────┘  │
└─────────────────────────────────────────────────┘
```

---

## 2. 快速开始

### 2.1 创建你的第一个插件

1. 在外置插件根 `plugins/` 目录下创建插件目录。通过 SDK 或手工创建的新插件默认属于外置插件，统一放在 `plugins/`；内置插件根 `src/plugins/` 只随源码交付，不承接新创建的插件（双根目录说明见 §3.1）：

```bash
mkdir -p plugins/my_plugin/backend
```

2. 创建插件清单 `plugins/my_plugin/plugin.yaml`：

```yaml
id: my_plugin
name: 我的插件
version: 1.0.0
author: 你的名字
description: 我的第一个插件

permissions:
  - permission: event.subscribe
    purpose:
      zh-CN: 订阅节点上线事件
    effect:
      zh-CN: 插件可以在节点上线时执行处理逻辑
  - permission: event.publish
    purpose:
      zh-CN: 发布插件自定义事件
    effect:
      zh-CN: 其他插件或系统组件可以收到插件事件
  - permission: api.route
    purpose:
      zh-CN: 注册 hello 示例 API
    effect:
      zh-CN: 已授权用户可以通过插件 API 路由访问示例功能

events:
  - name: node.online
    handler: on_node_online

api_routes:
  - path: hello
    handler: api_hello
    required_permission: managePlugins
    methods:
      - GET
```

3. 创建后端代码 `plugins/my_plugin/backend/__init__.py`。目标严格沙箱写法只导入独立 SDK，不导入主程序包：

```python
from src.plugin_sdk import Plugin


plugin = Plugin("my_plugin")


@plugin.handler("on_node_online")
async def on_node_online(ctx, event):
    ctx.log.info("节点上线", node=event.data.get("uuid"))


@plugin.handler("api_hello")
def api_hello(ctx, request):
    return ctx.http.success({"message": "Hello from my plugin!"})
```

4. 安装插件（三种方式）：

**方式一：从目录加载**（外置插件已放在 `plugins/` 目录下；内置插件位于 `src/plugins/`，随源码交付，不走安装流程）

```bash
curl -X POST http://localhost:8000/api/plugins/install/ \
  -H "Authorization: Bearer YOUR_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"plugin_id": "my_plugin"}'
```

**方式二：上传压缩包**

```bash
curl -X POST http://localhost:8000/api/plugins/upload/ \
  -H "Authorization: Bearer YOUR_TOKEN" \
  -F "file=@my_plugin.zip"
```

**方式三：从 Git 仓库安装**

```bash
curl -X POST http://localhost:8000/api/plugins/install-git/ \
  -H "Authorization: Bearer YOUR_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"git_url": "https://github.com/example/my_plugin.git"}'
```

通过 Git 安装的插件会记录仓库地址、分支和当前提交。管理端会自动检查远端提交是否变化，并在插件卡片上提示可升级；用户确认后才会执行升级。

5. 测试 API：

```bash
curl http://localhost:8000/api/plugins/my_plugin/hello/ \
  -H "Authorization: Bearer YOUR_TOKEN"
```

### 2.2 插件开发者工具链 v2

新插件建议直接使用 v2 工具链。它覆盖本地脚手架、manifest 校验、打包、旧 API 迁移、类型补全、开发诊断、Trace、契约测试、包体积分析、性能画像、发布元数据和本地安装预检。

CLI 入口为 `python -m src.plugin_sdk.tools.cli <command>`，可用子命令（`tools/cli.py:205`）：

| 子命令 | 作用 |
|--------|------|
| `new <plugin_id>` | 创建插件脚手架；`--target-dir`、`--name`、`--author`、`--description`、`--with-frontend`、`--no-tests`、`--force` |
| `validate [plugin_dir]` | 校验 `plugin.yaml` 和后端 SDK 边界；`--no-source` 只校验 manifest |
| `package [plugin_dir]` | 打包插件 zip；`--output`、`--filename`、`--no-validate`、`--allow-warnings` |
| `migrate [target]` | 把旧 `pluginsdk` 导入批量改写为 `src.plugin_sdk`；`--dry-run` 只预览 |
| `dev [plugin_dir]` | 开发报告 / `--watch` 文件监听 / `--hmr` Vite HMR；支持 `--host`、`--token`、`--interval`、`--typegen`、`--no-reload`、`--max-events`、`--hmr-port`、`--hmr-bind`、`--hmr-timeout`、`--hmr-dry-run` |
| `doctor [plugin_dir]` | 检查开发环境、manifest、类型补全和安全边界 |
| `test [target] [plugin_dir]` | 测试计划 + 契约校验；目标 `all`/`unit`/`component`/`contract`/`e2e`/`security`/`a11y`；`--run` 执行实际测试 |
| `analyze [plugin_dir]` | 分析前端包体积和构建预算 |
| `profile [plugin_dir]` | 检查性能和资源释放风险 |
| `typegen [plugin_dir]` | 生成编辑器类型声明；`--write` 写入文件 |
| `debug <action> [plugin_dir]` | 调用或生成宿主 devtools 请求；`action` ∈ `diagnostics`/`start-trace`/`stop-trace`/`tail-traces`/`api-probe`/`stream-probe`/`storage-probe`；支持 `--host`、`--token`、`--route-path`、`--method`、`--payload-json`、`--query-json`、`--stream-id`、`--storage-key`、`--session-id`、`--limit` |
| `install-local [plugin_dir]` | 本地打包并可选上传安装到宿主；`--host`、`--token`、`--confirm-sandbox-disable` |
| `release [plugin_dir]` | 生成发布包、SHA-256、SBOM 和构建元数据；`--write-metadata` 写入 `.build.json` 和 `.sbom.json` |

常用命令示例（以下 `plugins/my_plugin` 均为外置插件路径；SDK 创建的插件默认归属外置插件根 `plugins/`，内置插件不通过 CLI 创建）：

```bash
python -m src.plugin_sdk.tools.cli new plugins/my_plugin
python -m src.plugin_sdk.tools.cli validate plugins/my_plugin
python -m src.plugin_sdk.tools.cli package plugins/my_plugin --output dist/
python -m src.plugin_sdk.tools.cli migrate plugins/my_plugin --dry-run
python -m src.plugin_sdk.tools.cli typegen plugins/my_plugin --write
python -m src.plugin_sdk.tools.cli doctor plugins/my_plugin
python -m src.plugin_sdk.tools.cli dev plugins/my_plugin --hmr --hmr-port 5173
python -m src.plugin_sdk.tools.cli dev plugins/my_plugin --watch --typegen --host http://localhost:8000 --token YOUR_TOKEN
python -m src.plugin_sdk.tools.cli test plugins/my_plugin contract
python -m src.plugin_sdk.tools.cli test plugins/my_plugin all --run
python -m src.plugin_sdk.tools.cli analyze plugins/my_plugin
python -m src.plugin_sdk.tools.cli profile plugins/my_plugin
python -m src.plugin_sdk.tools.cli debug start-trace plugins/my_plugin --host http://localhost:8000 --token YOUR_TOKEN
python -m src.plugin_sdk.tools.cli debug api-probe plugins/my_plugin --route-path hello --method GET --host http://localhost:8000 --token YOUR_TOKEN
python -m src.plugin_sdk.tools.cli release plugins/my_plugin --write-metadata
python -m src.plugin_sdk.tools.cli install-local plugins/my_plugin --host http://localhost:8000 --token YOUR_TOKEN
```

`typegen --write` 会生成插件本地编辑器兼容文件：

- `frontend/tenon-plugin-env.d.ts`：声明 `@tenon/plugin-sdk`、`@tenon/plugin-ui` 和 Vue SFC。
- `frontend/tsconfig.plugin.json`：把 `@/x` 固定到当前插件 `frontend/x`。
- `pyrightconfig.json`：让后端编辑器识别 `src.plugin_sdk`。
- `.vscode/settings.json`：让 Volar/TypeScript 优先使用插件本地类型配置。

这些文件只服务开发体验，打包时会自动排除，避免污染发布包。

API v2 / SDK 3 manifest 推荐字段：

```yaml
api_version: 2
sdk_version: "^4.0"
host_version: ">=2.4 <3.0"
package_format: 2
capabilities:
  realtime: ">=1"
  preferences: ">=1"
  storage: ">=1"
  devtools: ">=1"
frontend:
  root: frontend
  sourcemap: true
build:
  lockfiles:
    - frontend/package-lock.json
contracts:
  api:
    - contracts/api/items.schema.json
  events:
    - contracts/events/item-changed.schema.json
  hooks:
    - contracts/hooks/before-save.schema.json
  plugin_api:
    - contracts/plugin-api/export.schema.json
test:
  unit: tests/unit
  component: frontend/**/*.test.ts
  contract: contracts
  e2e: tests/e2e
```

前端插件源码中的 `@/x` 只指向当前插件 `frontend/x`，不能访问宿主 `web_develop/src`。公共能力通过虚拟模块引入：

```ts
import {
  usePluginSDK,
  usePluginHttp,
  usePluginPermission,
  usePluginUserPreference,
  usePluginStream,
  usePluginPagedQuery,
} from '@tenon/plugin-sdk'
import {
  PluginPageShell,
  PluginDataTable,
  PluginSchemaForm,
  PluginFileUpload,
  PluginTaskProgress,
  PluginSheetHandle,
  PluginExpandableTitle,
} from '@tenon/plugin-ui'
```

手机详情使用公共 `sm-bottom-sheet` / `sm-bottom-sheet__surface` 表面与分离的 `sm-detail-panel__header` / `sm-detail-panel__body`，只让正文滚动。`PluginSheetHandle` 的 `label`、`PluginExpandableTitle` 的展开/收起标签由插件 i18n 提供；关闭事件接入已有路由关闭链路，标题 `resetKey` 传资源身份，`collapsible` 仅在需要单行展开的视口启用。

前端插件禁止直接创建 `WebSocket` / `EventSource`、直接 import `axios`、硬编码 `/api/` 或 `/ws/`，必须使用 SDK 的 HTTP、WS、SSE、轮询、分页、上传下载和状态工具。`plugin analyze` 会扫描这些高风险模式。

后端插件通过 `ctx` 使用宿主能力：

```python
def api_save(ctx, request):
    ctx.capabilities.require("preferences", version="1")
    if not ctx.permissions.check(request.user_id, "plugin.my_plugin.write"):
        raise ctx.errors.PluginPermissionError("无权限")
    ctx.user_preferences.upsert(
        request.user_id,
        [{"namespace": "table", "key": "columns", "value": ["name", "status"]}],
    )
    ctx.debug.event("preference.saved", {"namespace": "table"})
    return ctx.http.success({"ok": True})
```

用户偏好需要插件 manifest 声明 `plugin.preference.read` / `plugin.preference.write`。宿主只允许读写当前用户在当前插件下的数据，并拒绝 token、Secret、密码、预签名 URL、下载票据等敏感值。

宿主开发者工作台入口：

- 前端：`/plugins/devtools`
- 目录：`GET /api/plugins/devtools/catalog`
- 校验：`POST /api/plugins/devtools/validate`
- 测试：`POST /api/plugins/devtools/test`
- 分析：`POST /api/plugins/devtools/analyze`
- 画像：`POST /api/plugins/devtools/profile`
- 任务：上述长任务返回 `PluginDevtoolsJob`，通过 `GET /api/plugins/devtools/jobs/{job_id}` 查询 `queued/running/succeeded/failed/cancelled` 状态和脱敏结果；worker 队列为 `plugin-devtools`
- Trace：`POST /api/plugins/{plugin_id}/devtools/trace-sessions`、`GET /api/plugins/{plugin_id}/devtools/traces`
- Probe：`POST /api/plugins/{plugin_id}/devtools/api-probe`、`stream-probe`、`storage-probe`
- Source Map 辅助 API：`GET /api/plugins/{plugin_id}/devtools/source-map`、`POST /api/plugins/{plugin_id}/devtools/stacktrace-symbolicate`。它们服务于 Trace、异常定位和构建产物校验，不再作为主工作台 tab 暴露空入口。
- 用户偏好：`GET|PUT|DELETE /api/plugins/{plugin_id}/user-preferences`

开发者工作台按实际调试任务拆分页面：

- **模型**：读取当前插件注册或声明的 `database_models`，展示模型名、表名、来源、字段类型、主键/唯一/索引/可空标记、声明外键、数据库真实外键约束和按字段命名推断出的关系，并提供只读分页数据预览。模型下拉只显示模型名，表名、来源、字段数量和关系详情放在详情区；数据预览必须支持页码、总数与每页条数，避免长表一次性拉取。
- **审计**：展示当前插件注册的 `audit_actions` 和以 `插件:<plugin_id>` 为前缀写入的审计日志，日志读取支持分页和每页条数。审计页只读，不允许在工作台里伪造审计记录。
- **Hook / Action**：像接口调试器一样选择插件 Hook 或节点 Action，工作台会基于 `payload_schema` / `request_schema` 生成示例 payload。缺少 schema 时只生成 `{}` 并提示补充 `contracts/hooks`、`contracts/plugin-api` 或声明装饰器契约。默认 dry-run；勾选确认执行后仍走宿主 registry、权限、沙箱和审计链路。
- **探测**：API 探测只从当前插件真实注册的 API 路由中选择目标，路由下拉只显示可读名称或路径；方法、权限、来源、请求体/查询参数/响应契约显示在详情区。请求体和查询参数会基于 `request_schema` / `query_schema` 自动生成字段表单，字段修改会同步到折叠的请求 JSON 预览；路径参数会自动生成输入框并填充示例值，最终调用的是解析后的路径。`路由模板` 是高级覆盖入口，仅用于排查注册表与实际 handler 不一致；普通调试不需要手写模板。缺少 schema 时，工作台必须明确提示补 `route(...)` 装饰器参数或 `contracts/api/*.schema.json`，而不是把空 JSON 当作完整请求。
- **结果区**：诊断、命令和探测结果只展示结构化摘要、问题、下一步动作和关键字段，不直接展开原始 JSON。需要排查请求载荷时在具体工作台里查看请求 JSON 预览或 Trace 记录。
- **源码定位**：源码索引和堆栈反解是 Trace/异常定位的辅助能力，不作为主工作台页。没有源码索引时必须明确返回不可用原因和修复路径；生产响应只返回插件相对路径和脱敏摘要，本地 dev 模式才允许生成编辑器跳转链接。
- **结果区**：默认显示结构化摘要、问题列表、建议动作和本地化字段名。原始 JSON 只放在折叠的“查看原始响应 JSON”中，供排查字段兼容问题时查看。

本地 `plugin test contract` 会读取 `contracts/api/*.schema.json`、`contracts/events/*.schema.json`、`contracts/hooks/*.schema.json`、`contracts/plugin-api/*.schema.json`，并和 `plugin.yaml`、`backend/**/*.py` 的 SDK handler / `@route(...)` 装饰器做静态比对。API 契约可以增量落地：仅提供部分 `contracts/api/*.schema.json` 时只校验这些契约对应的真实路由；只有在 manifest 显式声明 `contracts.api: true` 时才要求所有 API 路由都有契约。事件契约可声明 `direction: producer` 或 `direction: consumer`：前者必须在源码中看到 `ctx.events.publish(...)`、本地 `_create_outbox('event.name', ...)` 或 `publish_training_event('event.name', ...)`，后者必须看到 `@plugin.event(...)`、`@event(...)` 或 `ctx.events.subscribe(...)`。跨插件 `ctx.plugins.call_api(...)`、`self.call_plugin_api(...)`、`ctx.plugins.trigger_hook(...)` 和 `self.trigger_plugin_hook(...)` 会校验目标插件是否在 `dependencies` 中声明，并检查 `plugin.api:{target}.{api}` / `plugin.hook:{target}.{hook}` scoped permission；只有 broad `plugin.api` / `plugin.hook` 时会提示补 scoped permission。没有契约目录的旧插件只提示 warning；一旦声明 `contracts:` 或提供契约文件，API/Event/Hook/plugin_api 的 handler、method、required_permission、request/response schema 不一致会作为错误阻断。

`plugin test` 默认做测试计划和静态契约校验，不直接启动 pytest/npm；加 `--run` 后才执行发现到的测试脚本。显式目标必须有对应测试宿主，否则返回失败：

- `plugin test unit` 要求存在 `tests/`。
- `plugin test security` 要求存在 `tests/security/`。
- `plugin test component` 要求 `frontend` 有 lockfile、`package.json` 和 `scripts.test:component`。
- `plugin test e2e` 要求 `scripts.test:e2e`。
- `plugin test a11y` 要求 `scripts.test:a11y`。
- `plugin test all` 对后端-only 或前端-only 插件保持兼容：缺失目标只给 warning/skip，不把未运行的显式目标伪装成通过。

Fake Host 用于 unit/component/contract 级别的快速测试，不启动完整宿主。它提供：

- `host.context()`：生成带 permission、capability、stream、SecretRef、task、audit、approval_execution、notification、object storage、user preferences 的 `ctx`。
- `host.freeze_time()` / `host.seed_random()` / `host.next_uuid()`：固定时间、随机数和 UUID，避免快照测试漂移。
- `host.request()` / `host.event()` / `host.hook_call()` / `host.plugin_api_call()`：生成请求、事件、Hook 和 plugin_api fixture。
- `host.declare_model(...)`、`host.context().data` 和命名空间缓存：提供与真实声明合同一致的内存仓储、事务、CAS、幂等和缓存恢复测试能力，而不是只断言返回值。

权限边界：

- 查看和普通诊断需要 `developPlugins` 或 `managePlugins`。
- 写入型 `api-probe` 需要 `confirm=true`，并额外要求 `managePlugins`。
- debug 写入能力需要插件声明 `plugin.debug`。
- `stream-probe` 和 `storage-probe` 只返回脱敏摘要，不返回 Secret、ticket、预签名 URL 或对象内容。

发布包会生成 SHA-256、SBOM 摘要、source map 索引、供应链扫描摘要和构建元数据。发布包不得包含软链接、特殊文件、路径穿越、开发类型声明、编辑器配置或隐藏的运行时代码下载逻辑；新增权限在安装或升级前必须重新审批。

SDK 打包和宿主上传安装都会执行供应链基线检查：

- zip/tar 路径不得为绝对路径、不得包含 `..`，zip 条目不得是软链接、设备文件、FIFO 或 socket。
- 大于 1 MiB 的 zip 条目压缩比超过 100 时拒绝，避免压缩炸弹。
- 源码中出现 `curl|wget | sh`、`pip install https://...`、`eval(fetch(...))`、`importScripts(http...)` 等高置信运行时代码下载/执行片段时拒绝。
- `package_format: 2` 的前端插件应提交 `package-lock.json`、`pnpm-lock.yaml`、`yarn.lock` 或同类 lockfile；`build.lockfiles` 声明的文件必须真实存在。
- `release --write-metadata` 输出的 metadata 中包含 `sha256`、`signature`、`sbom`、`source_map_index` 和 `supply_chain`，安装/升级链路以这些摘要做权限 diff、签名、SBOM 和可复验 hash 检查。

---

## 3. 插件目录结构

### 3.1 内置插件根与外置插件根（双根目录）

插件源码分布在两个根目录，宿主按双根解析插件目录：

| 根目录 | 归属 | 特点 |
|--------|------|------|
| `src/plugins/` | 内置插件 | 随源码交付、git 跟踪、只读；分组插件位于 `src/plugins/<组>/<插件 id>/`，平铺插件直接位于 `src/plugins/<插件 id>/` |
| `plugins/` | 外置插件 | 用户通过上传压缩包或 Git 安装的插件运行时目录；平铺、gitignore、可写 |

内置根 `src/plugins/` 的当前布局：

```
src/plugins/
  captcha/                        # 分组目录（git 子模块）：captcha-hcaptcha / captcha-recaptcha / captcha-tencent / captcha-traditional / captcha-turnstile
  oauth2/                         # 分组目录（git 子模块）：oauth2-github / oauth2-google / oauth2-microsoft
  message/                        # 分组目录（git 子模块）：message-aliyun-sms / message-feishu / message-smtp / message-wecom
  training/                       # 分组目录（git 子模块）：training-core（含调度器与 Agent 工具子包）/ training-runner-docker / training-runner-venv / training-cvat / training-workspace
  devtools/
    example_plugin/               # 开发样例插件
  2fa-totp/                       # 以下为平铺单插件
  auth-email-code/
  device_patrol/
  duty_records/
  scm-gitea/
  site_watch/
  install-repair-agent/
  _builtin_runtime_profiles.json  # 受信任内置插件注册表
  conftest.py                     # 插件测试共享夹具
```

分组内置插件在 `plugin.yaml` 顶层声明 `group` 字段（值域白名单：`auth`、`message`、`training`、`ops`、`devtools`，声明其他值时清单校验失败），插件管理页按该分组折叠展示：

```yaml
id: captcha-turnstile
name: Turnstile 验证码
group: auth          # 顶层分组声明，仅允许 auth / message / training / ops / devtools
```

外置插件不声明 `group`，由宿主自动归入“自定义”分组。即使外置清单声明了白名单内的合法
`group` 值，宿主也会在列表输出时强制覆盖为“自定义”——分组归属由安装来源决定，不由清单决定。

内置与外置语义：

- 内置插件随源码交付，禁止通过安装/卸载流程覆盖或删除（`delete_plugin` 有内置守卫）；禁用、启用等运行时操作仍然可用。
- 内置插件支持「清除数据」操作（`PluginManager.purge_plugin_data`，API `POST api/plugins/<id>/data/purge`）：自动先禁用（节点侧运行时随禁用通知卸载），按三个清理开关（数据库动态表 / 对象存储 / 本地 data 目录）执行宿主侧清理并销毁 venv；源码目录与插件数据库行保持不动，动态表在下次启用时由 schema 同步重建，结论落 `plugin_lifecycle_run`（`pre_purge` / `post_purge`）。进度经 `GET api/plugins/<id>/data/purge/progress` 轮询。外置插件不开放该入口（清理数据请直接卸载后重装）。
- 上传与 Git 安装一律落入外置根 `plugins/`，并拒绝与内置插件重名。
- 宿主提供 `PluginManager.resolve_plugin_dir(directory_name)` 做双根解析，`discover_all_plugin_dirs()` 汇总两个根的插件目录，`is_builtin_plugin()` 判定内置身份；`PluginLoader.discover_plugin_dirs(root)` 感知分组嵌套目录。settings 中 `BUILTIN_PLUGINS_DIR` 指向内置插件根。

插件测试从主仓根目录运行（插件测试依赖宿主 `src/plugin_sdk`，独立检出分组插件仓库无法单独运行测试）：

```bash
# 分组内置插件
pytest src/plugins/<组>/<插件 id>/tests

# 平铺内置插件
pytest src/plugins/<插件 id>/tests

# 外置插件
pytest plugins/<插件 id>/tests
```

### 3.2 完整目录结构

外置插件的完整目录结构（内置插件的目录内部结构与此一致，只是根目录不同）：

```
plugins/
  your_plugin/
    plugin.yaml              # 插件清单（必须）
    backend/                 # 后端代码（必须）
      __init__.py            # 插件主类（必须）
      handlers.py            # 事件/动作处理器（可选）
      api.py                 # 自定义 API（可选）
      models.py              # 数据模型（可选）
      utils.py               # 工具函数（可选）
    frontend/                # 前端组件（可选）
      index.js               # 组件注册入口（可选）
      MyComponent.vue        # Vue 单文件组件（可选）
    node/                    # 节点端代码（可选）
      handler.py             # 节点动作处理器（可选）
    README.md                # 插件文档（可选）
```

#### 文件访问与升级

插件源码目录只读。随包资源使用 `ctx.resources.read_text("templates/default.txt")` 或 `ctx.resources.read_bytes("assets/icon.png")`，路径相对当前插件根目录，文本编码为 UTF-8，单文件上限为 8 MiB。隐藏路径、旧数据目录、虚拟环境和符号链接不可作为资源读取。

运行数据通过 `ctx.storage.read("state.json")` 和 `ctx.storage.write("state.json", content)` 访问，分别需要 `file.read` 和 `file.write`。宿主将其保存在 `DATA_DIR/plugin-data/<插件 ID>/`。虚拟环境默认位于 `DATA_DIR/plugin-venvs/<插件 ID>/`，可通过 `PLUGIN_VENV_ROOT` 指定独立的绝对目录。旧虚拟环境由宿主按依赖重建。

插件首次加载、Git 升级替换源码及卸载清理前，宿主自动迁移旧版工作数据，无需手动执行升级命令。同一文件系统内直接移动目录，跨文件系统时先复制到临时目录，完成后再发布。多个进程同时启动时按插件串行迁移。新旧数据冲突、链接或不支持的特殊文件会阻止该插件迁移，宿主不会覆盖已有数据。可选用 `python3 manage.py migrate_plugin_files` 预检。上传包和 Git 仓库不得携带运行数据。

Python 测试可通过 `src.tests.plugin_modules.plugin_paths_for(__file__)` 定位当前插件，或通过 `plugin_paths(plugin_id)` 按标识定位。前端使用 `@plugin/` 引用本插件的 `frontend/`，测试还可用 `@plugin-root/` 和 `@plugin-tests/` 引用本插件根目录和测试目录。

### 3.3 最小目录结构

```
plugins/
  your_plugin/
    plugin.yaml              # 必须
    backend/
      __init__.py            # 必须
```

---

## 4. 插件清单 (plugin.yaml)

### 4.1 必填字段

| 字段 | 类型 | 描述 |
|------|------|------|
| `id` | string | 插件唯一标识，仅允许字母、数字、下划线和连字符 |
| `name` | string | 插件显示名称 |
| `version` | string | 版本号，语义化版本格式 |

### 4.2 可选字段

下表汇总 `plugin.yaml` 支持的可选字段。完整字段白名单见 `src/plugin_sdk/tools/manifest.py:15` 的 `KNOWN_MANIFEST_FIELDS`；未知字段会产生 `manifest_unknown_field` 警告。必填字段为 `id`、`name`、`version`。

| 字段 | 类型 | 描述 |
|------|------|------|
| `author` | string | 作者 |
| `description` | string | 插件描述 |
| `icon` | string/object | 插件图标，支持 MDI/Emoji/图片/SVG/字体图标（详见 §4.7） |
| `group` | string | 顶层插件分组，仅允许 `auth`、`message`、`training`、`ops`、`devtools`（值域白名单校验）；插件管理页按该分组折叠展示。外置插件不声明 `group`，宿主自动归入“自定义”分组（详见 §3.1） |
| `i18n` | object | 插件本地化资源声明 |
| `usage_guide` | string/object | 插件使用说明，支持 i18n；会在详情和协议确认弹窗中展示 |
| `agreements` | list | 插件自定义协议、隐私说明、风险说明或使用限制；必要项需用户同意后才能安装/启用/升级 |
| `permissions` | list | 请求的权限列表 |
| `permission_requirements` | list | 权限要求说明（用于审批 UI） |
| `permission_items` | list | 插件用户权限项定义，必须声明 `permission.define` |
| `permission_presets` | list | 角色权限预设，必须声明 `permission.define` |
| `default_role_grants` | object | 内置权限组的默认授权，形如 `{user: [plugin.self.*.read]}`；只能授予本插件命名空间，见 §权限项 |
| `dependencies` | list | 插件依赖，启用和加载当前插件前必须启用必需依赖 |
| `events` | list | 事件订阅定义 |
| `node_actions` | list | 节点动作定义（详见 §7） |
| `frontend` | list | 前端组件定义，支持 page、widget、dashboard、menu_item、tab、app_bar 等类型 |
| `config_entry` | object | 插件统一配置页面入口，可选 Vue3 页面，必须声明 `frontend.component` |
| `dashboard_modules` | list | 仪表盘模块声明（`frontend` 中 `type: dashboard` 会自动注册） |
| `host_slots` | list | 宿主槽位贡献声明，必须声明 `frontend.component` |
| `api_routes` | list | API 路由定义 |
| `websocket_routes` | list | WebSocket 路由定义，必须声明 `ws.route` |
| `plugin_apis` | list | 暴露给其他插件调用的内部 API，必须声明 `plugin.api` |
| `plugin_hooks` | list | 暴露给其他插件触发的内部 Hook，必须声明 `plugin.hook` |
| `scheduler_jobs` | list | 周期任务声明，必须声明 `plugin.scheduler.register` + `worker.enqueue` |
| `cluster_actions` | list | 集群动作提供者声明，`provider_class` 必须以 `<plugin_id>.backend.` 开头 |
| `management_commands` | list | 暴露给 `manage.py` 的管理命令，`module` 必须为 `backend.management.commands.<name>` |
| `database_models` | list | 插件自有数据库模型定义，必须声明 `database.write` |
| `cache_namespaces` | list | 类型化逻辑缓存命名空间，固定键字段、TTL、值上限、敏感性和恢复策略 |
| `retired_plugin_contracts` | list | 内置插件接替声明，在接替方加载时迁移旧表、权限和审批记录（详见 4.11.1） |
| `agent_tools` | list | Agent 工具模块声明，在插件加载时注册，卸载时注销（详见 4.11.2） |
| `system_services` | object | 已声明的系统固定客户端及其操作，`{service: [{operation, purpose}]}` |
| `settings` | list | 插件设置项定义，必须声明 `setting.define` |
| `audit_actions` | list | 插件审计项定义，必须声明 `audit.define` |
| `storage` | object | 插件对象存储配额：`bucket_quota_bytes`、`max_object_bytes`、`allowed_content_types`、`retention_days`；必须声明 `plugin.storage.*` |
| `telemetry_access` | list | 允许读取的 TDengine 超级表与作用域，必须声明 `plugin.telemetry.read` |
| `telemetry_write` | list | 允许写入的 TDengine 指标流，必须声明 `plugin.telemetry.write` |
| `network` | object | 受控 HTTP 出口声明，包含 `egress` 列表；必须声明 `network.access` |
| `node_scope` | object | 节点作用域约束 |
| `node_bundle` | object | 节点端插件 bundle 声明：`path`、`permissions`、`runtime_capabilities`（详见 §13） |
| `docs` | object | 系统文档目录注册，详见 §1.3 |
| `runtime` | object | 运行时 profile 选择，详见 §4.8 |
| `lifecycle` | list | 安装时生命周期阶段声明：`pre_install`/`post_install`/`pre_upgrade`/`post_upgrade`/`pre_disable`/`post_disable`/`pre_uninstall`/`post_uninstall` |
| `capabilities` | object | 宿主能力版本要求，例如 `realtime: ">=1"`、`preferences: ">=1"`、`storage: ">=1"`、`devtools: ">=1"` |
| `build` | object | 构建声明，例如 `lockfiles: [frontend/package-lock.json]` |
| `contracts` | object | 契约目录声明：`api`、`events`、`hooks`、`plugin_api` |
| `test` | object | 测试目录声明：`unit`、`component`、`contract`、`e2e` |
| `auto_enable` | bool | 安装后是否自动启用（默认 false） |
| `install` | object | 安装行为声明 |
| `sandbox` | object | 沙箱配置声明 |
| `disable_sandbox` | bool | 禁用沙箱保护（⚠️ 高风险，需要用户确认；等价于 `runtime.profile: trusted_builtin`） |
| `provides_runner_kinds` | list | 插件提供的 runner 类型 |
| `bootstrap_auth_adapter` | bool | 是否作为内置认证适配器在系统启动同步与首装安装时自动启用（仅宿主信任清单内的内置 ID 生效） |
| `security_matrix` | object | 插件安全矩阵声明 |
| `boundary_tokens` | list | 边界标识声明，用于边界检查白名单审计 |
| `test_placement` | string | 测试归属，仅允许 `plugin_only` |
| `test_fixture` | bool | 是否为测试夹具插件，要求 `test_placement: plugin_only` |
| `llm_connector` / `llm_connectors` | object/list | LLM 连接器声明 |
| `manifest_version` | string | manifest schema 版本 |
| `api_version` | int | API 主版本，当前为 `2`；要求同时声明 `sdk_version: "^4.0"`（过渡期接受 `^3.0`） |
| `sdk_version` | string | SDK 版本约束，API v2 下为 `^4.0`（过渡期接受 `^3.0`） |
| `host_version` | string | 宿主版本约束，例如 `>=2.4 <3.0` |
| `package_format` | int | 包格式版本，当前为 `2` |
| `permissions_defined` | list | `permission_items` 的兼容别名，新插件应使用 `permission_items` |
| `usage` | string/object | `usage_guide` 的兼容别名，新插件应使用 `usage_guide` |
| `database_access` | list | 已废弃；API v2 下禁止使用，改用 `database_models` |
| `cache_keys` | list | 已废弃；API v2 下禁止使用，改用 `cache_namespaces` |

> 字段白名单见 `src/plugin_sdk/tools/manifest.py:15` 的 `KNOWN_MANIFEST_FIELDS`。未列入白名单的字段会产生 `manifest_unknown_field` 警告。API v2（`api_version: 2`）下 `database_access` 与 `cache_keys` 会被拒绝（`apps/plugin/core/manifest_v2.py:28`）。

### 4.3 完整示例

```yaml
id: my_plugin
name: 我的插件
version: 1.0.0
author: 开发者
description: 一个功能完整的示例插件

usage_guide:
  zh-CN: 启用后请先进入插件配置页面填写令牌。
  en: Configure tokens on the plugin settings page before use.

agreements:
  - id: privacy
    type: privacy
    version: "1"
    required: true
    title:
      zh-CN: 隐私说明
      en: Privacy Notice
    summary:
      zh-CN: 插件会向第三方服务发起请求
      en: This plugin sends requests to a third-party service
    content:
      zh-CN: 插件会按管理员配置向第三方 API 发送请求，请确认已获得用户授权。
      en: The plugin sends requests to a third-party API according to administrator configuration.
    url: https://example.com/privacy

permissions:
  - permission: event.subscribe
    purpose: { zh-CN: 订阅系统事件 }
    effect: { zh-CN: 插件可以在事件发生时执行处理逻辑 }
  - permission: event.publish
    purpose: { zh-CN: 发布插件事件 }
    effect: { zh-CN: 其他插件或系统组件可以收到插件事件 }
  - permission: event.define
    purpose: { zh-CN: 定义插件自有事件 }
    effect: { zh-CN: 系统会登记插件事件名和载荷说明 }
  - permission: plugin.api
    purpose: { zh-CN: 暴露和调用跨插件 API }
    effect: { zh-CN: 已声明依赖且已审批的插件可以调用这些 API }
  - permission: plugin.hook
    purpose: { zh-CN: 暴露和触发跨插件 Hook }
    effect: { zh-CN: 已声明依赖且已审批的插件可以参与插件扩展点 }
  - permission: node.action
    purpose: { zh-CN: 注册插件节点动作 }
    effect: { zh-CN: 节点端可以接收插件定义的动作 }
  - permission: node.action.critical
    purpose: { zh-CN: 注册需要签名的关键节点动作 }
    effect: { zh-CN: 节点端会按关键动作策略校验签名 }
  - permission: api.route
    purpose: { zh-CN: 注册插件 API 路由 }
    effect: { zh-CN: 已授权用户可以通过 /api/plugins/{id}/... 访问插件 API }
  - permission: frontend.component
    purpose: { zh-CN: 注册插件配置或通用前端组件 }
    effect: { zh-CN: 管理端可以加载插件提供的前端组件 }
  - permission: frontend.page
    purpose: { zh-CN: 注册插件页面 }
    effect: { zh-CN: 管理端菜单可以展示插件页面入口 }
  - permission: frontend.dashboard
    purpose: { zh-CN: 注册首页仪表盘模块 }
    effect: { zh-CN: 用户可以在首页添加插件仪表盘组件 }
  - permission: database.read
    purpose: { zh-CN: 读取插件声明的数据模型 }
    effect: { zh-CN: 插件可以通过声明式仓储读取自有模型 }
  - permission: cache.read
    purpose: { zh-CN: 读取插件缓存 }
    effect: { zh-CN: 插件可以读取其缓存命名空间内的数据 }
  - permission: cache.write
    purpose: { zh-CN: 写入插件缓存 }
    effect: { zh-CN: 插件可以写入 manifest cache_namespaces 声明的逻辑命名空间 }
  - permission: setting.define
    purpose: { zh-CN: 定义插件设置项 }
    effect: { zh-CN: 管理端会展示插件设置 schema }
  - permission: setting.read
    purpose: { zh-CN: 读取插件设置 }
    effect: { zh-CN: 插件可以读取 plugin.<id> 命名空间设置 }
  - permission: setting.write
    purpose: { zh-CN: 写入插件设置 }
    effect: { zh-CN: 插件可以更新 plugin.<id> 命名空间设置 }
  - permission: permission.define
    purpose: { zh-CN: 定义插件用户权限项 }
    effect: { zh-CN: 管理员可以把插件权限分配给角色或权限组 }
  - permission: audit.define
    purpose: { zh-CN: 定义插件审计动作 }
    effect: { zh-CN: 审计日志可以识别插件动作类型 }
  - permission: audit.write
    purpose: { zh-CN: 写入插件审计日志 }
    effect: { zh-CN: 插件操作会写入审计记录 }
  - permission: network.access
    purpose: { zh-CN: 调用第三方 API }
    effect: { zh-CN: 插件可以向管理员配置的外部服务发起请求 }
  - permission: package.install
    purpose: { zh-CN: 安装插件 Python 依赖 }
    effect: { zh-CN: 系统会在插件隔离依赖目录中安装 requirements.txt 声明的包 }

dependencies:
  - common_plugin
  - id: metrics_plugin
    version: ">=1.0.0"
    optional: false

settings:
  - key: enabled
    label: 启用自动同步
    description: 控制插件是否执行自动同步任务
    type: bool
    default: true
    ui:
      component: switch
      order: 10
  - key: threshold
    label: 告警阈值
    type: int
    default: 80
    verify: '^(100|[1-9]?[0-9])$'
    ui:
      component: number
      order: 20

permission_items:
  - permission: view
    translate: 查看我的插件
    description: 允许用户访问我的插件页面和 API

audit_actions:
  - action: 同步数据
    module: 任务
    description: 插件执行数据同步时记录

cache_namespaces:
  - name: sync_state
    operations: [get, set, add, delete]
    key_fields:
      - { name: project_id, type: uuid }
      - { name: generation, type: int, minimum: 1 }
    default_ttl_seconds: 300
    max_ttl_seconds: 900
    max_value_bytes: 4096
    sensitive: false
    loss_tolerance: acceptable
    recovery: rerun_sync

events:
  - name: node.online
    description: 节点上线事件
    handler: on_node_online
  - name: my_plugin:custom_event
    description: 自定义事件
    handler: on_custom_event

node_actions:
  - name: ping
    description: 测试节点连通性
    handler: on_node_ping
    needs_signature: true
  - name: get_info
    description: 获取节点信息
    handler: on_node_get_info
    needs_signature: true

frontend:
  - name: MyPage
    type: page
    entry: MyPage.vue
    route: /plugins/my-plugin
    menu_title: 我的插件
    menu_icon: extension
    menu_order: 100
    props:
      title: 我的插件页面
  - name: MyDashboardWidget
    type: dashboard
    entry: MyDashboardWidget.vue
    title: 我的插件概览
    icon: mdi-view-dashboard-outline
    required_permission: plugin.my_plugin.view
    dashboard:
      default_size: medium
      min_size: small
      allowed_sizes: [small, medium, large, wide]
      order: 100
    props:
      apiBase: /api/plugins/my_plugin

config_entry:
  name: MyConfig
  entry: MyConfig.vue
  title: 我的插件配置
  icon: settings
  required_permission: changeSettings
  props:
    title: 我的插件配置

api_routes:
  - path: hello
    handler: api_hello
    methods:
      - GET
  - path: data
    handler: api_data
    methods:
      - GET
      - POST

plugin_apis:
  - name: get_status
    handler: plugin_get_status
    description: 返回当前插件状态

plugin_hooks:
  - name: before_sync
    handler: plugin_before_sync
    description: 同步前 Hook
```

### 4.4 用户协议、风险说明与使用说明

插件可以通过 `usage_guide` 声明使用说明，通过 `agreements` 声明需要用户阅读和确认的协议、隐私说明、风险说明或使用限制。所有文本字段都支持字符串或 i18n 对象。

```yaml
usage_guide:
  zh-CN: 启用后请先配置访问令牌。
  en: Configure an access token before using this plugin.

agreements:
  - id: privacy                 # 必须唯一，仅允许字母、数字、下划线、连字符和点
    type: privacy               # agreement / privacy / risk / usage，也可自定义
    version: "2"                # 协议版本变更后，用户需要重新同意
    required: true              # 默认 true；false 表示可选说明，不会阻止启用
    title:
      zh-CN: 隐私说明
      en: Privacy Notice
    summary:
      zh-CN: 插件会访问第三方服务
      en: The plugin accesses a third-party service
    content:
      zh-CN: 插件会将管理员配置的请求发送到第三方 API。
      en: The plugin sends configured requests to a third-party API.
    url: https://example.com/privacy
```

系统会在以下操作前校验必要协议：

- 从目录加载或启用插件。
- 上传压缩包安装。
- Git 安装或 Git 升级。

若存在未同意的必要协议，API 返回 `status: 5`、`code: PLUGIN_AGREEMENT_REQUIRED`，并带回 `data.agreements` 与 `data.usage_guide`。前端会展示确认弹窗，用户同意后调用：

```http
POST /api/plugins/{plugin_id}/agreements/accept
```

请求体：

```json
{
  "agreement_ids": ["privacy"]
}
```

系统记录的是协议 ID 对应的版本号。开发者更新 `version` 后，已安装用户需要重新同意该协议才能继续启用或升级插件。

### 4.5 插件依赖与插件间调用

`dependencies` 用于声明插件之间的生命周期依赖。插件 B 声明依赖插件 A 后，系统会在启用或加载 B 前检查 A 是否已启用，并尽量先加载 A。禁用 A 时，如果仍有已启用插件依赖 A，会被拒绝。

当 A 从不可用状态重新启用时，系统会查询所有“数据库状态为已启用、但运行时尚未加载”的必需依赖者，并按依赖拓扑顺序自动重载它们。该恢复只重试运行时缺失的插件，不会重复调用已正常加载插件的 `on_enable()`；单个依赖者重载失败只记录其自身错误，不会回滚 A。权限审批、协议确认、版本约束和沙箱确认仍在每个依赖者重载前重新校验，系统不会自动授予权限或绕过安全门禁。

```yaml
dependencies:
  - plugin_a
  - id: plugin_c
    version: ">=1.2.0"
    optional: false
```

依赖项支持字符串简写，也支持对象格式：

| 字段 | 类型 | 描述 |
|------|------|------|
| `id` | string | 依赖插件 ID |
| `version` | string | 可选版本约束，支持 `>=`、`<=`、`==`、`>`、`<` 或精确版本 |
| `optional` | bool | 是否可选；可选依赖不会阻止当前插件启用 |

插件不能直接 import 其他插件后端模块。插件间协作必须通过 `plugin_apis` / `plugin_hooks` 暴露受控入口，并且调用方必须在 `dependencies` 中声明目标插件。

```yaml
permissions:
  - permission: plugin.api
    purpose: 暴露和调用跨插件 API
    effect: 已声明依赖且已审批的插件可以调用这些 API
  - permission: plugin.hook
    purpose: 暴露和触发跨插件 Hook
    effect: 已声明依赖且已审批的插件可以参与这些 Hook

dependencies:
  - plugin_a

plugin_apis:
  - name: get_status
    handler: plugin_get_status
    description: 返回状态

plugin_hooks:
  - name: before_sync
    handler: plugin_before_sync
    description: 同步前回调
```

跨插件 `plugin_api` / `plugin_hook` 的入口参数必须先进入本插件本地的
serializer/parser/validator，再调用 service/use-case。默认拒绝未知字段，
不要直接信任 `payload.get(...)` 取出的自由结构；复杂 payload 应使用冻结
`dataclass` 或等价不可变 DTO 保存已校验结果。Agent 类插件的
`invoke_operation` Hook 也遵循同一规则：顶层 payload 只允许声明字段，
`operation_id`、`args`、`actor_context` 等字段类型错误或出现额外字段时必须
fail-closed，并记录可审计错误。

`PluginService.host_open_realtime_stream()` 与
`host_issue_stream_subscription_ticket()` 接受 SDK `ActorContext`，也接受经过
字段校验的映射（`user_id`、`is_superuser`、`allowed_nodes`）。插件不得导入
`apps.plugin.*` 宿主内部 DTO；宿主 SDK 会在能力边界把映射转换为冻结 DTO。
实时流注册由宿主写入 `sm:plugin:realtime-stream:*` 共享缓存，Worker 打开的
流可由 Django/API 进程签发订阅票据。浏览器使用 SSE 时，插件必须以
`transport="sse"` 打开流，并直接使用宿主签发的完整 ticket URL，禁止自行
改写路径或把 WS ticket 拼接成 SSE 地址。

前端从 `@tenon/plugin-sdk` 导入 `PluginStreamClient`，传入插件 ID、流 ID、`transport: 'sse'` 和通过注入 HTTP 客户端读取票据的 `fetchTicket`。公共客户端负责退避重连；切换资源或组件卸载时调用 `close()`，关闭后到达的票据与旧传输事件不会重新建立订阅。插件负责解析所属流的领域消息、限制显示缓存，以及展示加载、断流和重试状态，错误提示不得作为业务日志写入正文。

由一个插件产生、但由另一个插件拥有和查询的对象，必须通过目标插件公开的
`plugin_api` 交付。禁止把本插件对象存储键当作“共享路径”交给另一个插件
读取，因为 `plugin/<plugin_id>/` 对象命名空间是硬隔离边界。

### 4.6 设置、权限和审计定义

插件定义项会被系统同步到全局设置、权限和审计日志体系，但必须位于插件自己的命名空间内。

**设置项 `settings`**

```yaml
permissions:
  - permission: setting.define
    purpose: 定义插件设置项
    effect: 管理端会展示插件设置 schema
  - permission: setting.read
    purpose: 读取插件设置
    effect: 插件可以读取 plugin.my_plugin 命名空间设置
  - permission: setting.write
    purpose: 写入插件设置
    effect: 插件可以写入 plugin.my_plugin 命名空间设置

settings:
  - key: enabled              # 自动归一化为 plugin.my_plugin.enabled
    label: 启用功能
    type: bool                # str / int / float / bool / list / dict
    default: true
    verify: ''                # 可选，正则表达式
    use_verify: false         # 可选，默认按 verify 是否存在决定
    ui:
      component: switch       # text / number / switch / select / textarea
      order: 10
```

插件设置只能使用 `plugin.<plugin_id>.<name>` 或短名 `<name>`，不能覆盖 `base.*`、`security.*` 等核心设置。设置会出现在系统设置接口 `/api/settings/` 和 `/api/settings/schema` 中，前端按 section `plugin.<plugin_id>` 展示。

**统一配置入口 `config_entry`**

插件可以选择提供一个 Vue3 配置页面。管理端会通过统一接口发现入口，并把它作为“插件自身配置”的入口展示；没有声明 `config_entry` 的插件仍然可以只使用 `settings` 自动表单。设置中心会把所有插件拥有的内容统一聚合到“插件配置”分组：`settings` 自动表单段（section 键 `plugin.<plugin_id>`，段标题取插件显示名，i18n 键 `plugin.<plugin_id>.name`）与 `config_entry` 配置页并列展示，不再散落在宿主设置分组中。

```yaml
permissions:
  - permission: frontend.component
    purpose: 注册插件配置入口
    effect: 管理端可以加载插件配置页面
  - permission: setting.define
    purpose: 定义插件设置项
    effect: 管理端会展示插件设置 schema
  - permission: setting.read
    purpose: 读取插件设置
    effect: 配置页可以读取插件当前配置
  - permission: setting.write
    purpose: 写入插件设置
    effect: 配置页可以保存插件配置

settings:
  - key: enabled
    label: 启用功能
    type: bool
    default: true

config_entry:
  name: MyPluginConfig          # Vue 组件名
  entry: MyPluginConfig.vue     # frontend/ 下的 .vue/.js/.ts 文件
  title: 我的插件配置
  title_key: plugin.my_plugin.config.title   # 可选：标题 i18n 键（插件语言包），命中时优先渲染
  icon: settings
  required_permission: changeSettings
  # 可选：配置组件运行时编译所需的宿主模块白名单（如 vue-i18n、pinia）
  frontend_dependencies: [vue-i18n]
  props:
    title: 我的插件配置
```

配置页建议使用统一配置接口读写插件自己的设置：

```text
GET /api/plugins/{plugin_id}/config
PUT /api/plugins/{plugin_id}/config
```

`GET` 返回当前插件的 `entry`、`schema` 和 `values`。`PUT` 只接受该插件命名空间内的设置值，可提交短字段：

```json
{
  "values": {
    "enabled": true
  }
}
```

也可提交完整 section：

```json
{
  "plugin.my_plugin": {
    "enabled": true
  }
}
```

`required_permission` 默认是 `changeSettings`，也可以写成插件自定义用户权限，例如 `plugin.my_plugin.configure`。自定义权限需要先通过 `permission_items` 声明，并由管理员分配到权限组。

**权限项 `permission_items`**

```yaml
permissions:
  - permission: permission.define
    purpose: 定义插件用户权限
    effect: 管理员可以把插件权限分配给角色或权限组

permission_items:
  - permission: view          # 自动归一化为 plugin.my_plugin.view
    translate: 查看我的插件
    description: 允许访问我的插件功能
```

插件权限项是"用户权限"，用于权限组分配或插件 API 路由的 `required_permission`。它不会授予插件运行时能力，也不会绕过 `permissions` 中声明的插件权限。`permission.define` 属于中风险权限，需要管理员审批。

权限标签和说明支持语言映射，`risk_level` 可声明为 `read`、`write`、`admin` 或 `danger`。权限项注册到宿主 LP 权限目录后，由宿主统一处理组继承、显式拒绝、上下文与有效期，插件不得缓存用户授权结论。

宿主以合并 Hook 声明后的有效清单同步权限；从有效清单移除的权限会在同一事务内停用并更新权限目录版本，提交后失效缓存，回滚则保留原目录。磁盘 YAML 快照仅做新增和更新，不能据此删除 Hook 动态声明的权限。插件无需自行刷新权限缓存。

**角色权限预设 `permission_presets`**

插件可以把常见角色组合注册到角色管理页面，供管理员一键应用。预设只是一组用户权限编码的快捷选择，不会自动给任何用户授权，也不会授予插件运行时能力。

```yaml
permissions:
  - permission: permission.define
    purpose: 定义插件用户权限和角色预设
    effect: 管理员可以把插件权限按预设分配给角色

permission_items:
  - permission: project.read
    translate: 查看项目
    description: 允许查看项目
  - permission: job.submit
    translate: 提交任务
    description: 允许提交任务

permission_presets:
  - key: operator              # 自动归一化为 plugin.my_plugin.operator
    title:
      zh-CN: 插件操作员
      en: Plugin Operator
    description:
      zh-CN: 查看项目并提交任务
      en: View projects and submit jobs
    icon: mdi-run-fast
    order: 30
    permissions:
      - project.read           # 自动归一化为 plugin.my_plugin.project.read
      - job.submit
```

约束：

- 声明 `permission_presets` 必须同时声明 `permission.define`。
- `key` 必须位于本插件命名空间；写 `operator` 会归一化为 `plugin.<plugin_id>.operator`。
- `permissions` 只能引用本插件 `permission_items` 已声明的用户权限，禁止引用核心权限或其他插件权限。
- `permission_prefixes` 只能匹配本插件命名空间内的已声明权限。
- `title` / `description` 应至少提供 `zh-CN` 和 `en`，也可以使用前端已有 i18n key。

**默认角色授权 `default_role_grants`**

插件可以声明内置权限组（`user` / `operator` / `admin` 等）应默认获得的权限节点；插件加载、启用或升级时宿主会补齐缺失节点。它适合“安装后开箱可读”的能力；项目成员关系仍由插件自己的数据授权校验，不会被绕过。

```yaml
default_role_grants:
  user:
    - plugin.my_plugin.*.read
  operator:
    - plugin.my_plugin.job.submit
```

约束：

- 节点表达式必须以 `plugin.<plugin_id>.` 开头，禁止授予核心权限、其他插件权限或通配 `*` 根。
- 只作用于 `builtin=True` 的内置权限组；未知或自定义组会告警跳过。
- 只增补不删除管理员手工配置；插件卸载/禁用时宿主按插件命名空间清理对应节点。
- 授权是声明式默认值，重复加载保持幂等；不要用它表达临时授权或按用户授权。

**审计项 `audit_actions`**

```yaml
permissions:
  - permission: audit.define
    purpose: 定义插件审计动作
    effect: 审计日志可以识别插件动作类型
  - permission: audit.write
    purpose: 写入插件审计日志
    effect: 插件关键操作会写入审计记录

audit_actions:
  - action: 同步数据
    module: 任务              # 自动归一化为 插件:my_plugin/任务
    description: 插件同步任务审计
```

插件只能写入自己注册过的审计动作，模块会被限制在 `插件:<plugin_id>` 命名空间下。

### 4.7 插件图标

插件图标支持多种格式，可在 `plugin.yaml` 中声明。

#### 字符串简写

```yaml
# MDI 图标（默认）
icon: mdi-puzzle-outline

# MDI 带前缀
icon: mdi:mdi-shield-check

# Emoji
icon: "🎮"

# 图片 URL
icon: https://example.com/icon.png
```

#### 对象格式（完整控制）

```yaml
# Emoji + 背景色
icon:
  type: emoji
  value: "🔒"
  background: "#4CAF50"

# 自定义图片
icon:
  type: image
  url: https://example.com/icon.png

# SVG
icon:
  type: svg
  value: '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path d="..."/></svg>'

# 字体图标 (Font Awesome 等)
icon:
  type: font
  class: fas fa-shield-alt
  background: "#2196F3"
```

#### 图标类型

| 类型 | 字段 | 说明 |
|------|------|------|
| `mdi` | `value` | Material Design Icons 名称，如 `mdi-puzzle-outline` |
| `emoji` | `value`, `background` | Emoji 字符，可选背景色（HEX） |
| `image` | `url` | 图片 URL（支持 HTTPS 和 data: URI） |
| `svg` | `value` | 内联 SVG 代码 |
| `font` | `class`, `background` | 字体图标 CSS 类名，可选背景色 |

#### 前端使用

```vue
<template>
  <PluginIcon :icon="plugin.icon" :size="32" />
</template>

<script setup>
import PluginIcon from '@/components/common/PluginIcon.vue'
</script>
```

### 4.8 运行时 Profile（runtime）

`runtime` 字段控制插件代码的执行环境，由 `apps/plugin/core/runtime_profiles.py` 根据插件声明的权限自动选择。开发者通常不需要手动指定；只有需要强制提升或降级隔离级别时才显式声明。

```yaml
runtime:
  profile: in_process_restricted
  execution_timeout_seconds: 1900
```

`execution_timeout_seconds`（1–3600）用于放宽该插件所有沙箱调用的单次执行超时。
默认值为 30 秒，只适合短调用；需要跨节点等待分钟级准备动作（例如在目标节点
创建 venv 并安装大依赖）的插件必须显式声明，并与调用方的等待上限保持一致，
否则宿主会在节点仍在执行时先判定沙箱超时。未声明时加载器会清除该插件之前
的放宽值，恢复默认超时。

可选 profile 值：

| Profile | 执行环境 | 适用场景 |
|---------|----------|----------|
| `manifest_only` | 不加载后端代码 | 纯 manifest 声明插件（例如只暴露前端组件或仅作为依赖占位） |
| `in_process_restricted` | 宿主进程内沙箱执行 | 默认 profile，绝大多数第三方插件 |
| `worker_isolated` | 独立 worker 进程 | 注册了 worker handler 或长任务的插件 |
| `container_isolated` | 容器隔离 | 需要独立文件系统与资源上限的插件 |
| `trusted_builtin` | 等价于 `disable_sandbox: true` | 仅限受信内置插件；第三方插件不得使用 |

`runtime.profile == trusted_builtin` 与 `disable_sandbox: true` 等价（`apps/plugin/core/loader.py:68-69`），仍需要 `sandbox.disable` 权限和用户在安装/启用时显式确认。

### 4.9 安装时生命周期阶段（lifecycle）

`lifecycle` 字段声明插件在安装/升级/禁用/卸载时希望被宿主记录的阶段。manifest 可声明的阶段名由 `src/plugin_sdk/tools/manifest.py:213` 的 `LIFECYCLE_PHASES` 冻结，共 7 个：

- `pre_install` / `post_install`
- `pre_upgrade` / `post_upgrade`
- `pre_disable` / `post_disable`
- `pre_uninstall`

宿主在异步卸载完成后还会额外记录一行 `post_uninstall`（`apps/plugin/core/manager.py:3410`），但该阶段不在 `LIFECYCLE_PHASES` 冻结集合内，manifest 不得声明 `post_uninstall`，否则 `validate` 会返回 `lifecycle_phase_invalid`。

```yaml
lifecycle:
  - pre_install
  - post_install
  - pre_upgrade
  - post_upgrade
```

这些阶段由宿主在 `PluginManager` 中记录为 `PluginLifecycleRun` 行（`apps/plugin/models.py:392`），不会调用插件 Python 代码。运行时生命周期 Hook（`on_load` / `on_enable` / `on_disable` / `on_unload`）仍然由 `@plugin.lifecycle(...)` 装饰器注册，详见 §5.2。

### 4.10 受控出口与存储声明

`network` 声明插件允许发起的受控 HTTP 出口，`storage` 声明插件对象存储配额，`telemetry_access` / `telemetry_write` 声明 TDengine 读写范围。这些都是 manifest 级别的声明式约束，由宿主在加载时校验，并在运行时通过对应的 `ctx.*` 能力执行。

```yaml
permissions:
  - permission: network.access
    purpose: 调用第三方 API
    effect: 插件可以向 manifest 声明的外部服务发起请求
  - permission: plugin.storage.write
    purpose: 写入插件对象存储
    effect: 插件可以上传文件到自己的 S3存储 命名空间
  - permission: plugin.telemetry.read
    purpose: 读取节点遥测时序数据
    effect: 插件可以查询声明的 TDengine 超级表
  - permission: plugin.telemetry.write
    purpose: 写入插件指标流
    effect: 插件可以把自定义指标写入声明的 TDengine 流

network:
  egress:
    - name: github_api
      schemes: [https]
      hosts: [api.github.com]
      methods: [GET]
      allow_private_network: false
      timeout_seconds: 15
      purpose: 拉取仓库元数据

storage:
  bucket_quota_bytes: 1073741824
  max_object_bytes: 104857600
  allowed_content_types: [application/octet-stream, application/json]
  retention_days: 30

telemetry_access:
  - super_table: st_node_usage
    scope: { kind: plugin }
  - super_table: st_node_accelerator
    scope: { kind: plugin }

telemetry_write:
  - stream: plugin_my_plugin_metric
```

`telemetry_access.super_table` 只能取 `st_node_usage`、`st_node_cpu_core`、`st_node_network`、`st_node_accelerator`、`st_node_accelerator_process`、`st_plugin_metric`。

### 4.11 周期任务声明（scheduler_jobs）

插件可以在 manifest 中声明周期任务，由宿主独立调度器执行。声明 `scheduler_jobs` 必须同时声明 `plugin.scheduler.register` 和 `worker.enqueue` 权限。

```yaml
permissions:
  - permission: plugin.scheduler.register
    purpose: 注册周期任务
    effect: 调度器会按声明周期触发任务
  - permission: worker.enqueue
    purpose: 把周期任务投递到 worker
    effect: 任务会在独立 worker 进程中执行

scheduler_jobs:
  - id: nightly_sync
    schedule:
      cron:
        hour: 2
        minute: 0
        day_of_week: "*"
    task_type: my_plugin.sync
    payload: { source: nightly }
    single_instance: true
  - id: heartbeat
    schedule:
      interval_seconds: 60
    task_type: my_plugin.heartbeat
    payload: {}
    single_instance: true
```

`schedule` 支持 `interval_seconds` 或 `cron`（`hour` / `minute` / `day_of_week`）。`single_instance: true` 会使用分布式锁，避免多个调度进程同时触发同一任务。

### 4.11.1 退役插件接替声明（retired_plugin_contracts）

内置插件可在 manifest 声明已退役内置插件的数据接替关系。宿主在接替插件通过加载审批、物化目标表之后，注册运行时能力之前执行接替。接替插件已停用时，旧数据保留到管理员启用接替插件。

```yaml
retired_plugin_contracts:
  - retired_plugin_ids: [old-plugin-id]
    # 旧表按主键搬入接替插件声明的表，校验后按外键依赖删除旧表
    legacy_table_prefixes:
      - old: plugin_old_plugin_id_
        new: plugin_current_plugin_id_
    legacy_secret_ref_columns:
      - table: job_binding
        column: secret_ref
    # 改写用户直授与权限组节点
    permission_node_prefix_rewrites:
      - old: plugin.old-plugin-id.
        new: plugin.current-plugin-id.
      - old: old.domain.
        new: plugin.current-plugin-id.old.domain.
    # Guard 决策/授权/outbox/覆盖/确认/请求记录的 kind 前缀改写
    guard_kind_prefix_rewrites:
      - old: plugin:old-plugin-id/
        new: plugin:current-plugin-id/
```

升级前结束持有退役插件有效密钥的作业，再停掉旧版本的 Panel、Worker 和 Scheduler。目标表缺失、同一主键存在不同内容或审批记录冲突时，加载报错并保留待处理记录。成功后删除旧插件行、旧 Agent 工具模块和生命周期记录。外置插件清单中的接替声明不执行。

`legacy_secret_ref_columns` 使用逻辑表名和列名，随旧表迁移改写退役插件的 `plugin-secret://` 历史引用。仍持有有效密钥的插件需要先完成关联作业。

### 4.11.2 Agent 工具模块声明

`agent_tools` 声明一个工具模块，`module_id` 使用插件 ID。`hook_name` 必须是插件已声明的 Hook，`provider` 必须是通过插件处理函数注册表暴露的零参数函数，返回 SDK 的 `AgentToolModuleDeclaration`。同时在 `system_services.agent_tools` 声明 `module.register`，并为各个工具声明所需的宿主权限和审批要求。

```yaml
agent_tools:
  - module_id: my-plugin
    hook_name: invoke_operation
    provider: build_agent_tool_module
```

### 4.12 WebSocket 路由声明与连接存续期鉴权

插件 WebSocket 路由在 `websocket_routes` 中声明（需 `ws.route` 权限）。除 `path` / `consumer` / `required_permission` 外，可声明 `resource_scope` 与 `resource_param`，让宿主在握手前按具体资源判定：

```yaml
websocket_routes:
  - path: terminal
    consumer: backend.ws.TerminalConsumer
    required_permission: node.terminal.connect
    resource_scope: node          # node | node_group
    resource_param: node_uuid     # 缺省 node_uuid / group_id，也可放在查询串
```

`resource_scope` 只接受 `node`、`node_group`；声明其它值会在加载时被拒绝，避免写错的声明被静默当成“无作用域”。

已建立的连接不会只在握手时判一次：宿主对每个入站帧与每次出站推送按 5 秒节流重查当前用户、当前组成员关系、账号启用状态与资源权限，任一失效立即以关闭码 `4003` 收口，撤销后的入站帧不交给 Consumer、出站数据不回传。插件因此不能把“连接时已授权”当作长期凭证，也不能把敏感数据缓存在客户端后假定仍然有效。

---

## 5. 后端开发

### 5.0 插件 SDK

第三方插件必须通过独立 SDK 包导入公共 API，不要直接导入 `util.*`、`apps.*`、`django.*` 或 `apps.plugin.base` 等宿主模块。当前包名为 `src.plugin_sdk`，该包只包含协议客户端、类型定义、装饰器和测试桩，不依赖 Django settings 或核心 ORM。

SDK 3 写法：

```python
from src.plugin_sdk import Plugin


plugin = Plugin("my_plugin")


@plugin.handler("on_node_online")
async def on_node_online(ctx, event):
    ctx.log.info("节点上线", node=event.data.get("uuid"))


@plugin.handler("api_hello")
def api_hello(ctx, request):
    return ctx.http.success({"message": "hello"})
```

适配器类插件（如验证码、二次验证、OAuth2、LLM 连接器）必须通过 `src.plugin_sdk.services.*` 暴露的服务接口注册自己，不要直接导入 `apps.core.*` 注册表。SDK 服务会在宿主可信边界内访问 core 注册表，插件代码本身仍运行在沙箱限制下：

```python
from src.plugin_sdk.services.captcha import register_adapter


def on_load(self):
    register_adapter({
        "id": "my-captcha",
        "name": "My Captcha",
        "type": "widget",
        "plugin_id": self.plugin_id,
        "verify_hook": "verify",
    })
```

#### SDK 模块

| 模块 | 内容 | 示例 |
|------|------|------|
| `src.plugin_sdk` | `Plugin`、冻结 DTO、请求与响应工具 | `Plugin("my-plugin")`、`resp_ok(...)` |
| `ctx.users` | 已声明的最终用户资料读取 | `ctx.users.get_current_profile()` |
| `ctx.data` | 已声明插件模型的受限仓储 | `ctx.data.repository("Record")` |
| `ctx.cache` | 已声明逻辑缓存命名空间 | `ctx.cache.namespace("state")` |

SDK 导入本身不授予能力。每个系统服务操作、模型操作和缓存操作都必须在 API v2 manifest 中声明，并通过管理员审批；旧兼容 API 不属于新插件接口。

### 5.1 声明式生命周期

生命周期、路由、事件、Hook 和 Plugin API 均通过模块本地 `Plugin` 声明对象注册。它们只能使用调用时注入的 `ctx`，不能保存宿主模型、Redis 客户端或内部服务对象：

```python
from src.plugin_sdk import Plugin, resp_ok


plugin = Plugin("my-plugin")


@plugin.lifecycle("enable")
def on_enable(ctx):
    ctx.log.info("plugin enabled")


@plugin.route("health", methods=["GET"], required_permission="plugin.my-plugin.read")
def health(ctx, request):
    return resp_ok(data={"ok": True})
```

### 5.2 生命周期 Hook

生命周期 Hook 通过独立 SDK 的 `Plugin` 声明对象注册。

| Hook | 触发时机 | 用途 |
|------|----------|------|
| `on_load()` | 插件首次加载或重载时 | 初始化资源、注册事件、注册路由 |
| `on_unload()` | 插件卸载时 | 清理资源、保存状态 |
| `on_enable()` | 插件启用时 | 启动功能、订阅事件 |
| `on_disable()` | 插件禁用时 | 停止功能、取消订阅 |

插件通过 `host_register_worker_handler()` 注册的处理器由 SDK 记录所有权，宿主在
`on_disable()` / `on_unload()` 生命周期结束时自动注销。插件不得直接导入
`apps.workers.task_queue` 注册或删除处理器，也不需要在自身代码中维护宿主全局
handler 表。其他事件、调度任务、本地服务和节点 TCP relay 同样由对应 Port 按
`plugin_id` 追踪并在卸载时兜底清理。

### 5.3 事件 Hook

事件必须在 manifest 中声明，并用 `@plugin.handler(...)` 绑定处理器：

| Hook | 触发时机 | 声明权限 |
|------|----------|----------|
| `on_node_online(event)` | 节点上线 | `event.subscribe` |
| `on_node_offline(event)` | 节点下线 | `event.subscribe` |
| `on_node_alarm(event)` | 节点告警 | `event.subscribe` |
| `on_node_alarm_resolved(event)` | 告警解除 | `event.subscribe` |
| `on_node_info_updated(event)` | 节点信息更新 | `event.subscribe` |
| `on_node_usage_updated(event)` | 使用率更新 | `event.subscribe` |
| `on_user_login(event)` | 用户登录 | `event.subscribe` |
| `on_user_logout(event)` | 用户注销 | `event.subscribe` |
| `on_setting_changed(event)` | 设置变更 | `event.subscribe` |
| `on_plugin_loaded(event)` | 插件加载 | `event.subscribe` |
| `on_plugin_unloaded(event)` | 插件卸载 | `event.subscribe` |
| `on_group_created(event)` | 集群创建 | `event.subscribe` |
| `on_group_updated(event)` | 集群更新 | `event.subscribe` |
| `on_group_deleted(event)` | 集群删除 | `event.subscribe` |
| `on_command_start(event)` | 集群命令开始 | `event.subscribe` |
| `on_command_output(event)` | 集群命令输出 | `event.subscribe` |
| `on_command_complete(event)` | 集群命令完成 | `event.subscribe` |
| `on_file_distribution_created(event)` | 文件分发任务创建 | `event.subscribe` |
| `on_file_download_success(event)` | 节点文件下载成功 | `event.subscribe` |
| `on_file_download_failure(event)` | 节点文件下载失败 | `event.subscribe` |

使用方式：

```python
@plugin.handler("on_node_online")
async def on_node_online(ctx, event):
    ctx.log.info("节点上线", node=event.data.get("uuid"))


@plugin.handler("on_custom_event")
async def on_custom_event(ctx, event):
    ctx.log.info("收到自定义事件", payload=event.data)
```

### 5.4 便利 API 方法

SDK 3 通过 `ctx.<api>` 提供固定、类型化且按 manifest 裁剪的宿主能力。未声明能力、原始宿主对象、ORM 和直接 HTTP 客户端均不可见。

#### 5.4.1 节点操作

| 方法 | 权限 | 说明 |
|------|------|------|
| `send_to_node(uuid, action, data)` | `node.command` | 向指定节点发送动作 |
| `get_nodes(online_only=False)` | `node.info` | 获取节点列表 |
| `get_node(uuid)` | `node.info` | 获取单个节点信息 |
| `get_node_usage(uuid)` | `node.info` | 获取节点实时使用率 |
| `get_node_events(uuid, **filters)` | `node.info` | 查询节点事件 |
| `create_node_event(uuid, type, desc, level)` | `node.command` | 创建节点事件 |
| `get_node_alarm(uuid)` | `node.info` | 获取节点告警设置 |
| `set_node_alarm(uuid, settings)` | `node.command` | 设置节点告警 |
| `get_node_performance(uuid, start, end, device)` | `node.info` | 获取历史性能数据(TDengine) |
| `get_node_processes(uuid)` | `node.info` | 获取节点进程列表 |
| `kill_node_process(uuid, pid)` | `node.command` | 终止节点进程 |

```python
def on_load(self):
    # 获取所有在线节点
    nodes = self.get_nodes(online_only=True)

    # 获取单个节点
    node = self.get_node('uuid-here')

    # 向节点发送动作
    await self.send_to_node('uuid-here', 'custom_action', {'key': 'value'})

    # 获取节点实时使用率
    usage = self.get_node_usage('uuid-here')

    # 获取节点事件
    events = self.get_node_events('uuid-here', page=1, page_size=20)

    # 创建节点事件
    self.create_node_event('uuid-here', 'custom_event', '自定义事件描述', 'Info')

    # 获取/设置告警
    alarm = self.get_node_alarm('uuid-here')
    self.set_node_alarm('uuid-here', {
        'enable': True,
        'cpu': {'enable': True, 'threshold': 90},
        'memory': {'enable': True, 'threshold': 85},
    })

    # 获取历史性能数据（TDengine）
    perf = self.get_node_performance('uuid-here', '2024-01-01', '2024-01-02', 'cpu')

    # 获取进程列表 & 终止进程
    processes = self.get_node_processes('uuid-here')
    self.kill_node_process('uuid-here', pid=1234)
```

#### 5.4.2 集群管理

| 方法 | 权限 | 说明 |
|------|------|------|
| `get_group(group_id)` | `group.read` | 获取集群信息 |
| `get_groups(page, page_size, search)` | `group.read` | 获取集群列表 |
| `get_group_nodes(group_id)` | `group.read` | 获取集群内节点 |
| `create_group(name, desc, leader_id, node_uuids, rules)` | `group.manage` | 创建集群 |
| `update_group(group_id, ...)` | `group.manage` | 更新集群 |
| `delete_group(group_id)` | `group.manage` | 删除集群 |

```python
def on_load(self):
    # 获取集群列表
    groups = self.get_groups(page=1, page_size=20)

    # 创建集群
    group = self.create_group(
        name='新集群',
        description='测试集群',
        leader_id=1,
        node_uuids=['uuid-1', 'uuid-2'],
    )

    # 更新集群
    self.update_group(group.id, name='更新后的集群')

    # 删除集群
    self.delete_group(group.id)
```

#### 5.4.3 集群控制

| 方法 | 权限 | 说明 |
|------|------|------|
| `execute_command(group_id, shell, base_path)` | `command.execute` | 当前兼容层：通过宿主集群命令服务执行命令，统一经过命令禁用列表、审批、队列、审计和事件链路 |
| `get_command_info(task_uuid, actor_context)` | `command.read` | 获取命令任务信息；必须携带宿主传入的调用者上下文 |
| `get_command_node_results(task_uuid, actor_context)` | `command.read` | 获取节点执行结果；按调用者可访问节点组过滤 |
| `get_command_result(task_uuid, actor_context)` | `command.read` | 获取命令输出内容；无上下文或跨组访问时返回空结果 |

```python
def on_load(self):
    # 当前兼容写法：执行集群命令，必须经过宿主权限、审批和审计
    task_uuid = self.execute_command('group-id', 'ls -la /tmp')

    # 获取命令信息；actor_context 由宿主 API、Hook 或 Agent 调用链传入
    info = self.get_command_info(task_uuid, actor_context=actor_context)

    # 获取各节点执行结果
    results = self.get_command_node_results(task_uuid, actor_context=actor_context)

    # 获取命令输出
    output = self.get_command_result(task_uuid, max_lines=1000, actor_context=actor_context)
```

目标 SDK 写法：

```python
task_uuid = ctx.cluster.commands.execute(group_id="group-id", shell="ls -la /tmp")
```

#### 5.4.4 集群分发

| 方法 | 权限 | 说明 |
|------|------|------|
| `create_distribution_task(group_id, files, receive_directory)` | `file.distribute` | 创建文件分发任务 |
| `get_distribution_task(task_uuid)` | `file.read` | 获取分发任务详情 |
| `get_distribution_tasks(page, page_size)` | `file.read` | 获取分发任务列表 |

```python
def on_load(self):
    # 创建分发任务
    task_uuid = self.create_distribution_task(
        group_id=1,
        files=[{'file_name': 'app.tar.gz', 'hash': 'sha256...'}],
        receive_directory='/opt/apps',
    )

    # 获取任务详情
    task = self.get_distribution_task(task_uuid)

    # 获取任务列表
    tasks = self.get_distribution_tasks(page=1, page_size=20)
```

#### 5.4.5 数据存储

设置项固定写在 manifest 的 `settings` 中，运行时通过 `ctx.settings` 读取。缓存必须声明为逻辑命名空间；插件不能生成物理 Redis key、枚举 key 或自行选择无限 TTL。

```yaml
cache_namespaces:
  - name: sync_state
    operations: [get, set, delete]
    key_fields:
      - { name: project_id, type: uuid }
    default_ttl_seconds: 60
    max_ttl_seconds: 300
    max_value_bytes: 4096
    loss_tolerance: recoverable
    recovery: rebuild_from_repository
    sensitive: false
```

```python
from src.plugin_sdk import CacheKey


def refresh_summary(ctx, project_id: str, summary: dict):
    enabled = bool(ctx.settings.get("enabled", True))
    if not enabled:
        return
    namespace = ctx.cache.namespace("sync_state")
    namespace.set(
        key=CacheKey({"project_id": project_id}),
        value=summary,
        ttl_seconds=60,
    )
```

敏感命名空间使用宿主主密钥加密。缓存丢失只能按 manifest 的 `recovery` 重新构建，不能把缓存当持久业务事实；事务内也不得读写缓存。

#### 5.4.6 权限与审计

| 方法 | 权限 | 说明 |
|------|------|------|
| `register_permission(permission, translate, description)` | `permission.define` | 注册插件用户权限项 |
| `register_audit_action(action, module, description)` | `audit.define` | 注册插件审计项 |
| `write_audit(user, action, module, content)` | `audit.write` | 写入已注册审计项 |

```python
def on_load(self):
    self.register_permission('view', '查看我的插件', '允许访问插件页面')
    self.register_audit_action('同步数据', '任务', '插件同步任务审计')

def run_sync(self, user):
    # 写入前必须已经注册相同 action/module
    self.write_audit(user, '同步数据', '任务', '同步完成')
```

插件用户权限会自动归一化为 `plugin.<plugin_id>.<permission>`，审计模块会自动归一化为 `插件:<plugin_id>/<module>`。

#### 5.4.7 插件间 API / Hook

| 方法 | 权限 | 说明 |
|------|------|------|
| `register_plugin_api(name, handler, description)` | `plugin.api` | 注册供其他插件调用的内部 API |
| `call_plugin_api(plugin_id, api_name, *args, **kwargs)` | `plugin.api` | 调用依赖插件的内部 API |
| `register_plugin_hook(name, handler, description)` | `plugin.hook` | 注册供其他插件触发的 Hook |
| `trigger_plugin_hook(plugin_id, hook_name, *args, **kwargs)` | `plugin.hook` | 触发依赖插件的 Hook |
| `context.get_dependencies()` | - | 获取当前插件声明的依赖 |
| `context.depends_on(plugin_id)` | - | 判断当前插件是否依赖目标插件 |

```python
from src.plugin_sdk import plugin_api, plugin_hook


@plugin_api(name="get_status")
def get_status(ctx, payload):
    return {"healthy": True, "plugin_id": ctx.plugin_id}


@plugin_hook(name="before_sync")
def before_sync(ctx, payload):
    return {"accepted": True, "payload": payload}


def consume_provider(ctx):
    status = ctx.plugins.call_api("provider_plugin", "get_status", {})
    ctx.plugins.trigger_hook("provider_plugin", "before_sync", {"source": ctx.plugin_id})
    return status
```

`plugin.api` 和 `plugin.hook` 只允许走注册表调用，不能绕过沙箱直接访问其他插件对象或模块。调用方必须同时满足：

1. 自身声明对应权限。
2. 目标插件已启用并已加载。
3. `dependencies` 中声明了目标插件，除非调用自身暴露的 API / Hook。
4. 跨插件调用具体 API/Hook 时，需要审批 scoped permission，例如 `plugin.api:provider_plugin.get_status` 或 `plugin.hook:provider_plugin.*`。

#### 5.4.8 数据库操作

API v2 / SDK 3 只提供声明式数据仓储。沙箱会阻止插件导入 `django.db`、`django.apps`、宿主模型、其他插件模型或数据库客户端；插件也不能获得 Django 模型、`QuerySet`、SQL、表达式或任意表名。

**插件自有模型**

在 `plugin.yaml` 声明 `database_models` 后，宿主编译固定字段、操作、过滤、排序、作用域、关系和并发合同，并在插件启用/加载链路同步自有表结构。插件不得加入全局 `INSTALLED_APPS`，也不得依赖 Django migrations 执行插件表结构变更。安装和登记只做安全检查、manifest 校验和文件落盘；未启用插件不得导入后端、注册模型、同步表结构或初始化缓存。

插件动态模型变化时，宿主会按最终模型定义自动同步表结构，并在 `backend/plugin_migrations/` 下生成类 Django 的迁移记录文件：

```python
PLUGIN_ID = "my_plugin"
DEPENDENCIES = ["0001_auto_20260709_120000"]
OPERATIONS = [{"operation": "add_field", "model": "Task", "field": "status"}]
PLUGIN_MODEL_STATE = [...]
```

这些文件用于审计、代码评审和版本追踪，不会被 Django `manage.py migrate` 扫描执行。自动迁移受系统设置 `plugin.database_migration_timeout_seconds` 控制，超时会中断本次插件加载/热重载并回滚运行时快照。可通过 `plugin.auto_generate_migrations_enabled` 关闭迁移文件生成，但不建议在开发环境关闭。

```yaml
permissions:
  - permission: database.read
    purpose: 读取巡检记录
    effect: 插件可以读取自己的巡检记录表
  - permission: database.write
    purpose: 写入巡检记录
    effect: 插件可以创建和维护自己的巡检记录表

database_models:
  - name: Record
    table: records
    fields:
      user_id:
        type: int
        index: true
      title:
        type: str
        max_length: 256
      created_at:
        type: datetime
        auto_now_add: true
      version: { type: int, default: 1 }
      idempotency_key: { type: str, max_length: 128, unique: true }
    indexes:
      - fields: [created_at]
        name: my_plugin_record_created_idx
    access:
      operations: [get, list, create, update, delete]
      readable_fields: [id, user_id, title, created_at, version]
      writable_fields: [user_id, title]
      filters:
        id: [eq, in]
        user_id: [eq]
      ordering: [created_at, id]
      max_page_size: 100
      scope: { kind: plugin }
      concurrency:
        version_field: version
        idempotency_field: idempotency_key
    relations: []
```

```python
from src.plugin_sdk import CreateRecord, DataQuery, DataSort, RecordKey, UpdateRecord


def create_record(ctx, *, user_id: int, title: str, idempotency_key: str):
    return ctx.data.repository("Record").create(
        CreateRecord({"user_id": user_id, "title": title}),
        idempotency_key=idempotency_key,
    )


def list_records(ctx):
    return ctx.data.repository("Record").list(
        DataQuery(
            ordering=(DataSort("created_at", "desc"), DataSort("id", "desc")),
            page_size=20,
        )
    )


def rename_record(ctx, record_id: int, *, version: int, title: str):
    return ctx.data.repository("Record").update(
        RecordKey(record_id),
        UpdateRecord({"title": title}),
        expected_version=version,
    )
```

支持字段类型：`auto`、`int`、`bigint`、`float`、`bool`、`str`、`text`、`datetime`、`date`、`json`。常用字段选项包括 `max_length`、`null`、`default`、`primary_key`、`index`、`unique`、`auto_now_add`。模型级别支持 `indexes`、`unique_together` 和 `constraints`；`constraints` 目前支持唯一约束。

```yaml
database_models:
  - name: Image
    table: images
    fields:
      image_hash:
        type: str
        max_length: 256
        unique: true
  - name: RecordImage
    table: record_images
    fields:
      record_id: int
      image_id: int
    unique_together:
      - record_id
      - image_id
```

**关系、事务与系统数据**

跨模型读取只能沿 `database_models[].relations` 冻结的正向或反向关系进行，最多展开两段；目标模型的作用域、字段、过滤、排序和返回预算会再次校验。多个本地写入必须使用 `ctx.data.transaction()`，并从 transaction 获取仓储。网络、缓存、事件、审计、邮件、对象存储、Worker 入队和节点命令等外部副作用只能在事务成功退出后执行。

核心系统数据不能通过泛型数据库入口读取。使用 manifest 已声明并经审批的固定系统客户端，例如 `ctx.users`、`ctx.nodes`、`ctx.command`、`ctx.storage`；跨插件数据只能通过目标插件公开的 Plugin API、Hook 或事件合同访问。不存在自由 SQL 或“只读 ORM”例外。

```python
def create_record_and_outbox(ctx, *, user_id: int, title: str, key: str):
    with ctx.data.transaction() as transaction:
        record = transaction.repository("Record").create(
            CreateRecord({"user_id": user_id, "title": title}),
            idempotency_key=key,
        )
        transaction.repository("Outbox").create(
            CreateRecord({"event_type": "my_plugin.record.created", "record_id": record.id}),
            idempotency_key=f"{key}:outbox",
        )
    ctx.tasks.enqueue("my_plugin", "publish_outbox", {"record_id": record.id})
    return record
```

#### 5.4.9 网络请求

网络访问属于高风险能力。插件不能直接 import `requests`、`socket` 或其他网络库，只能使用 manifest 声明并经审批的 `ctx.network` 固定目标；宿主按声明的 host、scheme、method、超时、响应大小和重定向策略执行。

| 方法 | 权限 | 说明 |
|------|------|------|
| `ctx.network.get(target, **kwargs)` | 精确网络目标权限 | 向 manifest 固定目标执行 GET |
| `ctx.network.post(target, **kwargs)` | 精确网络目标权限 | 向 manifest 固定目标执行 POST |
| `ctx.network.request(method, target, **kwargs)` | 精确网络目标权限 | 在声明允许的方法集合内请求 |

```python
# target 名称和允许的方法必须在 manifest 中固定
response = ctx.network.get("example-api", path="/data")
created = ctx.network.post("example-api", path="/submit", json={"key": "value"})
```

目标写法：

```python
def send_message(ctx, body):
    # "notify-webhook" 是 manifest 中声明的网络出口名称
    return ctx.network.post("notify-webhook", json=body, timeout=5)
```

每次调用都会注入不可变的 SDK `ctx`。插件身份、最终用户、请求 ID 和已裁剪能力由宿主绑定，插件不能覆盖。固定事件、节点动作、路由、Plugin API/Hook、前端入口、设置、权限和审计动作都在 manifest 中声明；代码只实现对应 handler。

### 5.5 SDK 固定客户端

`ctx` 是 SDK 在调用插件 handler 时注入的 `PluginContext`（`src/plugin_sdk/context.py:1033`），是一个冻结 dataclass，所有能力都通过 `_gateway.call(operation, ...)` 路由到宿主 Port。插件不能保存宿主模型、Redis 客户端或内部服务对象，只能使用调用时注入的 `ctx`。

下表汇总当前 `PluginContext` 暴露的全部能力属性（`context.py:1040-1099`）：

| 属性 | 类型 | 关键方法 | 说明 |
|------|------|----------|------|
| `ctx.log` | `_LogApi` | `debug/info/warning/error/exception` | 结构化日志，自动脱敏 |
| `ctx.settings` | `_SettingsApi` | `get(key, default)`、`set(key, value)` | 读写 `plugin.<id>.*` 命名空间设置 |
| `ctx.permissions` | `_PermissionsApi` | `check(user_id, permission)` | 最终用户权限校验 |
| `ctx.capabilities` | `_CapabilitiesApi` | `available(name, version)`、`require(name, version)` | 宿主能力版本检查 |
| `ctx.errors` | `_ErrorsApi` | `permission()`、`validation()`、`conflict()`、`rate_limit()`、`unavailable()` | 异常工厂，返回 `PluginError` 子类 |
| `ctx.network` | `_NetworkApi` | `request(method, egress, ...)`、`get(egress)`、`post(egress)` | 受控 HTTP 出口，只允许 manifest 声明的 egress |
| `ctx.plugins` | `_PluginsApi` | `call_api`、`call_api_async`、`call_api_delegated`、`trigger_hook`、`trigger_hook_async` | 跨插件 API / Hook |
| `ctx.scm` | `_ScmApi` | `register_provider`、`unregister_provider`、`call(operation, payload)` | 中性 SCM Provider 注册与调用 |
| `ctx.storage_accounting` | `_StorageAccountingApi` | `register_provider`、`unregister_provider`、`call(operation, payload)` | 存储核算 Provider |
| `ctx.runners` | `_RunnersApi` | `resolve(kind)` | Runner 类型解析 |
| `ctx.events` | `_EventsApi` | `publish`、`publish_strict`、`subscribe`、`subscribe_once`、`unsubscribe` | 事件总线 |
| `ctx.audit` | `_AuditApi` | `write(user, action, module, content)` | 写入插件审计日志 |
| `ctx.http` | `_HttpApi` | `success`、`fail`、`error`、`file_response` | HTTP 响应构造 |
| `ctx.storage` | `_StorageApi` | `read`、`write`、`exists`、`ensure_dir` | 插件私有数据目录 |
| `ctx.workspace` | `_WorkspaceApi` | `tempdir(prefix)` | 临时目录上下文管理器 |
| `ctx.object_storage` | `_ObjectStorageApi` | `presigned_get/put`、`temporary_credentials`、`head`、`read`、`read_range`、`write`、`compose`、`sha256`、`delete`、`list`、`upload_file`、`download_to_tempfile` | S3存储 对象存储 |
| `ctx.smtp` | `SmtpClient` | 系统固定客户端 | 邮件发送 |
| `ctx.scheduler` | `_SchedulerApi` | `list_jobs`、`register_job(spec)`、`unregister_job(job_id)` | 调度任务管理 |
| `ctx.users` | `UsersClient` | `get_summaries(user_ids)`、`get_current_profile()`、`list_visible`、`check_permissions` | 系统固定客户端 |
| `ctx.container_images` | `_ContainerImagesApi` | `list_ready(search, architecture, limit)` | 宿主已发布容器镜像 |
| `ctx.auth` | `_AuthApi` | `issue_tokens(user_id, username)`、`has_two_factor(user_id)`、`two_factor_state(user_id)`、`verify_two_factor(user_id, code)` | 认证 |
| `ctx.realtime` | `_RealtimeApi` | `send_group`（async）、`send_group_sync` | 实时消息推送 |
| `ctx.stream` | `_StreamApi` | `open`、`push`、`close`、`ticket` | 插件实时流（WS/SSE） |
| `ctx.pagination` | `_PaginationApi` | `paginate(queryset, request, ...)` | 分页工具 |
| `ctx.user_preferences` | `_UserPreferencesApi` | `list`、`get`、`set`、`delete` | 当前用户偏好（自动隔离到本插件） |
| `ctx.tasks` | `_TasksApi` | `enqueue`、`status`、`cancel` | 任务队列 |
| `ctx.workers` | `_WorkersApi` | `enqueue`、`register_handler`、`register_terminal_failure_handler`、`unregister_handler`、`list_handlers` | Worker 队列 |
| `ctx.cache` | `CacheClient` | `namespace(name)` | 已声明逻辑缓存命名空间 |
| `ctx.nodes` | `NodesClient` | 系统固定客户端 | 节点信息 |
| `ctx.groups` | `_GroupsApi` | `get`、`list`、`nodes` | 集群管理 |
| `ctx.packages` | `_PackagesApi` | `build_wheelhouse` | 隔离依赖打包 |
| `ctx.command` | `_CommandApi` | `execute_on_node`、`get_command_handle`、`stream_command_output`、`read_command_output` | 节点命令执行 |
| `ctx.artifacts` | `_ArtifactsApi` | `request_upload`、`get_upload_status` | 节点产物上传 |
| `ctx.webhooks` | `_WebhooksApi` | `validate_url`、`deliver` | 出站 Webhook |
| `ctx.messages` | `_MessagesApi` | `send`、`send_email` | 站内消息 |
| `ctx.notifications` | `_NotificationsApi` | `send`、`toast(user_id, message, level)` | 通知中心 |
| `ctx.secrets` | `_SecretsApi` | `store`、`store_many`、`claim`、`describe`、`resolve`、`resolve_many`、`delete`、`delete_many`、`delete_claim` | 宿主密钥（按引用注入） |
| `ctx.files` | `_FilesApi` | `read`、`write`、`exists`、`request_download`、`request_upload` | 受控文件 Port |
| `ctx.debug` | `_DebugApi` | `event(event_type, data)`、`source_index_for_exception(exc)` | 调试事件与源码定位 |
| `ctx.lifecycle` | `_LifecycleApi` | `record(lifecycle, status, idempotency_key, metadata, error_message)` | 插件生命周期记录 |
| `ctx.ops` | `_OpsApi` | `execute_cluster_command`、`execute_command`、`get_command_result`、`list_command_history`、`create_node`、`update_node`、`set_node_auth_restrictions`、`reset_node_token`、`delete_node`、`create_file_distribution`、`distribute_artifact`、`dispatch_node_file_action`、`dispatch_docker_action`、`dispatch_node_action`、`get_node_operation_result`、`complete_node_operation` | 节点/集群运维操作 |
| `ctx.help` | `_HelpApi` | `search(user_id, query, language, limit)` | 系统文档检索 |
| `ctx.data` | `DataClient` | `repository(name)`、`transaction()` | 已声明插件模型仓储 |
| `ctx.approval_execution` | `ApprovalExecutionClient` | 系统固定客户端 | 插件委托审批（Guard） |
| `ctx.business_approval` | `BusinessApprovalClient` | `request`、`status`、`decide` | 插件自有业务审批（`plugin:<id>/<kind>` Guard 类型） |
| `ctx.node_install` | `NodeInstallClient` | 系统固定客户端 | 节点安装 |
| `ctx.node_maintenance` | `NodeMaintenanceClient` | 系统固定客户端 | 节点维护 |
| `ctx.node_system_operations` | `NodeSystemOperationClient` | 系统固定客户端 | 节点系统操作 |
| `ctx.node_system_management` | `NodeSystemManagementClient` | 系统固定客户端 | 节点系统管理 |

插件自有业务审批使用 `ctx.business_approval`：先在 `plugin.yaml` 的 `guard.kinds` 声明短名，用 `@guard.executor` 注册执行器；`request(BusinessApprovalRequest(kind=..., ...))` 把审批落到宿主补全的 `plugin:<id>/<kind>`。`status(approval_id, any_requester=...)` 读取状态，`decide(approval_id, approved=..., note=..., step_up_token=...)` 以当前最终用户身份投票。审批通过后由 Guard outbox 直接调用插件执行器，不再提供周期轮询或 `mark_resumed`；执行器返回成功/失败即写入最终结果，长任务可返回 `accepted` 并通过 `guard.report_result` 后续回报。插件需要声明 `plugin.guard.kind` 权限，归属插件与请求者由宿主调用上下文校验。

通用 Runtime 原请求取消与缺席读取见 [Runtime 启动取消契约](runtime-start-cancellation.md)。`runtime.control.cancel_start` 仅限显式授权的后台 Worker，`runtime.lease.absence` 只核对调用插件拥有资源的未释放租约；过期不等于已回收，调用方仍需保存原请求并按业务操作版本应用响应。

保留源的短期凭据副本使用 [Secret 委托保留源契约](secret-delegation-retained-copy.md)。固定目标和期限参与签名；首次接受锁定一致的源事实，活动副本重放不依赖当前源，接收方必须保存完整 claim 身份进行条件回收。

同一插件、同一命名空间的有界批处理使用 `ctx.secrets.store_many(namespace, key, items, expires_at=...)`、`resolve_many(namespace, key, keys)`、`delete_many(namespace, key, keys)`；`items` 为 `(键, 值)` 二元组组成的元组，`keys` 为键元组。每批允许 1–256 个不同键，单项 UTF-8 内容最多 64 KiB，批量写入和读取总量最多 8 MiB。宿主从可信调用上下文绑定 owner，仍需声明并获批相应的 `plugin.secret.read` / `plugin.secret.write`。写入及审计在同一事务中提交；批量删除仅作用于调用插件未认领的位置，已认领内容须按 claim 契约回收。不要把返回的明文、请求参数或异常上下文写入日志。批处理受宿主限流，调用方应按可重试错误恢复；需要跨多批发布完整内容时，最后单独发布完整性清单。

`ctx.secrets.claim(..., allow_reclaim=False)` 与 `host_claim_secret` 的同名选项禁止重新激活已撤销或过期的位置，必须传精确布尔值。默认 `True` 保留可轮换位置的行为；活动认领的精确重放仍幂等。条件删除仍需原 claim token、ID 和 generation。选择不可重用位置的调用方应先持久化位置意图，再认领；取消先于认领时可在同位置认领无敏感内容的占位值并条件撤销，从而阻止迟到的不可重认领请求。占位值不得覆盖已有活动密钥，冲突时必须读取真实认领身份后按条件清理。

辅助方法与属性：`ctx.plugin_id`、`ctx.plugin_dir`、`ctx.is_api_v2`、`ctx.call_capability(operation, *args)`、`ctx.has_permission(permission)`、`ctx.explicit_permissions`、静态方法 `ctx.db_paginator()` / `ctx.param_validator()`。

#### 5.5.1 Workspace Runtime 停机预警（新）

`ctx.call_capability("workspace_runtime.control.stop_notice", request)` 用于在 Workspace 即将被停止前向扩展端推送 120 秒倒计时预警。要求声明 `workspace.runtime.control` 权限。`request` 必须包含 `request_id` / `idempotency_key` / `workspace_id` / `lease_id` / `fencing_epoch` / `placement_version` / `reason` / `countdown_seconds`，返回 `{"notified": bool}`。

```python
def on_workspace_stop(ctx, request):
    result = ctx.call_capability("workspace_runtime.control.stop_notice", {
        "request_id": request.request_id,
        "idempotency_key": request.request_id,
        "workspace_id": request.workspace_id,
        "lease_id": request.lease_id,
        "fencing_epoch": request.fencing_epoch,
        "placement_version": request.placement_version,
        "reason": "lease_expired",
        "countdown_seconds": 120,
    })
    return result
```

#### 5.5.2 后台长任务超时与离线依赖包构建

调度回调只提交任务。耗时执行使用 `plugin-execution`，资源回收使用 `plugin-cleanup`。这两个队列由多个插件共享，分别消费。注册时的 `lane` 必须与投递队列一致，任务名称必须属于当前插件。注册需要 `worker.handler` 权限，投递需要 `worker.enqueue` 权限。

```python
self.host_register_worker_handler(
    "my_plugin.build_env", self.build_env, timeout_seconds=3600, lane="plugin-execution"
)
self.host_enqueue_task("plugin-execution", "my_plugin.build_env", {"build_id": build_id})
```

运行时加载或启用尚未结束时，已鉴权的动态 API 请求可能收到 HTTP 503 和 `Retry-After`。客户端应按响应头延后重试。写入操作必须使用稳定的业务幂等键，避免重试产生重复副作用。

默认 Worker 和选择 `plugin-scheduler` 的独立 Worker 会同时消费两个队列。嵌入式 Worker 如果已选中调度队列，会在现有消费者之外补齐缺少的执行和清理线程，最多增加两个线程。

- **调整后台任务超时**：插件沙箱默认执行超时为 30 秒。对于耗时较长的后台任务，可在注册 Worker 处理函数时通过 `timeout_seconds` 放宽限制（有效范围 60–3600 秒）：

  ```python
  ctx.workers.register_handler("my_plugin.build_env", handle_build, timeout_seconds=3600)
  ```

- **构建离线依赖包（wheelhouse）**：需要把 `requirements.txt` 中的依赖预先下载为本地 `.whl` 包时，可调用 `ctx.packages.build_wheelhouse(...)`：
  - 需先在 `plugin.yaml` 中申请 `package.install` 权限；
  - `requirements_path` 与 `wheel_dir` 必须位于当前插件的数据目录内；
  - 支持传入 `on_output(stream, text)` 回调，用于实时接收 `pip` 下载日志；
  - 离线或弱网环境下，可在宿主环境变量 `PLUGIN_PIP_FIND_LINKS` 中指定预置轮子目录（多个目录用 `;` 分隔），构建时会优先使用本地包，缺失部分再从镜像源下载。

  ```python
  from pathlib import Path

  ctx.storage.write("requirements.txt", ctx.resources.read_text("requirements.txt"))
  result = ctx.packages.build_wheelhouse(
      requirements_path=str(Path(ctx.storage.ensure_dir()) / "requirements.txt"),
      wheel_dir=ctx.storage.ensure_dir("wheelhouse"),
      python_version="3.11",
      timeout_seconds=3600,
      on_output=lambda stream, text: ...,
  )
  ```

#### 5.5.3 后台命令执行身份

调度任务、Worker 等没有最终用户的场景下，`ctx.command.execute_on_node(...)` 不允许伪造用户身份（例如借管理员 ID 代跑）。宿主把这类调用归一为插件自己的系统执行身份 `SystemActorContext(plugin_id=...)`：

- 节点访问按可信插件 invocation 与已获批权限裁决，不走任何用户 ACL 旁路。
- 审计记为不需要操作者的后台动作 `plugin.command.execute_node_background`，内容为插件、节点与动作类型，不写伪造用户。
- 返回句柄的归属记为 `owner_ref` 引用（`plugin:<plugin_id>` 或 `user:<id>`）；后续 `get_command_handle` / `read_command_output` / `stream_command_output` 必须传同一归属，否则视为跨归属读取并拒绝。

```python
def handle_nightly_job(ctx, payload):
    handle = ctx.command.execute_on_node(payload["node_uuid"], "uname -a")
    # 后台上下文里归属自动解析为本插件，无需也不允许 impersonate 用户
    result = ctx.command.read_command_output(handle.handle_id)
    return {"exit_code": result.exit_code}
```

需要读回“由某个真实用户发起”的命令输出时，必须持有该用户身份的委托调用上下文，不得自行传入、拼接或猜测用户 ID。

### 5.6 受控本地 HTTP 服务
需要嵌入 TensorBoard、Notebook 等插件自带 Web UI 时，禁止插件直接导入
`subprocess`、`socket`、`requests`，也禁止把领域进程启动逻辑写进宿主。应申请
通用的 `plugin.local_service.manage` Port：宿主只负责隔离启动、环回代理和生命周期
清理，插件仍拥有业务路由、认证票据和状态机。

```yaml
permissions:
  - permission: plugin.local_service.manage
    purpose:
      zh-CN: 启动并代理插件隔离环境内的本地 Web 服务
      en: Start and proxy a local web service from the plugin environment
    effect:
      zh-CN: 宿主可执行插件 venv 入口并仅通过环回地址访问
      en: The host may execute a plugin venv entry point and access it via loopback only
```

```python
data_dir = plugin.ensure_data_dir('sessions/demo')
handle = plugin.host_start_local_service(
    'demo-ui',
    entry_point='demo-server',
    args=('--host', '127.0.0.1', '--port', '{port}'),
    cwd=data_dir,
    health_path='/health',
)

response = plugin.host_proxy_local_service(
    'demo-ui',
    method='GET',
    path='/dashboard',
)
plugin.host_stop_local_service('demo-ui')
```

强制边界：

- `entry_point` 必须是当前插件 `venv/bin/` 下的可执行入口，不能传绝对路径。
- `cwd` 必须位于插件私有数据目录；环境变量不继承宿主 Secret，敏感变量名会被拒绝。
- 代理目标为本进程环回或宿主解析的跨进程注册地址（跨容器部署由宿主环境变量给出对端可达地址）；
  插件不能注入对端地址，拒绝外部 URL、路径穿越、未允许的请求头和响应头。
- 请求体、响应体、超时、参数数量和端口范围均有硬限制；响应体按流读取，超限即关闭。
- 插件卸载、禁用或重载时，宿主自动停止该插件拥有的全部本地服务；插件仍应在自身
  stop/sweep 流程中主动调用 `host_stop_local_service()`，缩短资源占用时间。
- 浏览器入口必须由插件签发短期票据并校验用户、项目和资源归属，不能把环回端口、
  宿主鉴权头或上游 `Set-Cookie` 直接暴露给用户。

### 5.6.1 数据集 SFTP 上传能力

需要让最终用户通过 FileZilla / WinSCP / `sftp` 直接上传文件时，不要自行启动
SFTP 服务或把 S3 凭据返回前端。声明 `host.sftp.upload` 后，宿主托管的 SFTPGo
按插件给定的对象前缀签发短期临时账号：

```yaml
permissions:
  - permission: host.sftp.upload
    purpose:
      zh-CN: 为数据集版本签发短期 SFTP 上传凭据
      en: Issue short-lived SFTP upload credentials for dataset versions
```

```python
issued = plugin.host_sftp_issue_upload(
    'datasets/<dataset_id>/<version>/',      # 插件命名空间内的相对前缀
    scope={'dataset_id': '<id>', 'version': '<version>'},
    max_total_bytes=remaining_quota_bytes,    # 0 表示不限
    public_host=request_host,
)
# issued: host / port / username / password / expires_at / expires_in_seconds
status = plugin.host_sftp_status(public_host=request_host)
plugin.host_sftp_revoke_upload('datasets/<dataset_id>/<version>/')
```

强制边界：

- 前缀必须位于 `plugin/<plugin_id>/` 命名空间内，不能包含 `..`、绝对路径或
  `plugin/` 前缀；宿主只按调用插件自身命名空间拼接。
- 凭据只存在 Redis（密码仅存 HMAC），默认 30 分钟失效；同一前缀重新签发会让
  旧密码立即失效。
- SFTPGo 用户权限固定为 `list/upload/create_dirs/overwrite/rename`，不授予
  `download`/`delete`；`key_prefix` 是 chroot，不能访问其他版本。
- S3 凭据只注入 SFTPGo 的用户 JSON，不返回前端、不写日志与审计；插件只需处理
  连接信息与上传完成后的索引。
- 上传完成后由插件主动提交索引（training-core 为 `sftp-commit` 异步操作），
  在 worker 中逐文件 sha256 + CAS 入库，不能在 HTTP 请求路径做对象存储 IO。

### 5.6.2 数据集 Git 推送能力

需要让用户直接执行 `git push` 上传 Git bundle 时，不要自行实现 Smart HTTP 或在
Django 请求里读取 packfile。声明 `host.git.push` 后，宿主签发短期 Token，并由独立
Git 数据面进程流式解析 `git-receive-pack`、拼装 bundle v2 后写对象存储：

```yaml
permissions:
  - permission: host.git.push
    purpose:
      zh-CN: 为数据集版本签发短期 Git 推送 Token
      en: Issue short-lived Git push tokens for dataset versions
```

```python
issued = plugin.host_git_push_issue(
    namespace='datasets',
    resource_id='<dataset_id>',
    repo='<version>',
    object_key='datasets/<project_id>/<dataset_id>/<version>/<version>.bundle',
    scope={'project_id': '<project_id>', 'dataset_id': '<dataset_id>', 'version': '<version>'},
    max_bytes=remaining_quota_bytes,   # 0 表示使用宿主默认上限
    ttl_seconds=900,
)
# issued: path / token / expires_at / expires_in_seconds / max_bytes
status = plugin.host_git_push_status(
    namespace='datasets', resource_id='<dataset_id>', repo='<version>',
)
# status: state(none/pending/uploading/uploaded/expired) + received_bytes + receipt
```

强制边界：

- Token 只存 SHA-256；绑定调用插件、最终用户、仓库路径与对象 key，默认 15 分钟失效；
  同 actor + 同仓库重新签发会使旧 Token 立即失效。
- 数据面为独立 uvicorn 进程，nginx `/git/` 直连并关闭请求缓冲；Daphne/Panel 不接触
  packfile。数据面不写临时文件、不调用 `git` 子进程。
- 仅支持单条 `refs/heads/*` 新建 ref；不支持 fetch/clone、Git LFS、多 ref、tag、
  SHA-256 仓库。PACK 头与 SHA-1 trailer 会校验，异常/断连/超限会 abort multipart。
- boto3 S3 Multipart 写入插件命名空间；S3 凭据不下发前端。本地存储模式/降级模式
  明确返回不可用。
- 推送成功只写回执；插件确认时用 `host_git_push_status` 的 receipt 派生
  `content_hash`（bundle SHA-256）、size、ref、commit，不得信任前端传入的对象 key。
- 部署需运行 `python3 manage.py run_git_gateway`（完整 compose 已包含 `git_gateway`
  服务），并为 nginx 配置 `proxy_request_buffering off`、`client_max_body_size 0`
  和长超时；建议为 bucket 配置未完成 multipart 生命周期清理规则。

### 5.7 在线节点服务代理与 TCP relay

Runner 在节点上公开 Jupyter、code-server、SSH 等端口时，插件不得读取节点 WebSocket
对端缓存、Redis 或 socket，也不得把节点 IP 直接返回给用户。声明 `node.service_proxy`
后，只能通过 SDK 传入 `node_uuid` 和 Runner 报告的公开端口；目标主机始终由宿主根据
当前在线 channel 解析。

```python
response = plugin.host_proxy_node_service(
    node_uuid,
    runner_port,
    method='GET',
    path='/lab/tree',
    headers=(('Authorization', 'token <runtime-secret>'),),
)

target = plugin.host_resolve_node_service_target(node_uuid, runner_port)

relay = plugin.host_start_node_tcp_relay(
    f'workspace-{workspace_id}',
    node_uuid,
    ssh_runner_port,
)
plugin.host_stop_node_tcp_relay(f'workspace-{workspace_id}')
```

强制边界：

- 插件只能提供 `node_uuid`、端口和本插件内唯一的 `relay_id`，不能提供目标主机。
- HTTP/WS 代理必须由插件先校验最终用户、项目、资源和短期 capability 票据；票据必须
  从 query/cookie 中剥离，不能作为上游 IDE 登录凭据复用。
- TCP relay 由宿主进程管理，只监听 `PLUGIN_NODE_TCP_RELAY_PORT_START` 到
  `PLUGIN_NODE_TCP_RELAY_PORT_END`。容器部署必须映射并在防火墙放行同一端口范围。
- `PLUGIN_NODE_TCP_RELAY_PUBLIC_HOST` 留空时，API 可使用经过 Django Host 校验的当前请求
  主机名；多入口、NAT 或负载均衡部署应显式配置外部主机名。
- 资源停止、超时、失败时插件应主动停止 relay；插件禁用、卸载或重载时宿主会再次执行
  `stop_all_tcp_relays(plugin_id)`，保证兜底清理。

### 5.8 插件管理命令

插件专属迁移、修复或诊断命令不得放进宿主 `management/commands` 并直接导入插件代码。
插件在 manifest 声明命令，宿主只提供通用分发入口：

```yaml
management_commands:
  - name: rebuild_plugin_index
    module: backend.management.commands.rebuild_plugin_index
    description:
      zh-CN: 重建当前插件索引
      en: Rebuild the current plugin index
```

```bash
python manage.py plugin_command my-plugin rebuild_plugin_index --dry-run
```

命令模块必须位于当前插件 `backend.management.commands` 下。宿主仅加载已启用插件声明的
命令，并注入当前插件实例；命令不得导入 `apps.plugin.core.manager`、其他插件内部模块或
直接访问宿主数据库、Redis 和文件系统。

---

## 6. 事件系统

### 6.1 内置事件

内置事件由 `apps/plugin/core/event_bus.py` 的 `EventBus._builtin_events` 集合冻结。插件订阅时必须使用下表中的事件名，不能使用历史别名（例如 `command.start`、`file_download.success`、`group.created` 等已被替换）。

| 事件名 | 触发时机 | 数据格式 |
|--------|----------|----------|
| `node.online` | 节点上线 | `{'uuid': str, 'name': str}` |
| `node.offline` | 节点下线 | `{'uuid': str, 'name': str}` |
| `node.alarm` | 节点告警触发（仅触发状态迁移时各发一条，活动期值抖动不重复广播） | `{'node_uuid', 'channel', 'value', 'event_id'}` |
| `node.alarm_resolved` | 节点告警解除（仅解除状态迁移时发一条） | `{'node_uuid', 'channel', 'value', 'event_id'}` |
| `node.info_updated` | 节点基础信息刷新（60s 节流） | `{'node_uuid', 'hostname', 'system', 'system_release', 'architecture', 'core_count', 'memory_total'}` |
| `node.usage_updated` | 节点使用率变化（指纹 + 5s 节流广播） | `{'node_uuid', 'cpu_usage', 'memory_used', 'memory_total', 'swap_used', 'loadavg', 'disk_read_bytes', 'disk_write_bytes', 'network_bytes_sent', 'network_bytes_recv'}` |
| `node.accelerator_inventory.updated` | 节点加速器（GPU）清单更新 | 加速器清单 |
| `command.submitted` | 命令提交（任务落库后，不含 shell 原文） | `{'task_uuid', 'group_id', 'user_id', 'source'}` |
| `command.executed` | 命令开始执行（不含 shell 原文，仅 `shell_fingerprint`） | `{'task_uuid', 'group_id', 'shell_fingerprint', 'base_path', 'user_id', 'source'}` |
| `command.output` | 命令输出 | `{'task_uuid', 'node_uuid', 'line'}` |
| `command.completed` | 命令完成 | `{'task_uuid', 'node_uuid', 'code', 'error', 'timestamp'}` |
| `command.failed` | 命令失败 | `{'task_uuid', 'node_uuid', 'error'}` |
| `file.download_success` | 节点下载成功 | `{'task_uuid', 'node_uuid', 'file'}` |
| `file.download_failure` | 节点下载失败 | `{'task_uuid', 'node_uuid', 'file', 'error_type', 'error_content'}` |
| `task.started` | 命令执行任务进入主执行阶段（phase=running） | `{'task_uuid', 'group_id', 'total_nodes', 'phase'}` |
| `task.completed` | 任务完成 | 任务数据 |
| `task.failed` | 命令执行任务失败/中止（同点发域事件 command.failed） | `{'task_uuid', 'phase', 'succeeded', 'failed', 'skipped', 'abort_reason'}` |
| `group_task.executed` | 集群任务执行（不含命令原文，仅 `command_fingerprint`） | `{'task_uuid', 'group_id', 'command_fingerprint', 'trigger_source', 'execute_uuid'}` |
| `group_task.completed` | 集群任务完成 | `{'task_uuid', 'group_id', 'phase', 'succeeded', 'failed', 'skipped'}` |
| `group_task.failed` | 集群任务失败 | `{'task_uuid', 'group_id', 'phase', 'succeeded', 'failed', 'skipped'}` |
| `terminal.session_created` | 终端会话创建 | 终端会话数据 |
| `terminal.session_closed` | 终端会话关闭 | 终端会话数据 |
| `user.login` | 用户登录成功（落库后广播，不含凭据） | `{'user_id', 'userName', 'ip'}` |
| `user.logout` | 用户登出（事务提交后广播，不含凭据） | `{'user_id', 'reason'}` |
| `user.created` | 用户创建 | `{'user_id', 'userName'}` |
| `user.updated` | 用户资料/角色/禁用态变更（事务提交后） | `{'user_id', 'userName', 'roleId', 'disable'}` |
| `user.disabled` | 用户被禁用（仅禁用变更时，事务提交后） | `{'user_id', 'userName'}` |
| `identity.user_sessions_revoked` | 用户会话吊销 | 经会话撤销 outbox 重试链投递（reason: logout/disable），不经插件总线直发 |
| `system.setting_changed` | 设置变更 | 设置数据 |
| `system.plugin_loaded` | 插件加载成功 | `{'plugin_id', 'version'}` |
| `system.plugin_unloaded` | 插件卸载完成 | `{'plugin_id', 'version'}` |
| `cluster.drift_run_started` | 集群漂移检测开始 | 漂移任务数据 |
| `cluster.federation_step_completed` | 联邦步骤完成 | 联邦步骤数据 |
| `cluster.node.tags_changed` | 节点标签变更 | 节点标签数据 |
| `cluster.file_distribution.created` | 集群分发任务创建 | 分发任务数据 |
| `playbook.before_run` | Playbook 真正开始执行（穿过审批门后） | `{'playbook_run_uuid', 'playbook_uuid', 'target_group_id', 'started_by_id', 'audit_level', 'step_count'}` |
| `playbook.step_complete` | Playbook 单步完成（成功/失败终态各一次，不含命令文本） | `{'playbook_run_uuid', 'step_name', 'step_order', 'status', ...}` |
| `playbook.complete` | Playbook 运行到达终态（worker 出口发布一次） | `{'playbook_run_uuid', 'playbook_uuid', 'target_group_id', 'status'}` |
| `drift.before_run` | 漂移检测运行创建并入队（事务提交后） | `{'run_uuid', 'profile_uuid', 'group_id', 'node_count'}` |
| `drift.finding` | 漂移发现（逐条，事务提交后） | `{'run_uuid', 'node_uuid', 'probe_uuid', 'severity'}` |
| `drift.complete` | 漂移检测运行完成 | `{'run_uuid', 'total_findings', 'drifted_nodes', 'total_nodes'}` |
| `federation.before_execute` | 联邦执行开始（穿过 IDOR 与审批门后） | `{'federation_uuid', 'user_id'}` |
| `federation.step_complete` | 联邦单成员步完成（worker 内逐成员） | `{'federation_uuid', 'group_id', 'group_name', 'phase', 'succeeded', 'failed', 'skipped'}` |
| `file_distribution.before_deploy` | 文件分发任务创建入队（事务提交后） | `{'task_uuid', 'group_id', 'bundle_name', 'node_count', 'file_count'}` |
| `file_distribution.complete` | 文件分发任务到达终态（completed/partial/failed） | `{'task_uuid', 'status', 'total_nodes', 'succeeded_nodes', 'failed_nodes'}` |

事件总线为进程内单例，`publish` 为异步执行，每个处理器超时 30 秒（`_EVENT_HANDLER_TIMEOUT_SECONDS`）。同步调用方应使用 `publish_sync`（在独立守护线程中运行 `publish`）。失败或超时的处理器会收集到 `EventDeliveryError`；错误信息会通过 `src.plugin_sdk.security.safe_error` 脱敏。

> **宿主发布侧说明（批次 4 补齐）**：宿主各生命周期点（节点上下线/告警、
> 终端会话、用户登录/退出/CRUD、集群命令任务、Playbook、漂移、联邦、
> 文件分发等）发布上述事件时一律经
> `apps.core.events.host_publish.host_publish_plugin_event`：
> ① 事件名必须属于 `BUILTIN_PLUGIN_EVENTS` 冻结契约（打错名直接抛
> `ValueError`）；② 载荷经 `mask_sensitive_fields` 脱敏（token/password
> 等敏感字段不外泄）；③ 发布失败不阻断宿主主流程。域事件
> （`command.*`/`group_task.*`/`task.completed`/`group.*` 等）由
> DomainEventBus 经 `plugin_bridge` 自动桥接为对应的插件总线事件，
> 宿主无需在两处重复发布。事件名三方一致性（声明 == 映射 == 发布）
> 由 `tests/domain/test_event_name_contract.py` 契约测试锁定。

### 6.2 订阅事件

通过 manifest 声明：

```yaml
events:
  - name: node.online
    handler: on_node_online
```

通过代码订阅：

```python
def on_load(self):
    self.subscribe_event('node.online')
    self.subscribe_event('node.online', handler=self.my_handler)
```

### 6.3 发布事件

```python
# 发布内置事件
self.publish_event('node.online', {'uuid': 'test', 'name': 'test-node'})

# 发布自定义事件
self.publish_event('my_plugin:custom_event', {'key': 'value'})
```

### 6.4 自定义事件

插件可以定义自己的事件，供其他插件订阅：

```yaml
permissions:
  - permission: event.define
    purpose: 定义插件自有事件
    effect: 其他插件或系统组件可以订阅该事件

events:
  - name: my_plugin:data_ready
    description: 数据准备就绪事件
    handler: on_data_ready
```

事件名格式：`namespace:name`，建议使用插件 ID 作为命名空间。

### 6.5 事件处理器

```python
async def on_node_online(self, event):
    """事件处理器"""
    # event.name: 事件名
    # event.data: 事件数据
    # event.source_plugin: 来源插件
    # event.timestamp: 时间戳
    Log.info(f"节点 {event.data.get('name')} 上线")
```

### 6.6 错误隔离

事件处理器的异常不会影响其他处理器或主程序：

```python
# 即使这个处理器抛出异常，其他处理器仍会正常执行
async def on_error_event(self, event):
    raise RuntimeError("这个异常不会影响其他处理器")
```

---

## 7. 节点动作

### 7.1 注册节点动作

节点动作通过 manifest 声明，并由宿主统一注册到系统托管的节点通道。插件不能创建自己的 WebSocket、监听端口或自定义物理通道。

```yaml
permissions:
  - permission: node.action
    purpose: 注册插件节点动作
    effect: 节点端可以接收并处理插件动作
  - permission: node.action.critical
    purpose: 注册需要签名的节点动作
    effect: 节点端会按关键动作策略校验签名

node_actions:
  - name: ping
    description: 测试节点连通性
    handler: on_node_ping
    needs_signature: true
    channel: command
    direction: node_to_panel
  - name: collect_report
    description: 节点主动回传遥测报告
    handler: on_collect_report
    needs_signature: true
    channel: telemetry
    direction: node_to_panel
  - name: run_cleanup
    description: Panel 下发的清理任务
    needs_signature: true
    channel: command
    direction: panel_to_node
```

通过代码注册（推荐使用 SDK 装饰器，最终仍由 `Plugin.register_node_action` 调用宿主 registry）：

```python
from src.plugin_sdk import Plugin

plugin = Plugin("my_plugin")


@plugin.node_action("ping", needs_signature=True)
async def on_node_ping(ctx, payload):
    return {"action": "plugin:my_plugin:pong", "data": {"message": "pong"}}
```

### 7.2 动作命名

服务器端动作名格式：`plugin:{plugin_id}:{action_name}`，例如 `plugin:my_plugin:ping`。插件声明的 `name` 只是本地短名，宿主在注册时会自动加上 `plugin:{plugin_id}:` 前缀，避免跨插件命名冲突。

### 7.3 动作处理器

`node_to_panel` 与 `bidirectional` 方向的动作必须声明 `handler`；`panel_to_node` 方向只用于 Panel 下发，**不得声明 handler**（声明会在 manifest 校验阶段失败）。

```python
async def on_node_ping(ctx, payload):
    """处理节点回传的 ping 动作。

    :param payload: 节点端回传的载荷。
    :returns: 结构化响应字典。
    """
    return {
        "action": "plugin:my_plugin:pong",
        "data": {"message": "pong"},
    }
```

### 7.4 签名、通道与方向（强制）

节点动作的通道治理由 `apps/plugin/core/node_channel_policy.py` 的 `validate_plugin_node_channel_policy` 强制执行：

- **签名强制**：每个节点动作必须设置 `needs_signature: true`。设置 `needs_signature: false` 或省略会让 manifest 校验直接失败。`needs_signature: true` 还要求声明 `node.action.critical` 权限。
- **通道限制**：`channel` 只能取 `control`、`telemetry`、`command` 三类系统托管通道，默认 `command`。单插件最多使用 3 个不同通道。
- **动作数量**：单插件最多声明 32 个节点动作（`MAX_NODE_ACTIONS_PER_PLUGIN`）。
- **方向语义**：
  - `panel_to_node`：Panel 主动下发到节点，不得声明 handler。
  - `node_to_panel`：节点主动回传到 Panel，必须声明 handler。
  - `bidirectional`：双向，必须声明 handler。
- **`telemetry` 通道只允许 `node_to_panel` 方向**，用于节点回传遥测类数据。

```yaml
node_actions:
  - name: shutdown
    needs_signature: true
    handler: on_shutdown
    channel: command
    direction: node_to_panel
```

### 7.5 从服务器发送动作到节点

通过受控节点命令总线发送。插件不要直接调用 Channels `group_send`，否则会绕过签名、权限、审计和背压策略。`BasePlugin.send_to_node` / `send_to_node_sync` 会校验动作已注册且方向为 `panel_to_node` 或 `bidirectional`，再通过 `default_node_command_bus.send_channel_message` 下发 `NodeChannelMessage(event_type='run_shell', payload={'action': full_action, 'payload': data}, payload_key='data')`。

```python
async def ping_node(self, node_uuid):
    await self.send_to_node(node_uuid, "ping", {"timestamp": time.time()})
```

### 7.6 Panel 接收节点回传动作

节点回传的 `plugin:{plugin_id}:{action}` 消息由 `PluginManager.handle_plugin_action` 处理。宿主会校验：

- 动作名以 `plugin:` 开头，目标插件处于 `enabled` 状态；
- 动作方向为 `node_to_panel` 或 `bidirectional`；
- handler 可调用，支持同步与异步处理器。

处理器执行仍走沙箱、审计和错误隔离链路；失败会返回结构化错误字典，不会让节点连接中断。

---

## 8. 前端组件

### 8.1 组件类型

| 类型 | 描述 |
|------|------|
| `page` | 插件完整页面，页面实现放在插件 `frontend/` 中 |
| `widget` | 小组件，可嵌入其他页面 |
| `dashboard` | 主界面/仪表盘模块，用户可自定义显示、排序和尺寸 |
| `tab` | 标签页，作为标签页内容 |
| `menu_item` | 仅注册菜单项；只适合链接到插件外已有页面，不承载插件业务页面实现 |

### 8.2 注册组件

通过 manifest 声明：

```yaml
permissions:
  - permission: frontend.component
    purpose: 注册插件通用前端组件
    effect: 管理端可以加载插件组件
  - permission: frontend.page
    purpose: 注册插件页面
    effect: 管理端菜单可以展示插件页面入口
  - permission: frontend.widget
    purpose: 注册插件小组件
    effect: 管理端可以在允许位置嵌入插件小组件

frontend:
  - name: MyPage
    type: page
    entry: MyPage.vue
    route: /plugins/my-plugin/page
    menu_title: 我的插件
    menu_title_key: navigation.myPlugin.page
    menu_icon: extension
    menu_order: 100
    menu_section: operations
    menu_parent: my-plugin
    menu_parent_title: 我的插件
    menu_parent_title_key: navigation.myPlugin.group
    menu_parent_icon: mdi-puzzle-outline
    menu_parent_order: 100
    frontend_dependencies:
      - viewerjs
    styles:
      - MyPage.css
    props:
      title: 我的插件页面
```

插件业务页面必须声明 `type: page` 并提供 `entry`，页面代码、样式和页面专用 API helper 都放在插件目录。主系统不允许为插件业务保留 `src/views/*`、`src/layouts/*` 或静态业务路由。`menu_item` 只用于链接到插件外已有页面或非业务入口；不能用它把“插件菜单”指向主系统里残留的业务页面。

侧边栏菜单声明由宿主在汇总组件目录时**强制校验**：

- **必填字段**：带 `menu_title` 的页面必须声明 `menu_section`（可选：`main`、`training`、`operations`、`system`、`other`，其中 `training` 为训练中心分组）和 `menu_title_key`（i18n 键）；若声明了 `menu_parent`，还必须同时提供 `menu_parent_title_key`。`menu_title` 与 `menu_parent_title` 仅在翻译缺失时作兜底显示。
- **分组一致**：同一插件的所有菜单项必须位于同一个 `menu_section`，跨分组声明会被拒绝。校验不通过的条目不会出现在侧边栏（页面路由仍可访问），插件管理详情页会提示“菜单声明问题”。
- **父级折叠**：通过 `menu_parent`、`menu_parent_title`、`menu_parent_icon`、`menu_parent_order` 可将多个页面折叠到同一父级菜单下（支持跨插件共用父级，如训练相关插件共用 `training-core` / `training-core-resources`；父级配置以首个声明为准）。
- **子页高亮**：不单独占用菜单的详情页或二级页面，可通过 `menu_active_route` 指定关联的父级或列表页路由，进入该页面时侧边栏会自动高亮对应菜单。
- **配置页归类**：Provider 管理、AI 配置等插件设置页面不应占用侧边栏菜单，请统一注册为 `config_entry`。

插件 i18n 运行时行为：`frontend/i18n/<locale>.json`（如 `zh-CN.json`、`en.json`）在插件页面首次加载或菜单标题预取时合并进宿主 i18n，覆盖默认语言（zh-CN）与当前语言。宿主语言在会话内切换（不整页刷新）时，宿主会为所有已加载过语言包的插件自动补拉并合并新语言的插件语言包，合并完成后插件页面与侧边栏菜单自动重渲染为新语言——插件自身不需要监听语言切换、不需要强制刷新页面。语言包必须完整：插件内使用的每个 key 都应在其声明的每个 locale 中存在对应条目，缺失时回退到默认语言文案（菜单回退到 `menu_title`）。

如果确实只需要把已有非业务页面挂到主侧边栏，可以声明 `menu_item`。`menu_item` 不需要 `entry`，但必须声明 `route`，系统仍会按插件启用状态和 `required_permission` 过滤：

```yaml
permissions:
  - permission: frontend.page
    purpose: 注册插件菜单入口
    effect: 管理端菜单可以展示插件入口

frontend:
  - name: MyMenu
    type: menu_item
    route: /plugins/my-plugin/page
    menu_title: 我的插件
    menu_icon: mdi-puzzle-outline
    menu_order: 100
    required_permission: plugin.my_plugin.view
```

### 8.3 主界面 / 仪表盘模块

插件可以声明 `type: dashboard`，把自己的 Vue 组件注册到首页。系统会只展示已启用插件、且当前用户拥有 `required_permission` 的模块；用户可以在首页切换自定义模式，调整模块显示/隐藏、排序和尺寸。

```yaml
permissions:
  - permission: frontend.dashboard
    purpose: 注册首页仪表盘模块
    effect: 用户可以在首页添加插件仪表盘组件
  - permission: permission.define
    purpose: 定义插件用户权限
    effect: 管理员可以把插件权限分配给角色或权限组

permission_items:
  - permission: view
    translate: 查看我的插件
    description: 允许查看我的插件仪表盘模块和 API

frontend:
  - name: MyDashboardWidget
    type: dashboard
    entry: MyDashboardWidget.vue
    title: 我的插件概览
    icon: mdi-view-dashboard-outline
    required_permission: plugin.my_plugin.view
    dashboard:
      default_size: medium        # small / medium / large / wide
      min_size: small
      allowed_sizes:
        - small
        - medium
        - large
        - wide
      order: 100
      default_hidden: false
    props:
      apiBase: /api/plugins/my_plugin
```

仪表盘组件会收到这些 props：

| Prop | 说明 |
|------|------|
| `dashboardSize` / `dashboard-size` | 当前模块尺寸：`small`、`medium`、`large`、`wide` |
| `dashboardLayout` / `dashboard-layout` | 当前布局项，包含 `module_id`、`order`、`size`、`hidden`、`span` |
| `pluginId` / `plugin-id` | 插件 ID |
| `props` 中的字段 | manifest 中声明的自定义 props |

组件应根据 `dashboardSize` 自己决定信息密度。例如 `small` 只显示核心数字和状态，`medium` 增加一两条摘要，`large/wide` 可以显示列表或趋势。不要在组件里假设固定宽度；外层网格会在移动端自动把所有模块收敛为单列。

`icon` 支持安全格式的 Material Design Icons 名称，例如 `mdi-shield-check-outline`、`mdi-calendar-check-outline`。不要写入 HTML、URL、事件属性或任意脚本片段；清单校验会拒绝非 `mdi-*` 安全格式的图标值。插件新增常规 MDI 图标不需要改主系统白名单。

### 8.4 前端依赖与资源注入

插件可以为每个前端组件声明页面级资源。资源文件必须放在插件 `frontend/` 目录下，路径不能是绝对路径，也不能包含 `..`。

| 字段 | 类型 | 说明 |
|------|------|------|
| `frontend_dependencies` | list | 从主前端已允许暴露的依赖中导入模块，运行时会放入 SFC `moduleCache`；`axios` 会自动解析为插件作用域包装版 |
| `styles` | list | 注入插件本地 CSS 文件，仅允许 `.css`；宿主会通过已登录请求读取后写入 `<style>` |

> **`scripts` 已禁用**：出于插件隔离与审批审计要求，宿主运行时拒绝加载插件声明的额外脚本资源（`.js` 注入等同于绕过 SFC 沙箱执行任意代码）。清单校验与 SDK 声明期都会直接拒绝 `scripts` 字段；页面逻辑必须写在 `.vue` 入口（`<script>` 块或入口相对导入的 `.ts`/`.js` 模块，由 SFC 编译器按依赖解析）内。

当前宿主允许的 `frontend_dependencies` 包括：`vue`、`vue-i18n`、`vue-router`、`pinia`、`vuetify`、`@vuetify-components`、`viewerjs`、`moment`、`echarts`、`crypto-js`、`file-saver`、`jszip`。其中 `axios` 在插件内默认就是作用域包装版，只允许相对路径并自动补成 `/api/plugins/{plugin_id}/...`；显式传入同插件前缀 `/api/plugins/{plugin_id}/...` 也允许。插件前端不得访问宿主 `/api/...`、其他插件 `/api/plugins/{other}/...`、绝对 URL 或协议相对 URL；`axios.raw` 在插件运行时默认拒绝，仅宿主内部创建 SDK 且显式开启 `allowRawHostAccess` 时可用。未列入白名单的依赖会加载失败；需要新增依赖时，应先在主前端依赖和插件宿主白名单中显式登记。插件不能从 CDN 随意注入远程脚本，避免绕过插件审批和部署审计。

> **图表请优先使用宿主提供的 `PluginChart`**：从 `@tenon/plugin-ui` 导入，无需在 `frontend_dependencies` 声明任何图表库，也不必关心宿主使用哪个图表实现：
>
> ```vue
> <script setup>
> import { PluginChart } from '@tenon/plugin-ui'
> const option = {
>   xAxis: { type: 'category', data: ['a', 'b'] },
>   yAxis: { type: 'value' },
>   series: [{ type: 'line', data: [1, 2] }],
> }
> </script>
>
> <template>
>   <PluginChart :option="option" height="180px" :empty="!hasData" empty-text="暂无数据" />
> </template>
> ```
>
> `PluginChart` 支持 `option`、`height`、`fill`、`paused`、`loading`、`empty`、`empty-text` 与 `empty` 具名插槽，内部已处理容器尺寸变化、主题切换重上色与卸载释放。裸模块名 `echarts` 也在白名单内，但运行时模块缓存只按精确裸名解析，`echarts/core`、`echarts/charts` 这类子路径不可用；需要定制图表时仍应通过 `PluginChart` 传入 option。

> **优先用宿主 option 构造器，不要手写 grid / legend / 轴色**：`@tenon/plugin-ui` 同时导出宿主图表基线，深浅色主题、图例与坐标轴的配色由宿主统一负责。插件只需传数据与展示意图：
>
> ```vue
> <script setup>
> import { computed } from 'vue'
> import { PluginChart, buildLineOption } from '@tenon/plugin-ui'
>
> const option = computed(() => buildLineOption({
>   labels: [],
>   xAxisType: 'time',
>   min: 0,
>   max: 100,
>   valueFormatter: value => `${value}%`,
>   themeDriven: true,
>   series: [
>     { label: '电量', data: chargePoints },   // [[毫秒时间戳, 数值], ...]
>     { label: '负载', data: loadPoints },
>   ],
> }))
> </script>
>
> <template>
>   <PluginChart :option="option" :height="220" :empty="!hasData" empty-text="暂无数据" />
> </template>
> ```
>
> 可用构造器：`buildLineOption`、`buildBarOption`、`buildComboOption`、`buildSparklineOption`、`buildDoughnutOption`、`buildGaugeOption`，配套类型 `ChartOptionInput`、`ChartSeriesInput`、`ChartAxisType`。
>
> 传 `themeDriven: true` 时序列颜色、坐标轴文字、图例文字与 tooltip 全部取自宿主注册的 `tenon-light` / `tenon-dark` 主题，主题切换无需重建 option。**不要在插件里自行探测深浅色**（`this.$vuetify`、`$?.appContext.config.globalProperties.$vuetify` 这类写法在 Vue 3 + Vuetify 3 下取不到值），探测失败会让图表在暗色页面上渲染深灰文字而几乎不可读。确需自定义颜色时，用 `series[].color` 显式给定同时能适配两种主题的色值。
>
> 布局注意事项：图例固定贴底（`legend.bottom: 0`），构造器已按图例高度预留 `grid.bottom`，自定义 `padding.bottom` 时不要小于 34，否则图例会压住时间轴刻度。

> **代码类输入请使用宿主提供的编辑器组件**：从 `@tenon/plugin-ui` 导入，无需声明任何前端依赖，插件源码里也不需要出现编辑器库名。
>
> ```vue
> <script setup>
> import { PluginCodeEditor, PluginJsonEditor, PluginYamlEditor } from '@tenon/plugin-ui'
> </script>
>
> <template>
>   <!-- 语言由调用方声明 -->
>   <PluginCodeEditor v-model="requirementsText" language="requirements" :height="200" />
>   <!-- 固定 JSON / YAML 语言 -->
>   <PluginJsonEditor v-model="inputSchemaText" label="参数 Schema" />
>   <PluginYamlEditor v-model="composeText" :height="320" />
> </template>
> ```
>
> 三个组件共享的 props：`modelValue`、`readOnly`、`label`、`height`、`errorMessages`；`PluginCodeEditor` 额外接受 `language`。可用语言：`plaintext`、`shell`、`json`、`yaml`、`dockerfile`、`python`、`javascript`、`typescript`、`markdown`、`ini`、`xml`、`html`、`css`、`sql`、`go`、`java`、`c`、`cpp`、`requirements`、`known-hosts`、`regex-list`；白名单外的值会回退为 `plaintext`，不会报错。
>
> 编辑器内部由宿主懒加载，未安装任何前端依赖；JSON 输入自动获得语法校验与格式化错误提示，YAML 输入获得语法与 Schema 校验，`requirements` 与 `known-hosts` 获得行级结构提示。插件不能直接 `import 'monaco-editor'`——运行时模块缓存只认精确裸名，且子路径无法解析。

> **插件配置项里的多行文本也可以启用编辑器**：在 `plugin.yaml` 的配置项 `ui` 上声明 `component_props.language`，宿主设置面板会把该 `textarea` 渲染为对应语言的编辑器：
>
> ```yaml
> ui:
>   component: textarea
>   component_props:
>     language: json   # 或 yaml / known-hosts / shell / requirements / regex-list
> ```
>
> 未声明 `component_props.language` 的配置项行为不变，仍是普通多行文本框。

> **AI 行内补全由宿主提供，插件无需也不应自行实现**：管理员在「设置 → 编辑器辅助」启用后会选择连接器与模型，编辑器在光标处以灰色幽灵文本提示补全，Tab 接受。该能力对插件页面同样生效（因为插件用的也是宿主 `PluginCodeEditor` / `PluginJsonEditor` / `PluginYamlEditor`）。
>
> 需要注意的行为约束：
>
> - 补全默认关闭。开启后编辑器上下文（光标前后若干行）会发送给所选模型，请勿在插件页面放置不希望外发的敏感内容。
> - 补全失败（未配置连接器、超时、上游报错）一律静默，不会弹错误、不会阻断保存。
> - 插件不能设置补全开关、模型或超时，也不能绕过宿主直接调用模型端点；这些由管理员在系统设置中统一管理。
> - 插件如需在自有输入框中提供 AI 辅助，应通过宿主组件与 `plugin_api` 申请，而不是自行拼装请求。

`styles` 和 `.vue` 入口一样走 `/api/plugins/{plugin_id}/static/{file_path}`，只服务已启用插件的 `frontend/` 目录文件，并复用当前用户 JWT。不要把外部 URL、绝对路径或 `../` 写进资源声明；清单校验会拒绝这类路径。

```yaml
frontend:
  - name: ImagePage
    type: page
    entry: ImagePage.vue
    route: /plugins/image-plugin/page
    frontend_dependencies:
      - viewerjs
    styles:
      - ImagePage.css
```

```vue
<script>
import Viewer from 'viewerjs'

export default {
  mounted() {
    this.viewer = new Viewer(this.$refs.gallery)
  },
  beforeUnmount() {
    this.viewer?.destroy()
  },
}
</script>
```

### 8.5 Vue 组件

插件页面和仪表盘组件由主前端在运行时加载，并复用主系统已注册的 Vue、Vuetify、主题、图标和 axios 实例。插件 `.vue` 中可以直接使用 `<v-btn>`、`<v-dialog>`、`<v-table>` 等 Vuetify 组件；不要在插件组件里重新创建 `createApp()` 或自行安装 Vuetify。页面标题、侧边栏标题和图标来自 `frontend` 声明里的 `menu_title` / `title` / `menu_icon` / `icon`，不要把插件承载页标题硬编码到主系统路由中。

```vue
<template>
  <div class="my-plugin-page">
    <h1>{{ title }}</h1>
    <p>这是插件页面内容</p>
  </div>
</template>

<script>
export default {
  name: 'MyPage',
  props: {
    title: {
      type: String,
      default: '默认标题'
    }
  }
}
</script>

<style scoped>
.my-plugin-page {
  padding: 20px;
}
</style>
```

### 8.6 组件静态资源

插件的静态资源通过以下 API 访问：

```
GET /api/plugins/{plugin_id}/static/{file_path}
```

例如：`/api/plugins/my_plugin/static/MyPage.vue`

### 8.7 前端组件 API

#### 页面实例与授权上下文

同一插件页面内仅 query/hash 变化时，宿主复用已解析的页面声明，并检查当前权限；资源路径、身份或会话权限快照变化后重新解析。插件目录失效后，下一次导航重新获取声明。插件可以用 query 组织 Tab，已访问的同资源面板可保留实例与读取结果；首次访问仍应懒加载，切资源或失去权限必须作废旧缓存和在途结果。

正常 Token 续期不改变认证上下文，页面草稿和有效请求重试保持不变。显式登录、退出或外部认证上下文变化时，宿主隔离旧 HTTP 响应、续期及等待队列；重新挂载前使用当前用户资料与权限。插件继续使用注入的 HTTP、SDK 和前端宿主能力，不读取或改写认证 Token、会话标识、内部代次或原始客户端。

读取缓存不能用客户端请求结束推断服务端写入已完成。已派发写入在面板隐藏时保留完成确认；资源或授权变化仍必须隔离旧响应。写入结果未知时，应通过现有业务契约核对，不能永久缓存可能早于提交的读取结果。SDK 本地存储只适合非敏感界面状态或保守的缓存失效标记，不是业务事实来源；不得保存、编码或改名隐藏 Token、Secret 明文、预签名 URL 等敏感内容，存储键和值均受 SDK 校验。

#### 对象存储直传

插件先通过自己的业务 API 获取已授权、绑定当前资源及文件的短期预签名 PUT URL，并校验响应的资源归属、逻辑对象键、大小及状态，再调用注入的 `httpClient.putPresigned` 或 `pluginSDK.api.client.putPresigned`：

```typescript
await httpClient.putPresigned(prepared.url, file, {
  objectKey: prepared.objectKey,
  signal: controller.signal,
})
```

`objectKey` 是插件 SDK 使用的逻辑对象键，不含 bucket 或物理插件前缀。宿主检查签名 URL 中的对象路径与当前插件及预期对象键一致，经固定同源存储代理执行 `application/octet-stream` PUT；只接受 SigV4 查询契约和受支持的签名头，不接受调用方自定义 headers、method、认证或重定向选项。签名真实性与过期时间由对象存储验证，浏览器不会把登录 Token 或 Cookie 发往存储。成功只返回 `void`；非 2xx、重定向、网络故障和取消均失败，不透传存储响应正文或带签名的 URL。

取消通过 `AbortSignal` 传递；页面必须在上传确认成功后、当前资源和授权仍有效且未取消时，才能调用自己的完成 API。已经派发的完成请求不能靠客户端取消撤销。该方法不提供字节进度，页面应使用不定进度状态，不能估算百分比。普通 HTTP API 仍拒绝任意绝对 URL、宿主路径和跨插件路径；插件不自行构造存储代理路径或签名 Host 头。

获取所有前端组件：

```
GET /api/plugins/components/
```

获取插件的前端组件：

```
GET /api/plugins/{plugin_id}/frontend/
```

获取所有可见的插件配置入口：

```
GET /api/plugins/config-entries
```

获取或更新某个插件的配置：

```
GET /api/plugins/{plugin_id}/config
PUT /api/plugins/{plugin_id}/config
```

获取首页仪表盘模块和当前用户布局：

```
GET /api/plugins/dashboard/modules
GET /api/plugins/dashboard/layout
```

保存当前用户首页仪表盘布局：

```
PUT /api/plugins/dashboard/layout
```

请求体：

```json
{
  "modules": [
    {"module_id": "my_plugin:MyDashboardWidget", "order": 10, "size": "medium", "hidden": false}
  ]
}
```

---

## 9. API 路由

### 9.1 注册 API 路由

通过 manifest 声明：

```yaml
permissions:
  - permission: api.route
    purpose: 注册插件 API 路由
    effect: 已授权用户可以通过 /api/plugins/{id}/... 调用插件 API

api_routes:
  - path: hello
    handler: api_hello
    methods:
      - GET
  - path: data
    handler: api_data
    methods:
      - GET
      - POST
```

路由支持 Django 风格路径参数：`<int:id>`、`<str:name>`、`<slug:slug>`、`<path:tail>`。参数会以关键字参数传给处理器。

通过代码注册：

```python
def on_load(self):
    self.register_api_route('hello', handler=self.api_hello, methods=['GET'])
    self.register_api_route('records/<int:record_id>', handler=self.api_record, methods=['GET'])
```

### 9.2 API 路由 URL

插件 API 路由的完整 URL 为：

```
/api/plugins/{plugin_id}/{path}
```

例如，注册路径 `hello` 的完整 URL 为：

```
/api/plugins/my_plugin/hello/
```

### 9.3 API 处理器

```python
from src.plugin_sdk import load_json, resp_error, resp_ok


@plugin.route(path="hello", methods=["GET"], required_permission="plugin.my_plugin.view")
def api_hello(ctx, request):
    return resp_ok(data={"message": "Hello!"})


@plugin.route(path="data", methods=["POST"], required_permission="plugin.my_plugin.write")
def api_data(ctx, request):
    payload = load_json(request)
    if payload.get("action") == "update":
        return resp_ok(message="更新成功")
    return resp_error(message="未知操作", code="MY_PLUGIN_UNKNOWN_ACTION")
```

### 9.4 请求处理

```python
@plugin.route(path="profile", methods=["GET"], required_permission="plugin.my_plugin.view")
def api_handler(ctx, request):
    profile = ctx.users.get_current_profile()
    return resp_ok(data={"user_id": profile.user_id, "username": profile.username})
```

---

## 10. 沙箱与安全

### 10.1 沙箱机制

插件在沙箱中运行，提供以下保护：

1. **导入限制**：禁止导入危险模块（RestrictedPython + sys.meta_path 双层防护）
2. **属性访问限制**：禁止访问 `__globals__`、`__subclasses__`、`__code__` 等危险属性
3. **超时控制**：默认 30 秒执行超时
4. **错误隔离**：插件异常不会影响主程序
5. **权限控制**：基于权限的 API 访问控制

### 10.2 三层安全架构

| 层级 | 技术 | 阻止内容 |
|------|------|----------|
| 第一层 | RestrictedPython 8.1 (AST/bytecode) | `import`, `exec`, `eval`, `__import__`, `__subclasses__`, `__globals__`, `__code__`, `__closure__`, `__bases__`, `__mro__`, `__traceback__`, `breakpoint`, 生成器帧逃逸, 描述符逃逸, `__del__` |
| 第二层 | `sys.meta_path` 导入守卫 (运行时) | 50+ 危险模块：`subprocess`, `ctypes`, `socket`, `multiprocessing`, `pickle`, `importlib`, `gc`, `weakref`, `inspect`, `pdb`, `dis`, `xmlrpc`, `shelve`, `marshal` 等 |
| 第三层 | `contextvars` 上下文追踪 | 确保导入守卫只在插件执行时激活，不影响主程序 |

### 10.3 被禁止的模块

| 模块 | 原因 |
|------|------|
| `subprocess` | 可执行系统命令 |
| `ctypes` | 可调用 C 库 |
| `multiprocessing` | 可创建进程 |
| `socket` | 可创建网络连接 |
| `http.server` | 可启动 HTTP 服务器 |
| `xmlrpc` | 可启动 RPC 服务器 |
| `pickle` | 可执行任意代码 |
| `shelve` | 基于 pickle |
| `marshal` | 可执行任意代码 |
| `importlib` | 可动态导入模块 |
| `gc` | 可获取所有对象引用 |
| `inspect` | 可获取源码和调用栈 |
| `pdb` | 调试器 |
| `dis` | 反汇编 |
| `code` / `codeop` | 代码对象操作 |

### 10.4 受限的 os 函数

以下 `os` 模块函数被禁止：

`system`, `popen`, `execv`, `execve`, `spawnv`, `spawnve`, `remove`, `rmdir`, `rename`, `unlink`, `fork`, `forkpty`, `kill`, `killpg`

允许的 `os` 函数：

`path`, `makedirs`, `getcwd`, `listdir`, `stat`, `exists`, `isfile`, `isdir`, `getsize`, `basename`, `dirname`, `join`, `abspath`, `relpath`

### 10.5 被禁止的内置函数

`exec`, `eval`, `compile`, `__import__`, `breakpoint`

### 10.6 被禁止的属性访问

`__globals__`, `__subclasses__`, `__code__`, `__closure__`, `__defaults__`, `__bases__`, `__mro__`, `__traceback__`, `__builtins__`

允许的 dunder 方法：`__enter__`, `__exit__`, `__iter__`, `__next__`, `__len__`, `__getitem__`, `__setitem__`, `__str__`, `__repr__`, `__bool__`, `__hash__`, `__eq__` 等

### 10.7 权限驱动的沙箱

沙箱的阻止列表会根据插件声明的权限动态调整，但网络能力不再解锁直接 socket：

| 权限 | 解除的沙箱限制 |
|------|----------------|
| `network.access` | 允许通过宿主 NetworkPort 发起受控 HTTP 请求；不解除直接 socket/requests 导入限制 |
| `runtime.async` | 允许使用受控 asyncio 运行时；不代表可以无限创建后台任务 |
| `package.import` | 允许导入已安装在插件隔离依赖目录中的第三方包 |

声明 `package.import` 后，沙箱仅对第三方模块自身的执行帧放行其导入期所需的受控反射；即使嵌套导入令牌已经回退，NumPy 等依赖仍可读取自己的模块 `globals`。插件自身调用 `eval`、`globals` 或访问危险属性仍会被拒绝。插件必须同时在 `requirements.txt` 中固定可审计的依赖版本范围。
| `package.install` | 允许在隔离环境中安装第三方包，安装动作仍由管理员 API 触发 |
| `package.manage` | 允许安装、卸载第三方包 |
| `file.path:/some/path` | 允许读写指定路径的文件（插件数据目录之外的路径） |
| `sandbox.disable` | 仅限内置或强信任插件，完全禁用沙箱，第三方插件不应依赖它 |

`setting.define`、`permission.define`、`audit.define` 和 `audit.write` 只开放宿主网关上的受控 API。插件不允许直接导入插件系统内部同步模块。插件必须通过命名空间校验后才能落库。即使声明了 `database.read` 或 `database.write`，沙箱内也不能直接导入 `django.db`、`django.apps`、`apps.plugin.models`、`apps.setting`、`apps.permission_manager` 或 `apps.audit`；设置、权限和审计必须使用 SDK 3 固定客户端。

例如，如果插件只需要调用第三方 HTTP API，应声明 `network.access` 并使用 `self.http_get()` / `self.http_post()`。不要为了网络访问声明 `sandbox.disable`，也不要直接创建 socket。

```yaml
# 只需网络访问，不需要完全禁用沙箱
permissions:
  - permission: network.access
    purpose: 调用第三方 HTTP API
    effect: 插件可以向管理员配置的第三方地址发起请求
  - permission: api.route
    purpose: 暴露插件配置和回调 API
    effect: 已授权用户可以调用插件 API
```

### 10.8 第三方包隔离环境

每个插件可以有自己的隔离 Python 包环境（venv），与主程序包分离：

**1. 声明依赖**

在插件目录下创建 `requirements.txt`：

```
# plugins/my_plugin/requirements.txt
requests==2.31.0
httpx==0.24.1
```

**2. 声明权限**

```yaml
# plugins/my_plugin/plugin.yaml
permissions:
  - permission: package.install
    purpose: 安装插件 Python 依赖
    effect: 系统会在插件隔离依赖目录中安装 requirements.txt 声明的包
```

**3. 安装依赖**

插件加载时自动检测 `requirements.txt` 并创建隔离环境、安装依赖。宿主会同时核对 requirements 哈希、依赖元数据和虚拟环境中的真实发行包；虚拟环境被重建、损坏或缺包时不会仅凭旧元数据跳过安装。也可以通过 API 手动安装：

```bash
# 安装单个包
curl -X POST http://localhost:8000/api/plugins/my_plugin/packages/install/ \
  -H "Authorization: Bearer YOUR_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"package": "requests"}'

# 卸载包
curl -X POST http://localhost:8000/api/plugins/my_plugin/packages/uninstall/ \
  -H "Authorization: Bearer YOUR_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"package": "requests"}'

# 列出已安装的包
curl http://localhost:8000/api/plugins/my_plugin/packages/ \
  -H "Authorization: Bearer YOUR_TOKEN"
```

**4. 隔离环境结构**

```
plugins/
  my_plugin/
    plugin.yaml
    requirements.txt     ← 依赖声明
    backend/
      __init__.py
    venv/                ← 自动创建的隔离环境
      lib/
        python3.x/
          site-packages/ ← 插件自己的包
```

> **注意**：隔离环境仅提供包隔离（每个插件有自己的 site-packages），不是安全沙箱。目标 worker 模式下，第三方插件不会获得宿主源码 import path，也不能依赖主环境 Django、ORM 或 `apps.*` 包；需要宿主能力时必须通过 SDK/Hook/API 调用宿主网关。

### 10.9 ⚠️ 禁用沙箱保护

只有随系统发布的内置插件或经过强信任审查的插件，才允许通过 `disable_sandbox: true` 禁用沙箱。第三方插件需要沙箱不允许的功能时，应优先等待 worker/container 隔离能力，而不是直接申请禁用沙箱：

```yaml
id: my_plugin
name: 我的插件
version: 1.0.0
disable_sandbox: true    # ⚠️ 高风险操作

permissions:
  - permission: sandbox.disable
    purpose: 以强信任模式运行内置插件
    effect: 插件会绕过沙箱限制并拥有宿主进程权限
```

> **⚠️ 警告：禁用沙箱保护是高风险操作！**
>
> 禁用沙箱后，插件将拥有与主程序相同的权限，可以：
> - 访问文件系统上的任何文件
> - 执行任意系统命令
> - 访问和修改数据库中的任何数据
> - 创建网络连接到任意地址
> - 导入任何 Python 模块
>
> 请仅在以下情况下使用：
> 1. 你完全信任插件的来源
> 2. 插件确实需要沙箱不允许的功能
> 3. 你接受该插件可能造成的一切风险

当插件声明 `disable_sandbox: true` 时，安装和启用操作需要二次确认：

```bash
# 首次安装 - 返回 status=2，包含警告信息
curl -X POST http://localhost:8000/api/plugins/install/ \
  -H "Authorization: Bearer YOUR_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"plugin_id": "my_plugin"}'

# 响应:
# {
#   "status": 2,
#   "msg": "该插件禁用了沙箱保护，存在安全风险。确认要安装吗？",
#   "data": {
#     "plugin_id": "my_plugin",
#     "sandbox_disabled": true,
#     "warning": "禁用沙箱保护的插件将可以访问系统所有资源..."
#   }
# }

# 确认安装 - 传入 confirm_sandbox_disable=true
curl -X POST http://localhost:8000/api/plugins/install/ \
  -H "Authorization: Bearer YOUR_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"plugin_id": "my_plugin", "confirm_sandbox_disable": true}'

# 启用时同样需要确认
curl -X POST http://localhost:8000/api/plugins/my_plugin/enable/ \
  -H "Authorization: Bearer YOUR_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"confirm_sandbox_disable": true}'

# 重载时同样需要确认
curl -X POST http://localhost:8000/api/plugins/my_plugin/reload/ \
  -H "Authorization: Bearer YOUR_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"confirm_sandbox_disable": true}'
```

### 10.10 代码检查

插件加载时会自动进行代码检查，发现受限调用会记录警告：

```
插件 my_plugin 代码检查: /path/to/plugin/backend/handler.py: 发现受限调用 'os.system'
```

> 注意：禁用沙箱的插件会跳过代码检查。

### 10.11 超时控制

插件代码不能自行修改沙箱超时。超时属于宿主策略，由插件管理 API、系统配置或后续 `RuntimeCapabilitySet` 生成逻辑控制；插件只能在 manifest 中声明任务类型和资源需求。

### 10.12 错误隔离

所有插件调用都被 try/except 包裹：

```python
# 事件处理器异常
async def on_error_event(self, event):
    raise RuntimeError("这个异常会被捕获，不会影响其他处理器")

# 节点动作异常
async def on_node_error(self, payload):
    raise RuntimeError("这个异常会被捕获，返回错误响应")
```

---

## 11. 权限系统

### 11.1 可用权限

下表列出 `apps/plugin/permissions.py` 中 `PLUGIN_PERMISSIONS` 全部权限，以及对应的默认风险等级（`PERMISSION_RISKS`：`low` / `medium` / `high` / `critical`）。每个权限在 manifest 中必须声明 `purpose` 和 `effect`。

| 权限 | 风险 | 描述 |
|------|------|------|
| `event.subscribe` | low | 订阅事件 |
| `event.publish` | low | 发布事件 |
| `event.define` | low | 定义自定义事件 |
| `plugin.api` | medium | 注册或调用插件间 API |
| `plugin.hook` | medium | 注册或触发插件间 Hook |
| `node.action` | medium | 注册节点动作 |
| `node.action.critical` | high | 注册需要签名的节点动作 |
| `api.route` | medium | 注册自定义 API 路由 |
| `api.route.signed_webhook` | high | 注册无需用户 JWT、但必须由插件校验签名的入站 Webhook 路由 |
| `api.read` | low | 读取 API 数据 |
| `api.write` | medium | 写入 API 数据 |
| `ws.route` | medium | 注册 WebSocket 路由 |
| `frontend.component` | low | 注册前端组件和插件配置入口 |
| `frontend.page` | low | 注册前端页面或侧边栏菜单项 |
| `frontend.widget` | low | 注册前端小组件 |
| `frontend.dashboard` | low | 注册主界面仪表盘模块 |
| `database.read` | low | 读取数据库 |
| `database.write` | medium | 写入数据库 |
| `cache.read` | low | 读取缓存 |
| `cache.write` | medium | 写入缓存 |
| `auth.token` | medium | 签发本地用户 JWT |
| `auth.two_factor` | medium | 检查并校验用户二次验证 |
| `container.image.read` | low | 读取宿主已发布容器镜像的只读目录 |
| `workspace.runtime.read` | low | 读取脱敏的 Workspace Runtime Pool 目录 |
| `workspace.runtime.lease.read` | low | 读取脱敏的 Workspace Runtime 活动租约摘要 |
| `workspace.runtime.control` | high | 通过宿主控制 Workspace Runtime 生命周期（含 `notify_stop_imminent`） |
| `workspace.runtime.release.verify` | high | 验证 Workspace Runtime 镜像发布签名和安全证明 |
| `workspace.runtime.volume.migrate` | high | 创建、迁移、恢复和清理 Workspace Runtime 卷 RecoveryPoint |
| `workspace.runtime.volume.delete` | high | 删除已停止且无活动租约的受管 Workspace Runtime 持久卷 |
| `workspace.runtime.ticket.issue` | high | 为已授权用户签发一次性 Workspace IDE 票据 |
| `workspace.runtime.event.consume` | high | 消费归属于本插件 Workspace 的 Runtime 事件 |
| `scm.provider.register` | medium | 注册宿主管理的中性 SCM Provider |
| `scm.provider.use` | low | 调用管理员选定的中性 SCM Provider |
| `storage.accounting.provider.register` | high | 注册宿主管理的中性存储核算 Provider |
| `storage.accounting.provider.use` | high | 调用宿主管理的中性存储核算 Provider |
| `setting.define` | medium | 注册插件设置项 |
| `setting.read` | low | 读取插件设置项 |
| `setting.write` | medium | 写入插件设置项 |
| `permission.define` | medium | 注册插件用户权限项 |
| `audit.define` | medium | 注册插件审计动作 |
| `audit.write` | medium | 写入插件审计日志 |
| `file.read` | low | 读取文件（插件数据目录） |
| `file.write` | medium | 写入文件（插件数据目录） |
| `file.path` | medium | 读写指定路径文件（需声明路径，如 `file.path:/tmp`） |
| `node.info` | low | 获取节点信息 |
| `node.command` | medium | 向节点发送命令 |
| `group.read` | low | 读取集群信息 |
| `group.manage` | medium | 管理集群（创建/编辑/删除） |
| `command.read` | low | 读取命令执行结果 |
| `command.execute` | medium | 执行集群命令 |
| `command.execute_node` | low | 在单个节点上执行命令（通过 NodeCommandBus） |
| `file.distribute` | medium | 分发文件到集群 |
| `network.access` | high | 受控 HTTP 网络访问（不允许直接 socket） |
| `webhook.deliver` | high | 通过宿主 Webhook 端口发送出站通知 |
| `notification.send` | medium | 通过宿主消息中心发送站内通知 |
| `plugin.secret.read` | high | 读取本插件宿主密钥明文（仅限运行时注入） |
| `plugin.secret.write` | high | 写入和吊销本插件宿主密钥 |
| `plugin.secret.delegate` | high | 把本插件一次性 Secret 委托给指定目标插件 |
| `plugin.secret.delegation.accept` | high | 接受其他插件定向签发的一次性 Secret 委托 |
| `plugin.invocation.delegate` | high | 签发目标 API 绑定的短期最终用户后台调用委托 |
| `plugin.preference.read` | medium | 读取当前用户在本插件下的偏好设置 |
| `plugin.preference.write` | medium | 写入当前用户在本插件下的偏好设置 |
| `plugin.debug` | medium | 写入本插件调试事件和源码定位信息 |
| `help.search` | medium | 检索系统与已启用插件注册的帮助文档 |
| `package.install` | high | 安装第三方包（隔离环境） |
| `package.manage` | high | 管理第三方包（安装/卸载/列表） |
| `package.import` | medium | 导入已声明的第三方包（插件虚拟环境） |
| `screen.hook` | medium | 注册大屏 Hook |
| `screen.transform_data` | medium | 转换大屏数据 |
| `screen.inject_panel` | medium | 注入大屏面板 |
| `screen.inject_stat` | medium | 注入大屏统计项 |
| `sandbox.disable` | critical | 禁用沙箱保护（⚠️ 仅限受信内置插件） |
| `runtime.async` | high | 使用 asyncio 异步运行时（WebSocket 消费者、流式响应等） |
| `plugin.storage.read` | medium | 读取插件对象存储命名空间下的对象 |
| `plugin.storage.write` | high | 写入插件对象存储命名空间下的对象 |
| `plugin.storage.delete` | high | 删除插件对象存储命名空间下的对象 |
| `plugin.telemetry.read` | medium | 读取 TDengine 时序数据（通过受控 telemetry 端口） |
| `plugin.telemetry.write` | medium | 写入本插件声明的 TDengine 高密度指标流 |
| `plugin.gpu_process.read` | low | 读取节点按进程加速器采样配置（不含进程环境或命令行） |
| `plugin.gpu_process.enable` | high | 启停与配置节点按进程加速器采样，受节点安全开关与宿主上限约束 |
| `plugin.source.archive.create` | medium | 通过宿主创建受控 Git 源码归档 |
| `plugin.authenticated_http.request` | high | 以本插件受管密钥发起认证 HTTP 请求 |
| `plugin.s3.inventory.read` | high | 通过宿主读取 S3 版本与分片聚合用量 |
| `plugin.external_archive.lease.issue` | medium | 签发外部归档跨插件 CAS 写入租约 |
| `plugin.external_archive.import` | high | 使用受控租约导入外部归档 |
| `plugin.scheduler.register` | medium | 注册周期任务到系统调度器 |
| `plugin.scheduler.manage` | medium | 管理本插件已注册的周期任务（取消/重置） |
| `plugin.realtime.publish` | medium | 向插件实时流推送事件（日志/状态变更广播） |
| `worker.enqueue` | high | 向后台 worker 队列入队任务 |
| `worker.handler` | medium | 注册并处理后台 worker 队列任务 |
| `plugin.artifact.upload` | medium | 请求节点将本地文件流式上传到插件对象存储命名空间 |
| `plugin.local_service.manage` | high | 启动并代理插件隔离环境中的本地 HTTP 服务 |
| `node.service_proxy` | high | 代理到在线节点认证连接对端的公开 HTTP、WebSocket 或 TCP 服务端口 |
| `cluster.action.execute` | low | 执行已注册的集群动作 |
| `cluster.action.critical` | low | 执行需要签名的集群动作 |
| `cluster.task.read` | low | 读取集群任务信息 |
| `playbook.read` | low | 读取 Playbook |
| `playbook.edit` | low | 编辑 Playbook |
| `playbook.run` | low | 执行 Playbook |
| `drift.read` | low | 读取漂移检测结果 |
| `drift.write` | low | 写入漂移检测结果 |
| `federation.read` | low | 读取联邦执行状态 |
| `federation.execute` | low | 执行联邦操作 |

风险等级由 `apps/plugin/permissions.py` 的 `PERMISSION_RISKS` 字典和 `get_permission_risk()` 共同决定：未在 `PERMISSION_RISKS` 任何桶中显式列出的权限会回退到 `low`。`high` 与 `critical` 权限必须由管理员显式审批，新增此类权限会触发重新审批流程。

### 11.2 权限检查

```python
def on_load(self):
    # 检查单个权限
    if self.context.has_permission('event.subscribe'):
        self.subscribe_event('node.online')

    # 检查通配符权限
    if self.context.has_permission('*'):
        # 拥有所有权限
        pass
```

### 11.3 权限声明

在 manifest 中声明需要的权限：

```yaml
permissions:
  - permission: event.subscribe
    purpose: 订阅系统事件
    effect: 插件可以在事件发生时执行处理逻辑
  - permission: event.publish
    purpose: 发布插件事件
    effect: 其他插件或系统组件可以收到插件事件
  - permission: api.route
    purpose: 注册插件 API 路由
    effect: 已授权用户可以调用插件 API
  - permission: setting.define
    purpose: 定义插件设置项
    effect: 管理端会展示插件设置 schema
  - permission: setting.read
    purpose: 读取插件设置
    effect: 插件可以读取自己的设置
  - permission: audit.define
    purpose: 定义插件审计动作
    effect: 审计日志可以识别插件动作类型
  - permission: audit.write
    purpose: 写入插件审计日志
    effect: 插件关键操作会写入审计记录
```

每个权限必须声明 `purpose` 和 `effect`，否则清单校验会失败。`purpose` 说明插件为什么需要该权限，`effect` 说明用户批准后会发生什么；二者都支持 i18n。

```yaml
permissions:
  - permission: network.access
    required: true
    purpose:
      zh-CN: 请求第三方告警 API
      en: Request the third-party alert API
    effect:
      zh-CN: 插件可以向外部网络发送 HTTP 请求
      en: The plugin can send HTTP requests to external networks
```

高风险权限必须由管理员在插件管理页审批后才能启用，例如 `network.access`、`sandbox.disable`、`node.action.critical`、`workspace.runtime.control`、`file.path:/...`。`sandbox.disable` 只应出现在内置或强信任插件的特殊审批流程中，第三方插件不要把它作为能力获取方式。未审批的必要权限会返回 `status: 3`，响应中包含 `permission_details`，前端会展示用途、影响和系统风险提示。

审批分两种语义：普通手动审批可以调整可选权限；启用/继续启用流程会携带 `require_required: true`，此时所有 `required != false` 的必要权限必须保留。插件已经启用后，审批接口也会拒绝取消任何必要权限，避免运行中插件失去声明的基础能力。

`database.read` / `database.write` 只用于插件系统提供的声明式模型、逐条声明访问器和受控 SQL，不代表可以直接导入 Django ORM 或修改核心系统表。插件设置、插件用户权限和插件审计项分别使用 `settings`、`permission_items`、`audit_actions` 或对应的 `register_*` 方法声明。

---

## 12. 安装方式与生命周期

### 12.1 加载插件

```bash
# 从目录加载（外置插件已放在 plugins/ 目录下；内置插件位于 src/plugins/，随源码交付，无需安装）
curl -X POST http://localhost:8000/api/plugins/install/ \
  -H "Authorization: Bearer YOUR_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"plugin_id": "my_plugin"}'

# 上传压缩包安装（.zip / .tar.gz / .tgz）
curl -X POST http://localhost:8000/api/plugins/upload/ \
  -H "Authorization: Bearer YOUR_TOKEN" \
  -F "file=@my_plugin.zip"

# 从 Git 仓库安装
curl -X POST http://localhost:8000/api/plugins/install-git/ \
  -H "Authorization: Bearer YOUR_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"git_url": "https://github.com/example/my_plugin.git", "branch": "main"}'

# 禁用沙箱的插件需要二次确认
curl -X POST http://localhost:8000/api/plugins/install/ \
  -H "Authorization: Bearer YOUR_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"plugin_id": "my_plugin", "confirm_sandbox_disable": true}'
```

### 12.2 启用/禁用插件

```bash
# 启用
curl -X POST http://localhost:8000/api/plugins/my_plugin/enable/ \
  -H "Authorization: Bearer YOUR_TOKEN" \
  -H "Content-Type: application/json"

# 启用（禁用沙箱的插件需要确认）
curl -X POST http://localhost:8000/api/plugins/my_plugin/enable/ \
  -H "Authorization: Bearer YOUR_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"confirm_sandbox_disable": true}'

# 禁用
curl -X POST http://localhost:8000/api/plugins/my_plugin/disable/ \
  -H "Authorization: Bearer YOUR_TOKEN"
```

### 12.3 重载插件

```bash
# 普通
curl -X POST http://localhost:8000/api/plugins/my_plugin/reload/ \
  -H "Authorization: Bearer YOUR_TOKEN" \
  -H "Content-Type: application/json"

# 禁用沙箱的插件
curl -X POST http://localhost:8000/api/plugins/my_plugin/reload/ \
  -H "Authorization: Bearer YOUR_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"confirm_sandbox_disable": true}'
```

### 12.4 Git 更新检查与升级

只有通过 Git 安装的插件才支持更新检查。系统会记录安装来源：

```json
{
  "type": "git",
  "url": "https://github.com/example/my_plugin.git",
  "branch": "main",
  "commit": "abc123..."
}
```

检查更新：

```bash
curl http://localhost:8000/api/plugins/my_plugin/git/update-check/ \
  -H "Authorization: Bearer YOUR_TOKEN"
```

典型响应：

```json
{
  "status": 1,
  "data": {
    "plugin_id": "my_plugin",
    "has_update": true,
    "current_commit": "abc123",
    "remote_commit": "def456",
    "current_version": "1.0.0",
    "remote_version": "1.1.0"
  }
}
```

用户确认后升级：

```bash
curl -X POST http://localhost:8000/api/plugins/my_plugin/git/upgrade/ \
  -H "Authorization: Bearer YOUR_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{}'
```

升级会重新执行清单校验、沙箱确认、协议确认、权限审批和依赖检查；如果远端插件更新了 `agreements.version`，用户必须重新同意后才能继续。

### 12.5 卸载插件

```bash
curl -X POST http://localhost:8000/api/plugins/my_plugin/unload/ \
  -H "Authorization: Bearer YOUR_TOKEN"
```

### 12.6 删除插件

管理端只保留“启用、禁用、删除”三个用户动作。禁用会从面板、菜单和节点运行时卸载插件，但保留插件文件与数据库记录；删除会先禁用运行时，再删除插件包和宿主注册记录。内置插件受内置守卫保护，不能通过删除流程移除；禁用操作仍然可用。删除确认框会让管理员选择是否额外清理插件拥有的数据边界：

- `registered_data`：清理插件声明并注册的动态数据表及其业务数据。
- `object_storage`：清理插件对象存储命名空间下的上传文件、制品和日志附件。
- `local_data`：清理服务器本地插件工作数据。未选择时，宿主将 `data/plugin-data/{plugin_id}/` 迁移到 `data/plugin-retained/{plugin_id}/...` 留存。

```bash
curl -X POST http://localhost:8000/api/plugins/my_plugin/delete/ \
  -H "Authorization: Bearer YOUR_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "confirm": true,
    "plugin_id": "my_plugin",
    "cleanup_options": {
      "registered_data": true,
      "object_storage": true,
      "local_data": false
    }
  }'
```

插件持久化数据必须放在 SDK 提供的动态模型、对象存储或插件数据目录中，避免删除流程无法根据管理员选择进行可审计清理。

### 12.7 生命周期流程

运行时生命周期 Hook（由 `@plugin.lifecycle(...)` 装饰器注册）：

```
加载 (on_load) -> 启用 (on_enable) -> 运行中 -> 禁用 (on_disable) -> 卸载 (on_unload)
                                          ↓
                                      重载 (on_unload -> on_load -> on_enable)
```

安装时生命周期阶段（manifest `lifecycle` 字段声明，由 `PluginManager` 记录为 `PluginLifecycleRun` 行，不调用插件 Python 代码）：

| 阶段 | 触发时机 | 记录位置 |
|------|----------|----------|
| `pre_install` / `post_install` | 从目录加载、上传安装、Git 首次安装 | `manager.py:702-712, 2887-2893, 2922, 3001, 3069-3071` |
| `pre_upgrade` / `post_upgrade` | Git 升级、`reload_plugin` | `manager.py:827-829, 862-864, 3000-3001, 3069-3071` |
| `pre_disable` / `post_disable` | `disable_plugin` | `manager.py:1015, 1020` |
| `pre_uninstall` | `delete_plugin` 异步卸载开始 | `manager.py:3104-3106, 3461-3463` |
| `post_uninstall` | `delete_plugin` 异步卸载完成（宿主自动记录，manifest 不可声明） | `manager.py:3410-3412` |

重载失败会回滚到快照并记录 `rolled_back` 状态（`manager.py:871-876`）。安装与卸载阶段不会调用 `on_install` / `on_uninstall` 这类运行时 Hook——它们是宿主侧操作。

### 12.8 注意事项

- 重载会先卸载再加载，`on_unload` 和 `on_load` 都会被调用
- 卸载会清除插件的所有注册（事件订阅、API 路由、节点动作、调度任务、worker handler、本地服务、TCP relay、文档分组）
- SDK Worker handler、manifest 调度任务、本地服务和节点 TCP relay 会按插件所有权自动清理；插件不得跨边界直接操作宿主注册表
- 插件包入口及其全部子模块都会从 `sys.modules` 中删除；`backend.services.*`、`backend.api.*` 等已导入模块不得跨重载复用，确保下次加载使用最新代码
- URL 缓存会在加载/卸载后自动清除

### 12.9 依赖恢复与运行时对账

当某个被依赖的插件从不可用状态重新启用时，`PluginManager._restore_enabled_dependents`（`manager.py:1515`）会按依赖拓扑顺序自动重载所有“数据库状态为已启用、但运行时尚未加载”的必需依赖者。该恢复只重试运行时缺失的插件，不会重复调用已正常加载插件的 `on_enable()`；单个依赖者重载失败只记录其自身错误，不会回滚被依赖插件。

权限审批、协议确认、版本约束和沙箱确认仍在每个依赖者重载前重新校验，系统不会自动授予权限或绕过安全门禁。

`reconcile_runtime_state`（`manager.py:530`）用于 Worker / Scheduler 冷启动和热重载监控器对账：把进程内注册表与数据库 `enabled` 状态对齐，跳过非可选依赖未启用的插件。某个 API 进程启用依赖插件后，Worker、Scheduler 和其他 ASGI 进程会按依赖拓扑补载缺失运行时，无需重启；数据库已禁用的插件会在各进程只卸载本地运行时，不反向改写全局状态。启用、禁用、重载和状态对账在单个进程内串行执行，避免同一插件重复加载。

### 12.10 插件自动热重载

系统设置 `plugin.hot_reload_enabled` 默认开启。ASGI 启动并恢复 enabled 插件后，宿主会启动插件热重载监控器（`apps/plugin/core/hot_reload.py:78` 的 `PluginHotReloadMonitor`），轮询已启用插件目录中的后端、前端和 manifest 文件；检测到变化后只调用该插件的 `reload_plugin(..., operation="hot_reload")`，不会重启 Django 主进程。

重载前同时核对主注册表和加载器保存的运行实例。任一处仍有旧实例时，先卸载本进程旧运行时，再注册新实例；主注册表丢失不代表旧调度任务已经清理。任务注销按插件所有者隔离，不移除相邻插件的任务，且保留数据库中的启用期望状态。

相关设置（`hot_reload.py:118-119, 207`）：

| 设置 | 默认值 | 取值范围 | 说明 |
|------|--------|----------|------|
| `plugin.hot_reload_enabled` | `true` | bool | 是否启用插件热重载监控器 |
| `plugin.hot_reload_poll_interval_seconds` | `2.0` | `0.5`–`30.0` | 轮询间隔 |
| `plugin.hot_reload_debounce_seconds` | `1.0` | `0.2`–`30.0` | 单插件去抖间隔 |

热重载触发的数据库迁移超时由 `plugin.database_migration_timeout_seconds` 控制（属于数据库迁移设置，不在热重载监控器内读取）。

监控的文件后缀：`.py`、`.yaml`、`.yml`、`.json`、`.js`、`.jsx`、`.ts`、`.tsx`、`.vue`、`.css`、`.scss`、`.html`。忽略 `__pycache__`、`node_modules`、`dist`、`build`、`data`、`tests`、`plugin_migrations` 等目录；修改测试代码、夹具或验收结果不会卸载运行中的插件。

热重载边界：

- Django `runserver` autoreload 启用时（`django_autoreload_is_active`，`hot_reload.py:42-48`），插件热重载监控器不会启动，避免两个重载系统互相影响。
- 只扫描已启用插件；未启用插件的文件变化不会导入后端代码，也不会触发表结构同步。
- 忽略 `.git`、`node_modules`、`data`、`.venv`、`backend/plugin_migrations` 等目录，以及宿主生成的 `package_metadata.json` 依赖元数据，避免运行态文件改写造成重载循环。
- 每次热重载会走正常插件加载链路，因此会自动同步动态数据库模型并生成迁移记录文件。
- SQLite 调试进程会自动使用工作区级 Worker 队列命名空间，避免与 PostgreSQL/Docker 部署共用 Redis 时抢占任务；多套 PostgreSQL 部署共用 Redis 时必须显式设置不同的 `TENON_WORKER_QUEUE_NAMESPACE`。

---

## 13. Panel 托管的节点插件

### 13.1 节点插件目录结构

```
plugins/                  # 以外置插件为例；内置插件的 node/ 与 tests/node/ 位于 src/plugins/<组>/<插件 id>/（或平铺 src/plugins/<插件 id>/）下
  your-plugin/
    plugin.yaml              # Panel 插件清单
    node/
      plugin.json            # 节点 bundle 清单（必须）
      handler.py             # 节点显式动作处理器（必须）
    tests/
      node/                   # 该插件专属节点测试，不进入 Node 公共 tests
```

Panel 清单必须声明交付目录：

```yaml
node_bundle:
  path: node
  permissions:
    - node.action
    - node.action.critical
    - runtime.workspace
  runtime_capabilities:
    - workspace
```

`node/plugins/`（Node 仓运行时安装目录）被 gitignore。开发者不得把
具体插件源码复制或提交到 Node 仓；Panel 会在插件启用和节点上线时构建 bundle、
上传对象存储，并通过签名的 `plugin:sync` 动作下发。

### 13.2 节点插件清单 (plugin.json)

```json
{
  "id": "my-plugin",
  "name": "我的节点插件",
  "version": "1.0.0",
  "description": "节点端插件描述",
  "permissions": ["node.action"],
  "node_actions": [
    {
      "name": "ping",
      "handler": "handle_ping",
      "direction": "panel_to_node",
      "critical": true,
      "channel": "command"
    },
    {
      "name": "pong",
      "direction": "node_to_panel",
      "critical": true,
      "channel": "command"
    }
  ]
}
```

### 13.3 节点插件基类

```python
from utils.plugin_manager import NodePluginBase
class MyNodePlugin(NodePluginBase):
    def on_load(self):
        """初始化插件自有状态。"""

    def on_unload(self):
        """释放插件自有状态。"""

    async def handle_ping(self, payload: dict[str, object]) -> None:
        """处理 manifest 显式绑定的 ping 动作。"""
        await self.send_to_server('pong', {'message': payload.get('message', 'pong')})
```

禁止使用中心化 `on_action` 字符串分派。每个 Panel→Node 动作都必须在
`plugin.json` 声明独立 `handler`，加载时一次性解析并注册；Node→Panel 动作只声明
方向，不声明处理器。

### 13.4 节点插件 Hook 列表

| Hook | 触发时机 | 说明 |
|------|----------|------|
| `on_load()` | 插件加载时 | 初始化资源 |
| `on_unload()` | 插件卸载时 | 清理资源 |
| manifest `handler` | 收到对应 Panel 动作时 | 只调用显式注册的独立处理器 |

### 13.5 节点插件权限声明

在 `plugin.json` 中声明权限：

```json
{
  "id": "my-plugin",
  "name": "我的节点插件",
  "version": "1.0.0",
  "permissions": ["node.action", "node.action.critical", "runtime.workspace"],
  "runtime_capabilities": ["workspace"],
  "node_actions": []
}
```

节点端可用权限：

| 权限 | 风险 | 说明 |
|------|------|------|
| `node.action` | 低 | 注册节点动作 |
| `node.action.critical` | 中 | 声明必须经过协议签名的动作；节点插件动作默认全部要求签名 |
| `runtime.workspace` | 中 | 通过 Runtime Port 使用 owner 隔离工作区、缓存与归档解包 |
| `runtime.artifact.download` | 中 | 通过 Runtime Port 下载受信来源制品并校验 SHA-256 与大小 |
| `runtime.process` | 高 | 通过 Runtime Port 启动、探测、停止 owner 绑定的受管工作负载 |

`permissions` 和 `runtime_capabilities` 必须同时在 Panel `plugin.yaml` 的
`node_bundle` 中完整声明，并与 `plugin.json` 完全一致。节点端权限与 Panel
`PLUGIN_PERMISSIONS` 是两套独立命名空间；`runtime.*` 仅在节点 bundle 内有效，
不会出现在 Panel 端 `apps/plugin/permissions.py` 中。节点插件不提供
`network.access`、`file.path`、`process.kill`、`system.execute`、`package.install`、
`package.manage` 或 `sandbox.disable`；出现这些旧权限时加载直接失败。

### 13.6 节点插件运行时接口

| 方法 | 权限 | 说明 |
|------|------|------|
| `send_to_server(action, data)` | 已声明的 node_to_panel action | 把消息交给宿主复验 owner、方向、大小、通道和速率后发送 |
| `runtime.resolve_path/ensure_directory/read_json/write_json/remove/move` | `runtime.workspace` | 只操作当前插件 owner 的受管目录 |
| `runtime.download` | `runtime.artifact.download` | 只允许宿主信任策略认可的 URL，并强制 SHA-256 与大小校验 |
| `runtime.extract_tar` | `runtime.workspace` + `archive.extract` | 在 owner 目录内安全解包，拒绝穿越、链接与特殊文件 |
| `runtime.run_process/start_process/signal_process/probe_process/cleanup_workload` | `runtime.process` | 由宿主执行 direct argv、环境过滤、资源限制和进程所有权校验 |

`runtime.probe_process(workload_id, pid)` 返回进程状态与可选资源用量：

| 字段 | 类型 | 说明 |
|------|------|------|
| `pid` / `status` / `exit_code` / `finished_at` | — | 权威进程状态；非本 owner 的进程直接拒绝 |
| `cpu_usage_pct` | `float \| None` | 相邻两次 probe 之间的 CPU 使用率；首次采样为 `null` |
| `memory_used_bytes` | `float \| None` | 进程 RSS |
| `memory_limit_bytes` | `float \| None` | cgroup `MemoryMax`，读不到时回落宿主机物理内存 |

三个资源字段是可选增强信息：平台缺少 `psutil`、进程已终态或采样失败时统一为
`null`，调用方必须按"无数据"处理，不得当作零值或据此判定进程状态。

插件不得直接导入 `os`、`socket`、`subprocess`、`aiohttp`、`requests`、宿主模块或
其他插件，也不得使用 `open`、动态代码、反射属性和旧宿主便利方法。节点 bundle
不允许 `requirements.txt`，不得在线 pip 安装依赖；需要的业务依赖应进入受管工作
负载环境，而不是插件工作进程。

### 13.7 发送数据到服务器

```python
async def handle_request(self, payload: dict[str, object]) -> None:
    await self.send_to_server('response', {
        'key': 'value',
        'request_id': payload['request_id'],
    })
```

服务器端收到的动作名为：`plugin:{plugin_id}:response`。该回传动作必须预先在
`plugin.json` 中声明为 `node_to_panel`，否则节点运行时拒绝发送。

### 13.8 节点插件加载

节点只加载 Panel 已下发到运行时目录的 bundle：

1. Panel 插件启用或节点上线时读取 `node_bundle.path`。
2. Panel 构建确定性 `tar.gz`，排除测试、数据目录、venv 和缓存文件。
3. Panel 上传对象存储并生成短期预签名 URL、SHA-256、大小和同步请求 ID。
4. Panel 使用独立 Ed25519 发布私钥签署 owner、version、SHA-256、大小、格式、同步请求 ID 和有效期，再通过 HMAC 签名的 `plugin:sync` 下发。
5. Node 在任何下载前验证可信发布者、签名和时间窗；未知密钥、篡改字段和过期签名不会触发网络请求。
6. Node 严格校验 URL、大小、SHA-256、归档成员和 manifest，在同文件系统 staging 目录解包并保存原始签名归档。
7. 每次加载都从原始签名归档恢复并复验 manifest/handler，拒绝安装后文件篡改；随后通过启动消息把源码交给独立工作进程，不从 Node 仓加载业务插件。
8. 新版本加载失败时恢复旧目录和旧运行时，再回传 `plugin:sync:result`。

安装流程会生成独立 Ed25519 私钥种子并加密写入 `data/config.json` 的 `security`
节，节点安装时自动读取，无需额外配置。私钥也可通过
`PLUGIN_BUNDLE_SIGNING_PRIVATE_KEY` / `PLUGIN_BUNDLE_SIGNING_PRIVATE_KEY_FILE`
显式覆盖（文件不得是符号链接且权限不宽于 `0600`），两者只能配置一种。
节点配置可同时保留多个 `key_id:base64-public-key` 信任锚以完成密钥轮换；
未配置可信公钥时节点拒绝安装和加载全部插件。
预签名 URL 默认必须使用 HTTPS；仅精确命中统一下载 allowlist 的私网实验环境可
显式设置 `allow_insecure_trusted_download_http = true`，该开关不能绕过 Ed25519、
SHA-256、大小限制或归档安全校验。

### 13.9 多通道治理

插件实例可以把不同 action 分配到多个系统托管逻辑通道：

- `control`：低频状态和控制事件；
- `telemetry`：仅允许 `node_to_panel` 的高频可观测数据；
- `command`：任务、日志和可靠流式输出。

插件不得创建 WebSocket、监听端口、声明自定义物理通道或使用宿主保留的
`terminal`。系统默认限制每插件最多 32 个 action、3 个逻辑通道，并同时执行
全局/单通道每分钟消息数、并发 action、payload 大小和超时配额；插件 manifest
只能请求使用通道，不能提高任何系统上限。

### 13.10 进程沙箱、崩溃恢复与日志

每个节点插件运行在独立 `python -I` 工作进程。宿主净化环境变量、限制内存、
文件描述符、进程数和文件大小，root Agent 会降权到专用用户；默认还要求 Linux
seccomp 或 macOS sandbox，拒绝 socket、派生进程、执行新程序和高危内核调用。
OS 沙箱不可用时默认拒绝加载，而不是静默降级。

工作进程超时或崩溃只终止该插件进程组。宿主按时间窗限制重启次数，连续崩溃后
把插件熔断隔离；禁用、卸载、升级失败和节点断线都会清理动态 action 与 Runtime
Port 资源。插件 stdout/stderr 经过敏感字段脱敏、单行截断和速率限制后，通过通用
签名 `plugin:runtime_log` 回传 Panel，插件不能自建日志通道。

生产节点建议使用独立节点域名启用 mTLS。Node 校验 Panel CA 和主机名，并提供
客户端证书；Panel 只接受可信反向代理传递的已验证证书，同时校验独立的
`NODE_MTLS_PROXY_SECRET`，并把证书 SHA-256 指纹绑定节点。节点客户端证书不会
发送给对象存储，bundle 完整性仍由 Ed25519 和 SHA-256 独立保护。

节点不得自行 clone 插件仓库、从 Node 源码仓复制内置插件，或在核心代码中根据
插件 ID 添加安装分支。

---

## 14. 最佳实践

### 14.1 插件设计原则

1. **单一职责**：每个插件只做一件事
2. **命名空间**：使用插件 ID 作为事件、动作、设置、权限和审计模块的命名空间
3. **错误处理**：妥善处理异常，提供有意义的错误信息
4. **资源清理**：在 `on_unload` 中清理所有资源
5. **权限最小化**：只请求必要的权限
6. **业务功能插件化**：值班记录、设备巡检这类可独立演进的业务能力应作为插件实现，不再写进主系统 app、主 URL、主前端 views/layouts/components/API helper、初始化权限种子或核心仪表盘逻辑。对应 API 使用 `/api/plugins/{plugin_id}/...`，页面使用插件 `frontend` 的 `type: page` 组件，侧边栏和仪表盘由插件 manifest 注册；不保留 `/api/tasks`、`/api/patrol`、`/duty/`、`/patrol/` 等旧版兼容入口。

### 14.2 事件命名

```
# 好的命名
my_plugin:data_processed
my_plugin:task_completed
my_plugin:error_occurred

# 避免的命名
data_processed          # 缺少命名空间
myPluginDataProcessed   # 格式不统一
```

### 14.3 数据存储

使用声明式数据仓储和插件设置；不要在插件数据目录自建 SQLite 或其他数据库：

```python
enabled = ctx.settings.get("enabled")
records = ctx.data.repository("Record")
```

不要用 `database.write` 直接改核心设置表或权限表。管理员配置使用 manifest `settings` 和 `ctx.settings`；角色能力使用 `permission_items` 和 `ctx.permissions`；业务事实使用 `database_models` 和 `ctx.data`。核心数据使用固定系统客户端，跨插件数据使用目标插件的 API、Hook 或事件，不能直接访问宿主或其他插件表。

### 14.4 异步处理

事件处理器和节点动作处理器应该是异步的：

```python
async def on_node_ping(self, payload):
    # 使用异步操作
    await asyncio.sleep(0.1)
    return {'action': 'plugin:my_plugin:pong', 'data': {}}
```

### 14.5 日志记录

使用 Loguru 日志：

```python
ctx.log.info("信息")
ctx.log.warning("警告")
ctx.log.error("错误")
ctx.log.debug("调试")
```

### 14.6 配置管理

配置必须在 manifest 中声明，并通过固定设置客户端读取：

```python
enabled = ctx.settings.get("enabled")
threshold = ctx.settings.get("threshold")
```

---

## 15. 常见问题

### 15.1 插件加载失败

**问题**：插件加载时抛出异常

**解决**：
1. 检查 `plugin.yaml` 格式是否正确
2. 检查 `api_version: 2`、`sdk_version: "^4.0"`（过渡期接受 `^3.0`），以及后端是否声明对应 Hook/API
3. 查看日志中的错误信息
4. 如果异常包含未声明事件、数据操作或缓存命名空间，补齐 `events`、`database_models[].access` 或 `cache_namespaces` 后重新加载插件

### 15.2 事件处理器不执行

**问题**：发布事件后，处理器没有被调用

**解决**：
1. 检查是否声明了 `event.subscribe` 权限
2. 检查 `plugin.yaml` 的 `events`、`events.subscribe` 或 `subscribed_events` 是否显式声明该事件名；未声明时运行时会拒绝订阅
3. 检查事件名是否匹配
4. 检查处理器方法名是否正确

### 15.3 节点动作无响应

**问题**：发送节点动作后没有收到响应

**解决**：
1. 检查节点是否安装了对应的插件
2. 检查动作名格式是否正确（`plugin:{plugin_id}:{action_name}`）
3. 检查节点插件的 `on_action` 方法是否正确处理了该动作

### 15.4 前端组件不显示

**问题**：注册了前端组件但前端没有显示

**解决**：
1. 检查是否声明了对应权限：普通组件用 `frontend.component`，页面用 `frontend.page`，首页仪表盘模块用 `frontend.dashboard`
2. 检查组件文件路径是否正确
3. 检查插件是否已启用，且当前用户是否拥有组件的 `required_permission`
4. 检查前端是否正确加载了插件组件

### 15.5 导入被禁止的模块

**问题**：插件代码中导入了被禁止的模块

**解决**：
1. 使用插件系统提供的 API 代替直接导入
2. 如果是网络、文件、数据库或第三方包需求，优先声明对应细粒度权限并使用 SDK/Port
3. `disable_sandbox` 只适合内置或强信任插件，第三方插件不要把它作为常规解决方案

### 15.6 禁用沙箱保护

**问题**：插件需要沙箱不允许的功能

**解决**：
1. 先确认是否可以用更细粒度的权限解决：`network.access`、`file.path:/...`、`package.import`、`package.install`、`runtime.async`
2. 如果仍然需要 `subprocess`、`ctypes` 等强危险能力，应作为内置可信插件或等待 worker/container 隔离运行时
3. 只有强信任插件才在 `plugin.yaml` 中添加 `disable_sandbox: true` 和 `sandbox.disable`，并接受二次确认和审计

### 15.7 安装第三方包

**问题**：插件需要使用第三方包

**解决**：
1. 在插件目录下创建 `requirements.txt`
2. 在 manifest 中声明 `package.install` 权限
3. 插件加载时会自动创建隔离 venv 并安装依赖
4. 也可以通过 API 手动管理包

### 15.8 网络访问被阻止

**问题**：插件需要发送 HTTP 请求但被沙箱阻止

**解决**：
1. 在 manifest 中添加 `network.access` 权限，并写清 `purpose` 和 `effect`
2. 通过 `self.http_get()`、`self.http_post()` 或后续 `self.context.network` 发起请求
3. 不要直接 import `requests` 或创建 socket；严格沙箱会把网络访问收敛到受控端口和网络出口策略

---

## 16. API 参考

下表汇总 `/api/plugins/` 下的全部端点。路由声明见 `apps/plugin/urls.py`，视图委托 `apps/plugin/api/plugin_api.py`。除标注为公开的端点外，所有端点均要求 `Authorization: Bearer {jwt_token}`。

### 16.1 插件管理 API

| 方法 | 路径 | 描述 | 权限 |
|------|------|------|------|
| GET | `/api/plugins/` | 获取所有插件列表 | `managePlugins` |
| GET | `/api/plugins/{plugin_id}/` | 获取插件详情 | `managePlugins` |
| POST | `/api/plugins/install/` | 从目录安装插件 | `managePlugins` |
| POST | `/api/plugins/upload/` | 上传压缩包安装（`.zip` / `.tar.gz` / `.tgz`） | `managePlugins` |
| POST | `/api/plugins/install-git/` | 从 Git 仓库安装 | `managePlugins` |
| POST | `/api/plugins/{plugin_id}/enable/` | 启用插件（可带 `enable_dependencies`） | `managePlugins` |
| POST | `/api/plugins/{plugin_id}/disable/` | 禁用插件 | `managePlugins` |
| POST | `/api/plugins/{plugin_id}/reload/` | 重载插件 | `managePlugins` |
| POST | `/api/plugins/{plugin_id}/unload/` | 卸载插件 | `managePlugins` |
| POST | `/api/plugins/{plugin_id}/delete/` | 删除插件，可选清理插件业务记录、托管文件和本地工作数据 | `managePlugins` |
| GET | `/api/plugins/{plugin_id}/uninstall-progress/` | 查询异步卸载进度 | `managePlugins` |
| GET | `/api/plugins/{plugin_id}/logs/` | 获取插件日志 | `managePlugins` |
| POST | `/api/plugins/{plugin_id}/agreements/accept/` | 同意插件协议 | `managePlugins` |
| POST | `/api/plugins/{plugin_id}/permissions/approve/` | 审批插件权限 | `managePlugins` |
| GET | `/api/plugins/{plugin_id}/git/update-check/` | 检查 Git 安装插件是否有更新 | `managePlugins` |
| POST | `/api/plugins/{plugin_id}/git/upgrade/` | 从原 Git 来源升级插件 | `managePlugins` |
| GET | `/api/plugins/{plugin_id}/packages/` | 列出插件包 | `managePlugins` |
| POST | `/api/plugins/{plugin_id}/packages/install/` | 安装插件包 | `managePlugins` |
| POST | `/api/plugins/{plugin_id}/packages/uninstall/` | 卸载插件包 | `managePlugins` |
| GET | `/api/plugins/{plugin_id}/config/` | 获取插件配置入口和当前值 | `changeSettings` |
| PUT | `/api/plugins/{plugin_id}/config/` | 更新插件配置 | `changeSettings` |
| GET\|PUT\|DELETE | `/api/plugins/{plugin_id}/user-preferences` | 当前用户在本插件下的偏好 | `authenticated` |
| GET | `/api/plugins/{plugin_id}/frontend/` | 获取插件前端组件清单 | `authenticated` |
| GET | `/api/plugins/{plugin_id}/static/{file_path}` | 获取插件静态文件（公开，无鉴权） | - |

### 16.1.1 目录与登录方式 API

| 方法 | 路径 | 描述 | 权限 |
|------|------|------|------|
| GET | `/api/plugins/events/` | 获取所有可用事件 | `managePlugins` |
| GET | `/api/plugins/login-methods/` | 获取已启用的登录方式（认证适配器） | - |
| GET | `/api/plugins/components/` | 获取所有已启用插件的前端组件 | `authenticated` |
| GET | `/api/plugins/config-entries/` | 获取所有已启用插件的配置入口 | `authenticated` |
| GET | `/api/plugins/dashboard/modules/` | 获取所有已注册仪表盘模块 | `authenticated` |
| GET | `/api/plugins/dashboard/layout/` | 获取当前用户仪表盘布局 | `authenticated` |
| PUT | `/api/plugins/dashboard/layout/` | 保存当前用户仪表盘布局 | `authenticated` |
| GET | `/api/plugins/slots/{slot_id}/` | 获取宿主槽位贡献 | `authenticated` |
| GET | `/api/plugins/permissions/` | 获取所有权限定义 | `managePlugins` |
| GET | `/api/plugins/permission-risks/` | 获取权限风险等级 | `managePlugins` |

### 16.1.2 节点控制 API

| 方法 | 路径 | 描述 | 插件权限 |
|------|------|------|----------|
| GET | `/api/plugins/{id}/node/usage` | 获取节点实时使用率 | `node.info` |
| GET | `/api/plugins/{id}/node/events` | 查询节点事件 | `node.info` |
| POST | `/api/plugins/{id}/node/event/create` | 创建节点事件 | `node.command` |
| GET | `/api/plugins/{id}/node/alarm` | 获取告警设置 | `node.info` |
| POST | `/api/plugins/{id}/node/alarm/set` | 设置告警 | `node.command` |
| GET | `/api/plugins/{id}/node/performance` | 历史性能数据 | `node.info` |
| GET | `/api/plugins/{id}/node/processes` | 进程列表 | `node.info` |
| POST | `/api/plugins/{id}/node/process/kill` | 终止进程 | `node.command` |

### 16.1.3 集群管理 API

| 方法 | 路径 | 描述 | 插件权限 |
|------|------|------|----------|
| GET | `/api/plugins/{id}/groups` | 集群列表 | `group.read` |
| GET | `/api/plugins/{id}/group/detail` | 集群详情 | `group.read` |
| GET | `/api/plugins/{id}/group/nodes` | 集群节点 | `group.read` |
| POST | `/api/plugins/{id}/group/create` | 创建集群 | `group.manage` |
| POST | `/api/plugins/{id}/group/update` | 更新集群 | `group.manage` |
| POST | `/api/plugins/{id}/group/delete` | 删除集群 | `group.manage` |

### 16.1.4 集群控制 API

| 方法 | 路径 | 描述 | 插件权限 |
|------|------|------|----------|
| POST | `/api/plugins/{id}/command/execute` | 执行命令 | `command.execute` |
| GET | `/api/plugins/{id}/command/info` | 命令信息 | `command.read` |
| GET | `/api/plugins/{id}/command/results` | 节点结果 | `command.read` |
| GET | `/api/plugins/{id}/command/output` | 命令输出 | `command.read` |

### 16.1.5 集群分发 API

| 方法 | 路径 | 描述 | 插件权限 |
|------|------|------|----------|
| POST | `/api/plugins/{id}/distribution/create` | 创建分发任务 | `file.distribute` |
| GET | `/api/plugins/{id}/distribution/tasks` | 任务列表 | `file.read` |
| GET | `/api/plugins/{id}/distribution/detail` | 任务详情 | `file.read` |

### 16.1.6 动态 API 路由

| 方法 | 路径 | 描述 | 权限 |
|------|------|------|------|
| ANY | `/api/plugins/{plugin_id}/{route_path}` | 插件 manifest `api_routes` 声明的动态路由（catch-all，方法由路由 `methods` 决定） | 路由 `required_permission` |

### 16.1.7 实时流 API

| 方法 | 路径 | 描述 | 权限 |
|------|------|------|------|
| WS | `/api/plugins/{plugin_id}/streams/{stream_id_local}` | 插件实时流 WebSocket（单向，需 `ws_ticket`） | `authenticated` |
| GET | `/api/plugins/{plugin_id}/streams/{stream_id_local}/sse` | 插件实时流 SSE（需 `ws_ticket`，由 `django_eventstream` 代理） | `authenticated` |

`ws_ticket` 是一次性票据，由 `ctx.stream.ticket(...)` 或 `host_issue_stream_subscription_ticket(...)` 签发，TTL 30–60 秒。`stream_id` 必须以 `plugin/<plugin_id>/` 开头，由宿主自动加前缀，插件不能伪造其他插件的命名空间。

### 16.2 开发者工具台 API（devtools）

devtools 任务通过 worker 队列 `plugin-devtools` 异步执行，任务类型 `plugin.devtools.run`。长任务返回 `PluginDevtoolsJob`，状态为 `queued` / `running` / `succeeded` / `failed` / `cancelled`。查看与诊断需要 `developPlugins` 或 `managePlugins`；写入型 `api-probe` 需要 `confirm=true` 且额外要求 `managePlugins`；debug 写入能力需要插件声明 `plugin.debug`。

| 方法 | 路径 | 描述 |
|------|------|------|
| GET | `/api/plugins/devtools/catalog` | 获取 devtools 能力目录（SDK 模块、组件、权限矩阵） |
| POST | `/api/plugins/devtools/validate` | 校验插件 manifest 和源码 |
| POST | `/api/plugins/devtools/test` | 执行测试目标（`unit`/`component`/`contract`/`e2e`/`security`/`a11y`） |
| POST | `/api/plugins/devtools/analyze` | 分析前端包体积 |
| POST | `/api/plugins/devtools/profile` | 性能和资源释放画像 |
| GET | `/api/plugins/devtools/jobs/{job_id}` | 查询 devtools 任务状态和脱敏结果 |
| POST | `/api/plugins/{id}/devtools/trace-sessions` | 创建 trace 会话（`redaction_level`: `standard`/`strict`） |
| DELETE | `/api/plugins/{id}/devtools/trace-sessions/{session_id}` | 关闭 trace 会话 |
| GET | `/api/plugins/{id}/devtools/traces` | 查询 trace 事件（`session_id`、`limit` 默认 200） |
| GET | `/api/plugins/{id}/devtools/diagnostics` | 合并 manifest 与运行时声明的事件、动作、前端、API、Hook、审计、模型 |
| GET | `/api/plugins/{id}/devtools/models/{model_name}/rows` | 分页预览声明模型数据（`page`、`page_size` 默认 25，最大 100） |
| GET | `/api/plugins/{id}/devtools/audit` | 分页查询本插件审计日志 |
| POST | `/api/plugins/{id}/devtools/hook-probe` | 调试插件 Hook（`hook_name`、`payload`、`confirm`） |
| POST | `/api/plugins/{id}/devtools/action-probe` | 调试节点动作（`action_name`、`payload`、`confirm`） |
| POST | `/api/plugins/{id}/devtools/api-probe` | 通过真实路由调度器调试 API（`route_path`、`method`、`confirm`、body/query） |
| POST | `/api/plugins/{id}/devtools/stream-probe` | 流探测，只返回脱敏摘要 |
| POST | `/api/plugins/{id}/devtools/storage-probe` | 存储探测，只返回对象数量，不返回对象内容 |
| GET | `/api/plugins/{id}/devtools/source-map` | 源码索引（生产只返回插件相对路径和脱敏摘要） |
| POST | `/api/plugins/{id}/devtools/stacktrace-symbolicate` | 堆栈反解（本地 dev 模式才生成编辑器跳转链接） |

### 16.3 权限风险 API

| 方法 | 路径 | 描述 | 权限 |
|------|------|------|------|
| GET | `/api/plugins/permission-risks/` | 获取权限风险等级 | `managePlugins` |

**权限审批请求**：

```json
POST /api/plugins/my_plugin/permissions/approve/
{
  "approved_permissions": ["network.access", "package.install"],
  "require_required": true
}
```

### 16.4 事件 API

| 方法 | 路径 | 描述 | 权限 |
|------|------|------|------|
| GET | `/api/plugins/events/` | 获取所有可用事件 | `managePlugins` |

### 16.5 前端组件 API

| 方法 | 路径 | 描述 | 权限 |
|------|------|------|------|
| GET | `/api/plugins/components/` | 获取所有前端组件 | `authenticated` |
| GET | `/api/plugins/config-entries/` | 获取所有已启用插件的配置入口 | `authenticated` |
| GET | `/api/plugins/dashboard/modules/` | 获取所有已注册仪表盘模块 | `authenticated` |
| GET\|PUT | `/api/plugins/dashboard/layout/` | 获取/保存当前用户仪表盘布局 | `authenticated` |
| GET | `/api/plugins/slots/{slot_id}/` | 获取宿主槽位贡献 | `authenticated` |
| GET | `/api/plugins/{plugin_id}/frontend/` | 获取插件前端组件 | `authenticated` |
| GET | `/api/plugins/{plugin_id}/static/{file_path}` | 获取插件静态文件（公开） | - |

### 16.6 权限 API

| 方法 | 路径 | 描述 | 权限 |
|------|------|------|------|
| GET | `/api/plugins/permissions/` | 获取所有权限定义 | `managePlugins` |
| GET | `/api/plugins/login-methods/` | 获取已启用的登录方式 | - |

### 16.7 插件设置 API

插件设置复用系统设置接口：

| 方法 | 路径 | 描述 | 权限 |
|------|------|------|------|
| GET | `/api/settings/` | 获取系统设置和插件设置值 | `changeSettings` |
| GET | `/api/settings/schema` | 获取系统设置和插件设置 schema | `changeSettings` |
| PUT | `/api/settings/` | 更新系统设置和插件设置 | `changeSettings` |
| GET | `/api/plugins/{plugin_id}/config/` | 获取插件配置入口和当前值 | `changeSettings` 或 `config_entry.required_permission` |
| PUT | `/api/plugins/{plugin_id}/config/` | 更新插件配置（只接受本插件命名空间） | `changeSettings` 或 `config_entry.required_permission` |

请求示例：

```json
PUT /api/settings/
{
  "plugin.my_plugin": {
    "enabled": true,
    "threshold": 80
  }
}
```

### 16.8 用户偏好 API

| 方法 | 路径 | 描述 | 权限 |
|------|------|------|------|
| GET | `/api/plugins/{plugin_id}/user-preferences` | 获取当前用户在本插件下的偏好 | `authenticated` + 插件声明 `plugin.preference.read` |
| PUT | `/api/plugins/{plugin_id}/user-preferences` | 写入当前用户偏好 | `authenticated` + 插件声明 `plugin.preference.write` |
| DELETE | `/api/plugins/{plugin_id}/user-preferences` | 删除当前用户偏好 | `authenticated` + 插件声明 `plugin.preference.write` |

宿主只允许读写当前用户在当前插件下的数据，并拒绝 token、Secret、密码、预签名 URL、下载票据等敏感值。

### 16.9 请求/响应格式

**请求头**：
```
Authorization: Bearer {jwt_token}
Content-Type: application/json
```

**成功响应**：
```json
{
  "status": 1,
  "msg": "success",
  "data": {...}
}
```

**失败响应**：
```json
{
  "status": 0,
  "msg": "错误信息",
  "data": ""
}
```

**需要确认的响应（沙箱禁用）**：
```json
{
  "status": 2,
  "msg": "该插件禁用了沙箱保护，存在安全风险。确认要安装吗？",
  "data": {
    "plugin_id": "my_plugin",
    "sandbox_disabled": true,
    "warning": "禁用沙箱保护的插件将可以访问系统所有资源，包括文件系统、网络和系统命令。请确保您信任该插件的来源。",
    "manifest": {...}
  }
}
```

**需要协议确认的响应**（`status: 5`、`code: PLUGIN_AGREEMENT_REQUIRED`）：
```json
{
  "status": 5,
  "code": "PLUGIN_AGREEMENT_REQUIRED",
  "data": {
    "agreements": [...],
    "usage_guide": {...}
  }
}
```

**需要依赖确认的响应**（启用插件但存在必需依赖未启用）：
```json
{
  "status": 6,
  "code": "PLUGIN_DEPENDENCY_ENABLE_CONFIRMATION_REQUIRED",
  "data": {
    "dependency_enable_plan": [...]
  }
}
```

---

## 附录：示例插件与测试夹具

- 仓库在 `src/plugins/devtools/example_plugin/` 提供了一个可运行的示例插件
  （内置 devtools 分组），演示清单声明、事件订阅、设置定义与前端组件注册，
  可将其作为编写插件的参考骨架；自动化验证使用其自带 pytest 测试
  （从主仓根目录运行 `pytest src/plugins/devtools/example_plugin/tests`）。
- `src/plugins/test_plugin/` 是宿主保留的插件系统测试夹具（`test_placement: plugin_only`），
  用于验证声明式 SDK、沙箱隔离与运行时能力，不作为业务插件使用，也不要以它为开发模板。

---

## 17. 集群扩展功能 API

### 17.1 Playbook（命令模板库）

#### 面板端 API

| 方法 | 权限 | 说明 |
|------|------|------|
| `run_playbook(playbook_uuid, group_id, params, user_id)` | `playbook.run` | 执行 Playbook，返回 Run UUID |
| `get_task_trend(task_uuid, days)` | `cluster.task.read` | 获取任务执行趋势 |
| `get_task_batch_diff(batch_id)` | `cluster.task.read` | 获取批次输出差异 |

```python
def on_load(self):
    # 执行 Playbook
    run_uuid = self.run_playbook(
        playbook_uuid='playbook-uuid',
        group_id=1,
        params={'service_name': 'nginx'},
    )

    # 获取任务趋势
    trend = self.get_task_trend('task-uuid', days=7)

    # 获取批次输出差异
    diff = self.get_task_batch_diff('batch-uuid')
```

#### Playbook Hook

| Hook | 触发时机 | 可拦截 |
|------|----------|--------|
| `before_playbook_run` | Playbook 执行前 | ✅ 返回 `{"action": "block"}` 阻止执行 |
| `before_playbook_step` | 每步执行前 | ✅ 返回 `{"action": "block"}` 阻止该步 |
| `on_playbook_step_complete` | 每步完成后 | 通知 |
| `on_playbook_complete` | Playbook 完成后 | 通知 |

```yaml
# plugin.yaml
plugin_hooks:
  - name: before_playbook_run
    handler: on_before_playbook_run
  - name: on_playbook_complete
    handler: on_playbook_complete
```

```python
def on_before_playbook_run(self, payload):
    playbook_uuid = payload.get('playbook_uuid')
    group_id = payload.get('target_group_id')
    # 可返回 {"action": "block"} 阻止执行
    return {"action": "allow"}

def on_playbook_complete(self, payload):
    status = payload.get('status')
    run_uuid = payload.get('playbook_run_uuid')
    self.send_notification('Playbook 完成', f'运行 {run_uuid} 状态: {status}')
```

### 17.2 漂移检测

#### 面板端 API

| 方法 | 权限 | 说明 |
|------|------|------|
| `trigger_drift_detection(profile_uuid, user_id)` | `drift.write` | 触发漂移检测，返回 Run UUID |
| `get_drift_findings(run_uuid)` | `drift.read` | 获取漂移发现列表 |

```python
def on_load(self):
    # 触发漂移检测
    run_uuid = self.trigger_drift_detection('profile-uuid')

    # 获取发现
    findings = self.get_drift_findings(run_uuid)
    for f in findings:
        print(f"节点 {f['node_name']} 探针 {f['probe_name']}: {f['severity']}")
```

#### 漂移检测 Hook

| Hook | 触发时机 | 可拦截 |
|------|----------|--------|
| `before_drift_run` | 漂移检测开始前 | ✅ 返回 `{"action": "block"}` 阻止 |
| `on_drift_finding` | 发现漂移时 | 通知 |
| `on_drift_complete` | 检测完成时 | 通知 |

```python
def on_drift_finding(self, payload):
    node_uuid = payload.get('node_uuid')
    severity = payload.get('severity')
    if severity == 'critical':
        self.send_notification('严重漂移', f'节点 {node_uuid} 发现严重配置漂移', level='error')
```

### 17.3 联邦执行

#### 联邦 Hook

| Hook | 触发时机 | 可拦截 |
|------|----------|--------|
| `before_federation_execute` | 联邦执行前 | ✅ 返回 `{"action": "block"}` 阻止 |
| `on_federation_step_complete` | 每个成员集群完成后 | 通知 |

```python
def on_federation_step_complete(self, payload):
    federation = payload.get('federation_uuid')
    group = payload.get('group_name')
    succeeded = payload.get('succeeded')
    failed = payload.get('failed')
    if failed > 0:
        self.send_notification('联邦执行', f'集群 {group} 有 {failed} 个失败', level='warning')
```

### 17.4 文件分发

#### 文件分发 Hook

| Hook | 触发时机 | 可拦截 |
|------|----------|--------|
| `before_file_deploy` | 文件分发前 | ✅ 返回 `{"action": "block"}` 阻止 |
| `on_file_deploy_complete` | 分发完成后 | 通知 |

### 17.5 命令执行

#### 命令执行 Hook

| Hook | 触发时机 | 可拦截 |
|------|----------|--------|
| `before_command_execute` | 命令下发前 | ✅ 返回 `{"action": "block"}` 阻止，`{"action": "warn"}` 警告 |
| `on_command_complete` | 命令完成后 | 通知 |

```python
def on_before_command_execute(self, payload):
    shell = payload.get('shell', '')
    # 检查是否包含危险命令
    if 'rm -rf' in shell:
        return {"action": "block", "message": "危险命令被拦截"}
    return {"action": "allow"}
```

### 17.6 通知 API

| 方法 | 权限 | 说明 |
|------|------|------|
| `send_notification(title, content, level, *, link_url="", link_label="")` | `notification.send` | 发送站内通知，可附带站内跳转 |

```python
# 面板端
self.send_notification('告警', 'CPU 使用率超过 90%', level='warning')

# 带站内跳转：link_url 必须是站内绝对路径
# （拒绝 //host、协议写法、.. 段与百分号编码）
self.send_notification(
    '训练任务失败',
    '训练任务 abc 运行失败',
    level='error',
    link_url='/plugins/my-plugin/jobs/abc',
    link_label='查看任务',
)

# 节点端
await self.send_notification('节点告警', f'节点 {hostname} 磁盘空间不足', level='error')
```

`link_label` 建议留空：消息中心会按收件人语言回退到内置文案
（`messages.actions.openTarget`）。插件无法知道收件人的界面语言，
发送端硬编码文案会让其他语言用户看到错误语言。`link_url` 经
`NotificationSendRequest` 校验后写入 `Message.link_url`，前端渲染前
还会再经 `safeInternalRedirect` 做二次校验。

### 17.7 事件桥接

面板端的 `DomainEventBus` 事件会自动桥接到插件 `EventBus`，插件可以订阅：

```python
def on_load(self):
    # 订阅集群命令完成事件
    self.subscribe_event('command.completed', self.on_command_done)

    # 订阅漂移检测事件
    self.subscribe_event('cluster.drift_run_started', self.on_drift_started)
    self.subscribe_event('cluster.federation_step_completed', self.on_federation_done)
```

### 17.8 集群动作提供者

插件可以注册自定义集群动作，通过 `plugin.yaml` 声明：

```yaml
permissions:
  - permission: cluster.action.execute
    purpose: 注册插件集群动作提供者
    effect: 系统可以在授权流程中调用插件提供的集群动作

cluster_actions:
  - provider_class: backend.providers.AnsibleProvider
    actions:
      - action_id: ansible.playbook
        required_permission: cluster.action.ansible
```

```python
# backend/providers/ansible_provider.py
from src.plugin_sdk.cluster_actions import (
    ClusterActionProvider, ClusterActionSpec, ActionParam, ActionEvent, ActionEventType,
)

class AnsibleProvider(ClusterActionProvider):
    def get_actions(self):
        return [
            ClusterActionSpec(
                action_id='ansible.playbook',
                label='执行 Ansible Playbook',
                params=(
                    ActionParam(name='playbook', type='string', required=True),
                    ActionParam(name='inventory', type='string'),
                ),
                risk_level='caution',
                required_permission='cluster.action.ansible',
                provider_id='ansible',
            ),
        ]

    async def execute(self, action_id, params, node_uuids, context):
        yield ActionEvent(event_type=ActionEventType.STARTED, message='开始执行')
        # ... 执行逻辑 ...
        yield ActionEvent(event_type=ActionEventType.COMPLETED, message='执行完成')
```

---

## 18. 节点端插件 API 扩展

### 18.1 新增便利方法

| 方法 | 权限 | 说明 |
|------|------|------|
| `get_node_telemetry()` | `system.info` | 获取 CPU/内存/磁盘/负载实时数据 |
| `get_node_base_info()` | `system.info` | 获取主机名/OS/架构/内核/启动时间 |
| `get_network_info()` | `system.info` | 获取网络接口/IP/流量统计 |
| `send_notification(title, content, level)` | `notification.send` | 向 Panel 发送站内通知 |
| `execute_cluster_command(group_id, shell, strategy)` | `command.execute` | 在集群上执行命令 |
| `subscribe_event(event_name, callback)` | `event.subscribe` | 订阅 Panel 事件 |

### 18.2 遥测数据

```python
def on_periodic(self):
    """定时检查节点状态"""
    telemetry = self.get_node_telemetry()
    cpu = telemetry.get('cpu_percent', 0)
    memory = telemetry.get('memory', {}).get('percent', 0)

    if cpu > 90 or memory > 90:
        # 向 Panel 发送告警通知
        import asyncio
        asyncio.create_task(self.send_notification(
            '节点资源告警',
            f'CPU: {cpu}%, 内存: {memory}%',
            level='warning'
        ))
```

### 18.3 网络信息

```python
def on_action(self, action, payload):
    if action.endswith(':get_network'):
        info = self.get_network_info()
        # info = {
        #     'interfaces': {'eth0': [{'type': 'ipv4', 'address': '192.168.1.1'}]},
        #     'io': {'bytes_sent': 12345, 'bytes_recv': 67890, ...}
        # }
        await self.send_to_server('network_info', info)
```

### 18.4 事件订阅

```python
def on_load(self):
    # 订阅 Panel 端的命令完成事件
    self.subscribe_event('command.completed', self.on_command_done)

async def on_command_done(self, data):
    task_uuid = data.get('task_uuid')
    succeeded = data.get('succeeded')
    failed = data.get('failed')
    await self.send_to_server('command_summary', {
        'task_uuid': task_uuid,
        'succeeded': succeeded,
        'failed': failed,
    })
```

### 18.5 新增节点端权限

| 权限 | 风险 | 说明 |
|------|------|------|
| `notification.send` | 中 | 向 Panel 发送通知 |
| `command.execute` | 高 | 在集群上执行命令 |
| `command.read` | 低 | 读取命令执行结果 |
| `drift.read` | 低 | 读取漂移检测结果 |
| `drift.write` | 高 | 触发漂移检测 |

### 18.6 节点端安全约束

- 所有新增 API 都需要对应权限声明
- `send_notification` 走 WebSocket 通道，不直接访问数据库
- `execute_cluster_command` 通过 Panel 执行，节点端不直接发命令到其他节点
- `subscribe_event` 通过事件桥接器接收，失败不影响主流程

---

## 19. 安全最佳实践

### 19.1 插件安全检查清单

- [ ] 只请求必要的权限
- [ ] 不在插件中硬编码 token/key/secret
- [ ] 用户输入必须校验后再使用
- [ ] 文件操作限制在数据目录内
- [ ] 网络请求使用 HTTPS
- [ ] 不信任来自节点的数据（需校验）
- [ ] 审计关键操作
- [ ] 错误信息不泄露敏感数据

### 19.2 节点端安全

- 插件代码在沙箱中运行，危险模块被阻止
- 本地工作文件通过 `ctx.storage` 读写，存放于宿主 `data/plugin-data/{id}/` 目录
- 网络访问需要 `network.access` 权限和受控出口声明
- 第三方插件不得直接执行系统命令；需要命令能力时通过宿主命令/节点 API、审批 Hook 和审计链路
- 所有 `plugin:*` 动作需要 HMAC 签名

### 19.3 面板端安全

- 插件 API 走 `/api/plugins/{id}/...`，不走主系统路由
- 插件设置在 `plugin.{id}` 命名空间内，不能覆盖核心设置
- 插件权限自动归一化为 `plugin.{id}.{perm}`
- 审计模块限制在 `插件:{id}` 命名空间
- 插件间调用必须通过 `plugin_apis`/`plugin_hooks`，不能直接 import

---

## 20. 0 信任沙箱改造指南

本章面向已有插件维护者。目标是把“能在当前系统跑”的插件改成“严格沙箱也能跑”的插件。

### 20.1 改造总原则

旧插件常见写法是继承 `BasePlugin` 后直接使用内部工具、ORM、HTTP 客户端或宿主对象。目标严格沙箱下，第三方插件只应该知道三类东西：

1. `plugin.yaml` 中声明的能力。
2. 独立 SDK（目标包名建议为 `src.plugin_sdk`）暴露的类型、装饰器和 `ctx.*` 宿主 API。
3. 通过 manifest 声明并由宿主网关调用的插件 Hook/API。

API v1 数据/缓存兼容层已经删除。迁移器仍会识别旧 `pluginsdk.*`、`BasePlugin` 数据方法和旧 manifest 字段并报告精确源码位置，但运行时不会导出别名、警告包装器或隐式回退。插件运行能力只来自 API v2 manifest、管理员审批和 SDK 3 宿主能力网关。

### 20.2 manifest 改造

**旧写法：**

```yaml
permissions:
  - api.route
  - network.access
```

**新写法：**

```yaml
permissions:
  - permission: api.route
    purpose:
      zh-CN: 注册插件消息回调 API
    effect:
      zh-CN: 已授权用户可以调用插件 API
  - permission: network.access
    purpose:
      zh-CN: 调用企业微信机器人 Webhook
    effect:
      zh-CN: 插件可以向管理员配置的企业微信地址发送 HTTPS 请求
```

所有固定定义项优先写在 manifest：

```yaml
settings:
  - key: enabled
    label: 启用插件
    type: bool
    default: true

permission_items:
  - permission: view
    translate: 查看插件页面
    description: 允许用户访问插件页面和 API

audit_actions:
  - action: 发送通知
    module: 通知
    description: 插件发送外部通知
```

`on_load()` 中的 `register_setting()`、`register_permission()`、`register_audit_action()` 只用于运行时确实动态变化的定义；固定定义继续放在代码里会降低安装前审查质量。

### 20.3 导入改造

**旧写法：**

```python
from util.logger import Log
from util.response_serializers import api_success
from apps.user_manager.models import User
```

迁移器会把旧宿主导入、旧 `BasePlugin` 方法和旧 `pluginsdk` 导入报告为必须删除的来源位置；运行时没有兼容导出。

**SDK 3 写法：**

```python
from src.plugin_sdk import Plugin


plugin = Plugin("my_plugin")


@plugin.handler("on_node_online")
async def on_node_online(ctx, event):
    ctx.log.info("节点上线", node=event.data.get("uuid"))


@plugin.handler("api_hello")
def api_hello(ctx, request):
    return ctx.http.success({"message": "hello"})
```

如果要访问用户信息，不要 import 模型，也不要声明泛型数据库访问；改用 manifest 审批的固定用户客户端：

```yaml
system_services:
  users:
    - operation: summaries.read
      purpose: { zh-CN: 展示记录创建人姓名 }
```

```python
def get_username(ctx, user_id):
    response = ctx.users.get_summaries(user_ids=(user_id,))
    return response.users[0].username if response.users else ""
```

### 20.4 数据库改造

插件自己的业务表用 `database_models`：

```yaml
permissions:
  - permission: database.read
    purpose: 读取插件自有记录
    effect: 插件可以读取 plugin.<id> 命名空间下的业务表
  - permission: database.write
    purpose: 写入插件自有记录
    effect: 插件可以维护 plugin.<id> 命名空间下的业务表

database_models:
  - name: Record
    table: records
    fields:
      user_id:
        type: int
        index: true
      title:
        type: str
        max_length: 255
      created_at:
        type: datetime
        auto_now_add: true
```

核心数据使用固定系统客户端；其他插件的数据使用其公开的 Plugin API、Hook 或事件合同。API v2 不提供泛型外部模型访问。

不要这样做：

```python
from django.db import connection
from apps.setting.models import Settings
```

插件没有 SQL 入口。需要新的查询形状时，在本插件 `database_models[].access` 中增加固定过滤、排序、聚合或原子更新声明，并补充权限、并发和边界测试。

### 20.5 网络改造

**旧写法：**

```python
import requests

requests.post(webhook, json=body, timeout=5)
```

**禁止的旧写法：**

```python
response = self.http_post(webhook, json=body, timeout=5)
```

**SDK 3 写法：**

```python
response = ctx.network.post("notify-webhook", json=body, timeout=5)
```

manifest 必须声明网络出口：

```yaml
network:
  egress:
    - name: notify-webhook
      schemes: [https]
      hosts: [qyapi.weixin.qq.com]
      methods: [POST]
      timeout_seconds: 5
      purpose: 发送企业微信机器人消息
```

插件不得把 `network.access` 写成任意 URL 代理，也不存在 `self.http_post()` 兼容回退。

### 20.6 文件和上传改造

插件私有文件通过宿主存储端口访问。以下旧写法已禁止：

```python
self.ensure_data_dir("images")
self.save_uploaded_file(uploaded_file, "images/example.png")
return self.data_file_response("images/example.png", as_attachment=False)
```

SDK 3 写法：

```python
ctx.storage.write("images/example.png", uploaded_file.bytes)
return ctx.http.file_response("images/example.png", as_attachment=False)
```

只在确实需要访问宿主固定目录时申请 `file.path:/absolute/path`。不要申请泛化 `file.path`，不要使用相对路径、符号链接、硬链接或从上传文件名直接拼路径。

### 20.7 跨插件调用改造

**旧思路：** import 另一个插件模块或从注册表直接取插件对象。

**新思路：** provider 声明 API/Hook，consumer 声明依赖和 scoped permission。调用只能经过宿主网关，不能 import provider 模块，也不能从注册表拿 provider 对象。

Provider：

```yaml
permissions:
  - permission: plugin.api
    purpose: 暴露状态查询 API
    effect: 已授权依赖插件可以查询当前插件状态

plugin_apis:
  - name: get_status
    handler: plugin_get_status
    description: 获取状态
```

Consumer：

```yaml
permissions:
  - permission: plugin.api
    purpose: 调用 provider_plugin.get_status
    effect: 当前插件可以读取 provider_plugin 暴露的状态
  - permission: plugin.api:provider_plugin.get_status
    purpose: 调用指定跨插件 API
    effect: 只允许访问 provider_plugin.get_status

dependencies:
  - provider_plugin
```

```python
status = self.call_plugin_api("provider_plugin", "get_status")
```

目标 SDK 写法：

```python
status = ctx.plugins.call_api("provider_plugin", "get_status")
```

### 20.8 异步、长任务和依赖改造

不要在 HTTP/WS 请求路径里做这些事：

- 安装 pip 包。
- 创建 venv。
- 启动线程或进程。
- 长时间 hash 大文件。
- 长时间网络请求。
- 轮询 Redis 等待节点响应。

需要长任务时，改成 worker/outbox/任务队列模型。需要异步运行时必须声明 `runtime.async`，但这只表示可以使用受控异步能力，不表示插件可以无限创建后台任务。

第三方依赖：

- `requirements.txt` 只写 PyPI 包和版本约束。
- 需要导入第三方包时声明 `package.import`。
- 需要由管理员安装包时声明 `package.install` 或 `package.manage`。
- 不要把插件 venv 当安全边界；它只是包隔离，不是执行隔离。

#### 20.8.1 训练类插件边界

训练平台插件必须把 `training-core` 视为任务、项目、预算和产物的事实源；
训练调度（原 `training-scheduler` 插件，2026-12 并入 `training-core`）只能
保存队列和 GPU 分配投影。队列取消、重排、调度
恢复等管理动作不能要求前端同时调用多个接口来维持一致性；服务层必须通过
`plugin_api`、Hook 或事件在事务提交后同步事实状态，并提供幂等键或可重放
reconciler。

资源池和预算接口必须 fail-closed：项目池和用户池额度不得降低到
`used + reserved` 以下；月度 reset 只能清零已结算的 used，不能清除在飞任务
reserved。破坏性清理、强制取消、Agent 写操作和高成本训练提交必须经过权限、
审批和审计。

Agent 优化插件默认只能做只读分析和建议生成。任何提交训练、取消任务、修改实验、
调整队列、清理产物或消耗预算的 `invoke_operation` 都必须先通过本地冻结 payload
parser，拒绝未知字段；随后校验最终用户权限、插件声明权限、项目归属、预算预检、
幂等键和审批门控。审批回调重放时也必须重新执行预算/项目访问校验，不能只依赖
首次申请审批时保存的上下文。

Venv Runner 不是安全边界本身。普通用户训练任务必须以 restricted isolation
运行；无法创建 per-job 用户、无法启用 `systemd-run` 或未显式允许 fallback 时，
Node 端必须拒绝启动，禁止静默退回基础用户或宿主进程直接执行。

Runner 执行清理时必须发布可审计事件。容器、进程、工作目录、实时流和缓存清理
全部完成后发布 `runner.cleanup.completed`；节点清理、工作目录删除或非幂等资源
释放失败时发布 `runner.cleanup.failed`，payload 至少包含 `runner_kind`、
`source_plugin`、`job_id`、`project_id`、`node_uuid`、执行 handle、资源标识、
`retain_artifacts`、`error_code` 和脱敏后的 `error_summary`。未知或已清理的
exec handle 必须保持幂等 no-op，不能制造重复 cleanup 事件；事件发布失败只能
记录日志，不能反向破坏已完成的资源释放。`training-core` 负责订阅这些事件并
物化到 `TrainingJobTimelineEvent` / `TrainingFailureDiagnosis`，Runner 插件不得
直接写 core 表。

任务时间线和故障诊断由 `training-core` 持久化。`TrainingJobTimelineEvent`
用于记录任务阶段、runner/scheduler 观察事件、操作者、耗时、错误码和审计关联；
`TrainingFailureDiagnosis` 用于记录诊断 code、severity、修复建议和 resolved 状态。
读接口允许对这些表做幂等物化，便于刷新后恢复和审计查询，但不得因为页面刷新而
发布新的领域事件或触发 runner/scheduler 外部副作用。`training.job.timeline.recorded`、
`training.job.diagnosis.updated` 等事件应由任务状态变更、runner 日志摄取或周期 worker
等写路径在事务提交后发布，并通过 outbox/replay 保证失败可恢复。当前训练核心使用
`training_core.materialize_job_observability` worker 统一执行这类物化，日志摄取和
scheduler/runner hook 只在事务提交后入队该 worker。

项目管理员可以通过 `training-core` 的诊断处理 API 将某条诊断标记为已处理；
该动作只写 `TrainingFailureDiagnosis.resolved_at`、审计和 `training.job.diagnosis.resolved`
outbox 事件，不会自动执行容器/进程清理、事件重放、队列调整或 Agent 修复。任何会
改变运行资源、预算、队列或产物的修复动作必须另走权限、幂等和审批门控。

`runner_cleanup_failed` 的实际修复入口必须由 `training-core` 持有：项目管理员发起
cleanup 重放后，先通过 ApprovalService 申请 `training.runner.cleanup.replay` 审批；
审批通过后，`training-core` 只能调用发布该失败事件的 runner 插件所声明的
`training.runner.cleanup.replay` plugin_api，并传入从原始 `runner.cleanup.failed`
事件中提取的脱敏字段。Runner 插件不得接受完整 job spec、Secret、任意 shell 或前端
原始参数；必须拒绝未知字段，按 job/node/container/process 标识幂等重放清理，并再次
发布 `runner.cleanup.completed` 或 `runner.cleanup.failed`。

### 20.9 前端改造

插件前端页面必须放在插件 `frontend/` 下，通过 manifest 注册：

```yaml
permissions:
  - permission: frontend.page
    purpose: 提供插件业务页面
    effect: 管理端菜单可以加载插件页面

frontend:
  - name: MyPluginPage
    type: page
    entry: MyPluginPage.vue
    route: /plugins/my-plugin
    menu_title: 我的插件
    required_permission: plugin.my_plugin.view
```

不要在主前端为插件业务新增固定路由、固定页面或硬编码 API helper。插件前端请求应走插件 API 基址，不要直接调用其他插件或核心私有接口。

### 20.10 改造验收清单

- [ ] `plugin.yaml` 每个权限都有 `purpose` 和 `effect`。
- [ ] 固定设置、权限、审计、前端入口、API、Hook 都在 manifest 可见。
- [ ] 目标第三方插件只导入独立 SDK 和已审批依赖；没有直接导入 `apps.*`、`util.*`、`django.*`、`apps.plugin.base` 或其他插件后端模块。
- [ ] 系统数据全部通过固定系统客户端，跨插件数据全部通过公开 API/Hook/事件合同。
- [ ] 网络请求没有直接 import `requests` 或 `socket`。
- [ ] 文件读写都在插件数据目录，外部路径有精确 `file.path:/...`。
- [ ] 跨插件调用有 `dependencies` 和 scoped permission。
- [ ] API 路由都有 `required_permission`，公开路由显式 `allowAny` 并经过安全评审。
- [ ] 高风险能力有审计和失败降级，不在事务内执行外部副作用。
- [ ] 插件禁用或卸载后，事件订阅、API/WS 路由、前端入口、worker 任务都能停止或不可用。

### 20.11 受管用户与隔离进程

节点插件声明 `user.managed` 能力及精确权限 `runtime.user.managed` 后，可以通过 Runtime Port 的 `ensure_temporary_user(external_key, quota_bytes=..., acquire_ref=...)`、`release_temporary_user(external_key, ref=...)`、`list_temporary_users()` 和 `cleanup_temporary_user(external_key, force=...)` 使用本插件的临时账户。`external_key` 应来自宿主校验后的最终用户身份；不得直接采用终端用户提交的身份字段。引用键重复申请或释放保持幂等。

持久 home 使用独立平台用户私有组。运行任务前，宿主校验平台账户归属与当前工作负载引用，再把任务账户加入该组；插件不能选择其他 owner 或其他最终用户的组。POSIX home 为 `2770`，任务 `umask` 为 `0007`，以便同一最终用户的不同任务复用缓存，不向其他用户开放。Windows 使用独立本地组和明确的目录 ACL。

启动受控任务同时需要 `process.managed`、`process.isolation` 与 `runtime.process`。Linux 使用 systemd service 的执行与 cgroup 属性；显式允许的 setpriv 回退只提供账户切换。macOS 使用独立 UID、进程数上限和账户级 CPU/内存监督；该监督并不等同于 cgroup 的内核硬限额。Windows 在恢复主线程前把原生登录进程加入 Job Object；临时口令仅存在启动器内存中。

`disk_limit_mb` 在进程启动前应用到工作目录。文件系统支持时使用 project quota，否则使用有固定容量上限的镜像卷：Linux 为 ext4 loop 卷、macOS 为 HFS+ sparseimage、Windows 为 VHDX。节点需安装对应原生工具并具备挂载权限。容量不足或挂载失败会拒绝启动；已有卷不能在线变更容量。镜像和恢复记录保存在宿主数据根的私有目录，插件不得读取或改写。

清理必须先迁出需要保留的文件，再卸载卷和删除工作区。账户引用释放所需信息不能仅保存在即将删除的目录；应使用 `retained` 范围保存恢复记录，释放失败保留该记录并让调用方重试。节点重启后先恢复卷，再开放工作区写入；遇到恢复冲突时保留原数据并拒绝覆盖。
### 20.12 Guard 审批 SDK

宿主已将审批统一为 `src.plugin_sdk.guard`。插件只写短名，宿主自动补全为
`plugin:<plugin_id>/<kind>`；发起身份来自当前插件调用上下文，禁止自行传入 requester。

#### 20.12.1 `plugin.yaml` 声明

```yaml
permissions:
  - permission: plugin.guard.kind
    purpose: { zh-CN: 声明供电控制类型, en: Declare power control kind }
    effect: { zh-CN: 高危供电操作进入审批, en: High-risk power actions require approval }
  - permission: plugin.guard.scope
    purpose: { zh-CN: 声明站点范围, en: Declare site scope }
    effect: { zh-CN: 站点成员可审批本站点操作, en: Site members review site actions }

guard:
  kinds:
    - id: power_control
      label: { zh-CN: UPS 供电控制, en: UPS power control }
      payload_schema: contracts/guard/power_control.schema.json
      base_risk: high
      scope_kind: site                     # 补全为 plugin:<plugin_id>/site
      grant_match_fields: [action, device_id]
      revisable: false
      undoable: false
      assessors: [power_window]
      # ui_component: frontend/guard/PowerControlCard.vue   # 可选
  scopes:
    - kind: site
      reviewers: backend.guard:site_reviewers   # 或 @guard.scope_reviewers("site")
      viewers: backend.guard:site_viewers
  reviewer_sources:
    - id: oncall
      label: { zh-CN: 当前值班人, en: On-call reviewer }
      resolve: backend.guard:oncall_reviewers   # 或 @guard.reviewer_source("oncall")
  assessors:
    - id: power_window
      applies_to: own
      resolve: backend.guard:assess_power_window  # 或 @guard.assessor("power_window")
  approval_backend:                             # 可选：替换团队审批后端
    id: feishu
    resolve: backend.guard:FeishuApprovalBackend
  event_subscriptions: [guard.decided, guard.executed]
```

- `payload_schema` 必须位于插件目录内、指向 JSON 对象；Guard 在 preflight/submit
  前用 `jsonschema` 校验 payload，未知字段由 schema 的 `additionalProperties`
  控制。schema 只允许本地 `#` 引用，禁止 `$ref`/`$id` 指向外部 URL，避免校验
  时由 Panel 发起网络请求。
- `scope_kind` 只能是本插件范围或 `system`；`plugin:<other>/...` 会被拒绝。
- `ui_component` 必须位于插件 `frontend/` 下；当前版本只做声明与边界校验，
  插件 UI 模式需自行渲染确认卡片并调用 `guard.confirm(...)`，宿主默认仍使用
  Guard 确认框。
- 扩展点权限按声明逐项强制：`plugin.guard.kind`、`plugin.guard.scope`、
  `plugin.guard.reviewer_source`、`plugin.guard.assessor`、
  `plugin.guard.backend`、`plugin.guard.events`。
- `scripts/check_plugin_boundaries.py` 校验 schema/UI 文件存在、范围已声明、
  评估器已声明、kind 命名空间。

#### 20.12.2 后端调用

```python
from src.plugin_sdk import guard

pf = guard.preflight(kind="power_control", payload={"action": "off", "device_id": 3})
if pf["outcome"] == "pass":
    guard.consume_receipt(pf["receipt"], kind="power_control", payload={...})
elif pf["outcome"] == "confirm":
    # 把 challenge_id 交回插件前端，由插件调用 guard.confirm（或宿主确认框）
    ...
elif pf["outcome"] == "approval":
    submitted = guard.submit(
        kind="power_control",
        payload={"action": "off", "device_id": 3},
        idempotency_key="ups:cmd:42",
    )
```

- `guard.preflight` / `guard.submit` / `guard.consume_receipt` / `guard.get_status`
  / `guard.report_result` 是唯一入口。
- 处理函数在插件后端本地注册，宿主在 kind 通过审批后经沙箱调用，超时 60 秒：

```python
@guard.summary("power_control")
def summarize(payload):
    return f"关闭 {payload['device_id']}"

@guard.executor("power_control")
def execute(context: guard.ExecuteContext) -> guard.ExecuteResult:
    # 长任务应自行入队并返回 accepted=True，完成后再 guard.report_result
    return guard.ExecuteResult(ok=True, status="done", detail={"device": context.payload["device_id"]})

@guard.invalidator("power_control")
def still_valid(payload) -> guard.InvalidationVerdict:
    return guard.InvalidationVerdict(valid=True)

@guard.undo("power_control")       # undoable: true 时必需
def undo(context: guard.UndoContext) -> guard.UndoResult: ...

@guard.reviser("power_control")    # revisable: true 时必需
def revise(old_payload, new_payload) -> None: ...

@guard.on_terminal("power_control")
def settle(context: guard.TerminalContext) -> None: ...
```

- 扩展点：

```python
@guard.scope_reviewers("site")
def site_reviewers(scope: dict) -> set[int]: ...

@guard.reviewer_source("oncall")
def oncall(scope: dict | None, context: dict) -> set[int]: ...

@guard.assessor("power_window")
def assess(kind_id: str, payload: dict) -> guard.RiskFinding | None: ...

@guard.on_event("guard.decided")
def on_decided(event: dict) -> None: ...

guard.notify_scope_members_changed({"kind": "plugin:<id>/site", "id": "site-1"})
```

- 外部审批后端由 `resolve` 返回对象，宿主按 `open(request) -> {external_ref}`、
  `status(handle) -> {status, external_ref, detail?, actor_user_id?, note?}`、`cancel(handle, reason)`
  协议调用；回执、哈希、状态机、执行与审计仍由 Guard 掌握。外部系统完成审批后，
  插件后端调用 `guard.backend.report_decision(handle, "approve", actor_user_id, note)`
  把结论交回 Guard；`handle` 需包含 `backend_id` 与 `external_ref`/`request_id`，
  且插件只能回传自己声明的后端。
- 插件 UI 模式可用 `guard.confirm(challenge_id, phrase=..., step_up_token=..., step_up_method=...)`
  完成确认挑战；宿主会校验二次验证码并写入 `confirmed_via=plugin_ui:<plugin_id>`。
- 高风险操作不得在后台任务中自动通过；没有负责人的插件 worker 只能命中预授权。
