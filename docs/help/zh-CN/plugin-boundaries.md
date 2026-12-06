---
id: plugin-boundaries
title: 插件开发边界
summary: 说明插件只能通过 SDK、API、Hook、事件和注册表接入宿主，以及插件开发规范和约束。
tags: [插件, SDK, Hook, 沙箱, 安全, 开发]
---

# 插件开发边界

插件业务代码、测试、前端页面、帮助文档和安全配置必须保留在插件目录（内置插件位于 `src/plugins/<组>/<插件 id>/` 或平铺 `src/plugins/<插件 id>/`，外置插件位于 `plugins/<插件 id>/`）。宿主只提供与业务无关的 SDK、Port、Hook、事件、注册表、调度、对象存储、实时流和审计能力。

## 后台审批、维护与电源能力

`ctx.approval_execution` 通过插件的 `system_services` 声明使用宿主 `approval_execution` 系统服务，登记和决策由 Guard 的 `plugin.delegated.execute` 承接。委托绑定插件、操作、参数摘要、最终用户和幂等键；最终用户不能由插件替换，二次验证由宿主按真实用户事实校验。

`ctx.node_maintenance.background()` 使用冻结的 `BackgroundMaintenanceRequest`，并要求声明 `system:node_maintenance:mode.background`。该操作只接受 worker 身份，维护租约按插件、节点和幂等键隔离。工作负载通过已有维护 Hook 排空，没有适配器或排空失败时不得视为已完成。

宿主 WoL 与 IPMI 只接受本插件独立 worker 调用。IPMI 还要求 `network.access` 及具名出口的主机、端口授权；DNS 解析结果经过地址校验并固定连接目标，整体超时包含连接、认证和命令执行。凭据经标准输入交付隔离子进程，不进入命令行或环境变量。节点 `system.power` 的 WoL 支持绑定发送网卡 IP，UDP 端口只允许 7 和 9。

## 目录所有权

属于某个插件的模型、服务、Worker、调度任务、TDengine schema、缓存键、配置项、环境变量、节点动作、前端页面、菜单、i18n、预览资源和测试，必须位于该插件自己的插件目录：内置插件位于 `src/plugins/`（分组插件在 `src/plugins/<组>/<插件 id>/`，平铺插件在 `src/plugins/<插件 id>/`），外置插件位于 `plugins/<插件 id>/`。禁止散落到 `apps/`、`util/`、`../../../src/tests`、`web_develop/src/` 或根配置。

需要节点侧逻辑时，源码放在插件目录的 `node/` 子目录（内置插件为 `src/plugins/<组>/<插件 id>/node/` 或平铺 `src/plugins/<插件 id>/node/`，外置插件为 `plugins/<插件 id>/node/`），并在 `plugin.yaml` 声明 `node_bundle.path`。

## 接入方式

插件只能通过以下方式与系统交互：

| 方式 | 说明 |
|------|------|
| 插件 SDK | 提供类型化 API 调用能力 |
| plugin_api | 跨插件 API 调用 |
| Hook | 声明式钩子，系统在特定时机调用 |
| 事件总线 | 发布/订阅领域事件 |
| 注册表 | 声明权限、URL、菜单、文档等 |
| 调度 | 注册定时和间隔任务 |
| 对象存储 | 通过预签名 URL 读写 S3存储 |
| 实时流 | 通过 NodeCommandBus 推送 WebSocket |
| 审计 | 通过 AuditPublisher 记录审计 |

## 禁止事项

- 禁止直接导入其他插件内部模块
- 禁止绕过 SDK 访问宿主数据库、Redis、文件系统或进程
- 禁止把领域名称、缓存键、worker 类型或节点动作写入宿主公共代码
- 禁止跨插件直接访问数据库表或 ORM
- 禁止创建自定义 WebSocket、监听端口或声明自定义物理通道
- 禁止在帮助文档中使用自定义 JavaScript、活动 HTML、越界资源路径和符号链接

## 帮助文档注册

帮助文档通过 `plugin.yaml` 的 `docs.directory` 注册一个插件实例内目录。目录使用 Markdown 与 `_sidebar.md` 管理导航。

```yaml
docs:
  directory: docs/help
  group:
    id: my-plugin
    title:
      zh-CN: 我的插件
      en-US: My Plugin
    icon: mdi-help-circle
    order: 120
  required_permissions:
    - plugin.my-plugin.read
```

### 文档约束

- 图片和附件只允许相对路径，系统自动转换为受权资源 URL
- 禁止路径穿越、绝对资源路径、符号链接、远程图片
- 禁止自定义 JavaScript、活动 HTML、自定义渲染器和插件 CSS
- 顶层 `help` 字段不参与文档注册
- 插件禁用或卸载时必须同时注销帮助文档

## 权限声明

插件在 `plugin.yaml` 的 `permissions` 中声明所需权限：

```yaml
permissions:
  - permission: plugin.hook
    purpose:
      zh-CN: 声明 Hook 用途
      en: Declare hook purpose
    effect:
      zh-CN: Hook 效果说明
      en: Hook effect description
```

### 可用权限

| 权限 | 说明 |
|------|------|
| `plugin.api` | 跨插件 API 调用 |
| `plugin.hook` | 声明/触发 Hook |
| `database.read` | 读取自有数据库表 |
| `database.write` | 写入自有数据库表 |
| `cache.read` | 读取缓存 |
| `cache.write` | 写入缓存 |
| `setting.define` | 定义配置项 |
| `setting.read` | 读取配置 |
| `event.subscribe` | 订阅事件 |
| `event.publish` | 发布事件 |
| `api.route` | 注册 API 路由 |
| `permission.define` | 定义权限 |
| `network.access` | 网络出站访问 |
| `auth.two_factor` | 2FA 验证 |
| `frontend.component` | 注册前端组件 |

## 零信任原则

`ctx.plugins.list_hook_providers(name)` 只列出已启用、存在依赖关系且已审批该 Hook 范围的提供方；调用仍通过 `ctx.plugins.trigger_hook(plugin_id, name, ...)` 再次校验。

本地配置可用 `ctx.storage.write_private(path, text)` 保存为仅所属用户可读写的文件。托管进程需要读取时，声明 `file.write` 与 `host.process.managed`，使用 `ensure_managed_dir(name)` 和 `write_private(path, text, managed_reader=True)`；宿主负责目录限制和降权用户的文件归属。

1. 不信任前端参数、事件载荷、Hook 参数和其他插件返回值
2. 对调用方身份、最终用户身份、项目归属和资源权限分别校验
3. 所有对象查询必须防止 IDOR 和跨项目访问
4. 所有写操作必须校验权限、状态机、幂等键和并发版本
5. Agent 调用不得继承系统管理员权限或绕过用户权限
6. 高成本、破坏性和敏感操作必须经过审批门控

## 安全测试

插件安全测试至少覆盖：

- 未授权插件调用 plugin_api
- 普通用户伪造管理员身份
- Agent 越权访问其他用户或项目
- 修改 URL、资源 ID、事件载荷或 Hook 参数越权
- 重放审批、事件和幂等请求
- 插件请求超出已声明权限
- Secret、Token 和敏感环境变量是否泄漏
- 插件禁用、重启或异常退出后的资源清理和状态恢复
