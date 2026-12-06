---
id: system-software-updates
title: 系统与软件更新
summary: 使用节点的受控维护能力检查和管理系统更新与软件包。
tags: [节点, 更新, 软件包, 审计]
---

# 系统与软件更新

节点详情页的“系统与软件更新”页签通过已签名的节点维护协议执行预定义操作；页面、Panel 和 Agent 都不接受 Shell、PowerShell 或 sudo 密码。操作不会自动重启节点。

## 支持的平台

- Linux：通过 `os-release`、`ID`、`ID_LIKE` 和实际可执行包管理器共同识别；支持 APT、DNF/DNF5、YUM、Zypper、Pacman、APK。
- Windows：区分 Windows Update（Windows Update Agent COM）与 winget；资料会显示原生 API/PowerShell、Windows Update 服务、更新策略和 WSUS 管理状态。服务被禁用或策略限制时，预检会返回明确阻断码；winget 不存在时不会自动安装其他工具。
- macOS：区分 `softwareupdate` 和 Homebrew，并明确 formula/cask；没有 Homebrew 时不会下载安装脚本。

无法识别系统或找不到包管理器时，页面会显示不支持状态，不会猜测执行命令。

## 操作与治理

| 等级 | 操作 | 规则 |
| --- | --- | --- |
| 低 | 检查更新、搜索/查询软件包、查看已安装包、检查重启需求 | 只读权限，可并发 |
| 中 | 刷新 Homebrew 元数据、安装软件包、升级指定包、清理缓存 | 维护执行权限，先预检；所有修改包管理器状态的任务在同一节点串行 |
| 高 | 卸载、自动清理 | 高风险权限与一次性确认令牌 |
| 严重 | 安装系统更新、全量升级、发行版升级、修复包管理器 | 高风险权限与审批；申请人不能审批自己的请求 |

预检会检查节点在线状态、系统能力、包管理器、磁盘空间、Agent 风险和同节点修改任务冲突。任何可能升级或删除 Agent 自身包的请求都会在摘要中标记风险。Pacman 不执行仅刷新数据库的部分升级；锁文件不会被强制删除。

## 使用流程

1. 打开节点详情页，进入“系统与软件更新”。
2. 查看系统、发行版/构建号、实际包管理器和是否需要重启。
3. 选择预定义操作；软件包应先通过搜索确认，再以标准包标识提交。Windows/macOS 系统更新先展示列表，可用 `update_ids` 选择安装；Homebrew 的 formula 与 cask 必须分别选择和升级。
4. 点击“预检”，检查影响和阻断项。
5. 提交：高风险操作需要明确确认或等待审批。
6. 在历史中查看结构化阶段、错误码、重启需求和经过脱敏的原始输出。

每个任务记录操作者、节点、系统、包管理器、操作摘要、确认/审批、结果、错误码、重启状态和日志引用。令牌、密码、sudo 密码和私有源凭据会被脱敏，不写入审计日志。

## API 概览

- `GET /api/nodes/{node_uuid}/system-maintenance/profile`
- `POST /api/nodes/{node_uuid}/system-maintenance/preflight`
- `GET|POST /api/nodes/{node_uuid}/system-maintenance/operations`
- `GET /api/nodes/{node_uuid}/system-maintenance/operations/{operation_id}`
- `POST /api/nodes/{node_uuid}/system-maintenance/operations/{operation_id}/confirm`
- `POST /api/nodes/{node_uuid}/system-maintenance/operations/{operation_id}/cancel`

请求只包含 `operation`、`packages`、`update_ids`、`query`、`package_kind` 和 `idempotency_key`；未知字段和非法包标识会被拒绝。`update_ids` 只能用于 `install_system_updates`，并绑定检查结果中的 Windows KB 或 macOS 更新标识。

## 通过 Agent 操作

启用 **Agent Core** 和 **Agent 运维操作模块** 后，Agent 可使用固定工具读取系统资料、执行预检、创建维护任务、查看进度和请求取消。工具参数仍是节点 UUID、受限操作枚举、包标识、更新标识、搜索词和幂等键；不存在命令文本字段。

- Agent 创建中风险任务前仍须经过 Agent 的操作确认及节点维护权限校验。
- 卸载和自动清理会创建“等待确认”任务。一次性确认令牌只会返回给最终用户的节点页面，绝不会暴露给 Agent、插件或对话记录。
- 系统更新、全量/发行版升级和修复会创建“等待审批”任务；Agent 的确认不能替代审批中心。
- Agent 所有调用均以最终用户身份重新检查节点可见性和权限，并写入系统服务与节点维护审计记录。
