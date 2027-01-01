"""插件权限体系：声明插件模块权限项、作用域权限匹配规则、风险分级与
说明文案，以及沙箱禁用模块清单与按权限组合的屏蔽模块计算。
"""
from __future__ import annotations

import fnmatch
from collections.abc import Iterable
from typing import Any

from src.apps.core.contracts.modules import PermissionCategorySpec, PermissionSpec


MODULE_ID = "plugin"
PERMISSION_CATEGORIES = (
    PermissionCategorySpec(id="plugins", module_id=MODULE_ID, label_key="permission.category.plugins", order=110),
)
PERMISSIONS = (
    PermissionSpec("plugin.read", MODULE_ID, "permission.plugin.read", "permission.plugin.read.desc", "plugins", "read", ("super_admin", "admin")),
    PermissionSpec("plugin.manage", MODULE_ID, "permission.plugin.manage", "permission.plugin.manage.desc", "plugins", "admin", ("super_admin",)),
    PermissionSpec("plugin.develop", MODULE_ID, "permission.plugin.develop", "permission.plugin.develop.desc", "plugins", "admin", ("super_admin",)),
    PermissionSpec("plugin.gateway.view", MODULE_ID, "permission.plugin.gateway.view", "permission.plugin.gateway.view.desc", "plugins", "read", ("super_admin", "admin", "operator")),
    PermissionSpec("plugin.gateway.manage", MODULE_ID, "permission.plugin.gateway.manage", "permission.plugin.gateway.manage.desc", "plugins", "admin", ("super_admin", "admin")),
    PermissionSpec("plugin.gateway.revoke", MODULE_ID, "permission.plugin.gateway.revoke", "permission.plugin.gateway.revoke.desc", "plugins", "danger", ("super_admin", "admin")),
)

PLUGIN_PERMISSIONS = {
    "event.subscribe": "订阅事件",
    "event.publish": "发布事件",
    "event.define": "定义自定义事件",
    "plugin.api": "注册或调用跨插件 API",
    "plugin.hook": "注册或触发跨插件 Hook",
    "plugin.guard.kind": "声明插件自有受控操作类型（Guard kind）",
    "plugin.guard.scope": "声明插件资源范围及其审批人、可见者解析",
    "plugin.guard.reviewer_source": "声明 Guard 动态审批人来源",
    "plugin.guard.assessor": "声明 Guard 风险评估器",
    "plugin.guard.backend": "声明可替换的团队审批后端",
    "plugin.guard.events": "订阅 Guard 生命周期事件",
    "node.action": "注册节点动作",
    "node.action.critical": "注册需要签名的节点动作",
    "api.route": "注册自定义API路由",
    "api.route.signed_webhook": "注册无需用户 JWT、但必须由插件校验签名的入站 Webhook 路由",
    "api.route.download_stream": "注册经过用户权限校验的有界文件流下载路由",
    "node.action.guarded_input": "注册调用授权源 API 的有界加密节点输入传输动作",
    "api.read": "读取API数据",
    "api.write": "写入API数据",
    "ws.route": "注册WebSocket路由",
    "frontend.component": "注册前端配置入口、页面组件或通用组件",
    "frontend.page": "注册前端页面",
    "frontend.widget": "注册前端小组件",
    "frontend.dashboard": "注册仪表盘模块",
    "database.read": "读取数据库",
    "database.write": "写入数据库",
    "cache.read": "读取缓存",
    "cache.write": "写入缓存",
    "auth.token": "签发本地用户 JWT",
    "auth.two_factor": "检查并校验用户二次验证",
    "container.image.read": "读取宿主已发布容器镜像的只读目录",
    "runtime.read": "读取脱敏的 Runtime Pool 目录",
    "runtime.lease.read": "读取脱敏的 Runtime 活动租约及本插件 Placement 摘要",
    "runtime.control": "通过宿主控制 Runtime 生命周期",
    "runtime.release.verify": "验证 Runtime 镜像发布签名和安全证明",
    "runtime.image.admit": "登记宿主独立校验的本插件受管镜像",
    "runtime.volume.migrate": "创建、迁移、恢复和清理 Runtime 卷 RecoveryPoint",
    "runtime.volume.delete": "删除已停止且无活动租约的受管 Runtime 持久卷",
    "runtime.ticket.issue": "为已授权用户签发一次性 Resource IDE 票据",
    "llm.relay.ticket": "签发绑定供应商与工作区的宿主 LLM 中转会话票据（上游凭据不出宿主）",
    "runtime.event.consume": "消费归属于本插件 Resource 的 Runtime 事件",
    "scm.provider.register": "注册宿主管理的中性 SCM Provider",
    "scm.provider.use": "调用管理员选定的中性 SCM Provider",
    "setting.define": "注册插件设置项",
    "setting.read": "读取插件设置项",
    "setting.write": "写入插件设置项",
    "permission.define": "注册插件用户权限项",
    "audit.define": "注册插件审计动作",
    "audit.write": "写入插件审计日志",
    "file.read": "读取文件（插件数据目录）",
    "file.write": "写入文件（插件数据目录）",
    "file.path": "读写指定路径文件（需声明路径）",
    "node.info": "获取节点信息",
    "node.command": "向节点发送命令",
    "group.read": "读取分组信息",
    "group.manage": "管理分组信息",
    "command.read": "读取集群命令执行结果",
    "command.execute": "执行集群命令",
    "command.execute_node": "在单个节点上执行命令（通过节点 gRPC RPC）",
    "file.distribute": "分发集群文件",
    "network.access": "受控 HTTP 网络访问（不允许直接 socket）",
    "plugin.probe.execute": "通过宿主执行受控 HTTP/TCP/ICMP/DNS/TLS 连通性探测",
    "webhook.deliver": "通过宿主 Webhook 端口发送出站通知",
    "notification.send": "通过宿主消息中心发送站内通知",
    "plugin.secret.read": "读取本插件宿主密钥明文（仅限运行时注入）",
    "plugin.secret.write": "写入和吊销本插件宿主密钥",
    "plugin.secret.delegate": "把本插件一次性 Secret 委托给指定目标插件",
    "plugin.secret.delegation.accept": "接受其他插件定向签发的一次性 Secret 委托",
    "plugin.invocation.delegate": "签发目标 API 绑定的短期最终用户后台调用委托",
    "plugin.preference.read": "读取当前用户在本插件下的偏好设置",
    "plugin.preference.write": "写入当前用户在本插件下的偏好设置",
    "plugin.debug": "写入本插件调试事件和源码定位信息",
    "help.search": "检索系统与已启用插件注册的帮助文档",
    "package.install": "安装第三方包（隔离环境）",
    "package.os.preheat": "按最终用户权限预热已登记的系统仓库",
    "package.os.session": "申请绑定当前用户维护任务的短时软件源凭证",
    "package.manage": "管理第三方包（安装/卸载/列表）",
    "package.import": "导入已声明的第三方包（插件虚拟环境）",
    "screen.hook": "注册大屏 Hook",
    "screen.transform_data": "转换大屏数据",
    "screen.inject_panel": "注入大屏面板",
    "screen.inject_stat": "注入大屏统计项",
    "sandbox.disable": "禁用沙箱保护（高风险）",
    "runtime.async": "使用 asyncio 异步运行时（WebSocket消费者、流式响应等）",
    # —— 对象存储（S3存储）/时序/调度/实时/worker/产物 端口权限 ——
    "plugin.storage.read": "读取插件对象存储命名空间下的对象（S3存储 元数据/下载）",
    "plugin.storage.write": "写入插件对象存储命名空间下的对象（S3存储 上传）",
    "plugin.storage.delete": "删除插件对象存储命名空间下的对象（S3存储 删除）",
    "plugin.storage.guarded.read": "核验并读取专用不可覆盖对象",
    "plugin.storage.guarded.write": "条件创建专用不可覆盖对象",
    "plugin.storage.guarded.tombstone": "条件脱敏专用不可覆盖对象并永久阻止重建",
    "plugin.telemetry.read": "读取 TDengine 时序数据（通过受控 telemetry 端口）",
    "plugin.telemetry.write": "写入本插件声明的 TDengine 高密度指标流（通过受控 telemetry 端口）",
    "plugin.gpu_process.enable": "启停与配置节点的按进程加速器采样（通过受控 per-process GPU 端口）",
    "plugin.gpu_process.read": "读取节点的按进程加速器采样配置（通过受控 per-process GPU 端口）",
    "plugin.source.archive.create": "通过宿主创建受控 Git 源码归档",
    "plugin.source.edit.commit": "通过宿主提交受控 Git 文本修改",
    "plugin.source.add.commit": "通过宿主提交受限 Git 新文件",
    "plugin.authenticated_http.request": "以本插件受管密钥发起认证 HTTP 请求",
    "plugin.transfer.download": "通过宿主并行传输端口下载大文件到本插件对象命名空间",
    "plugin.s3.inventory.read": "通过宿主读取 S3 版本与分片聚合用量",
    "plugin.external_archive.lease.issue": "签发外部归档跨插件 CAS 写入租约",
    "plugin.external_archive.import": "使用受控租约导入外部归档",
    "plugin.scheduler.register": "注册周期任务到系统调度器",
    "plugin.scheduler.manage": "管理本插件已注册的周期任务（取消/重置）",
    "plugin.realtime.publish": "向插件实时流推送事件（日志/状态变更广播）",
    "worker.enqueue": "向后台 worker 队列入队任务",
    "worker.handler": "注册并处理后台 worker 队列任务",
    "plugin.artifact.upload": "请求节点将本地文件流式上传到插件对象存储命名空间",
    "plugin.local_service.manage": "启动并代理插件隔离环境中的本地 HTTP 服务",
    "host.process.managed": "在宿主机受控运行时中注册运行时包并托管长驻子进程",
    "host.sftp.upload": "为插件对象存储前缀签发短期 SFTP 上传凭据（宿主托管 SFTPGo）",
    "host.git.push": "为插件仓库路径签发短期 Git 推送 Token（宿主 Git 数据面）",
    "node.service_proxy": "代理到在线节点认证连接对端的公开 HTTP、WebSocket 或 TCP 服务端口",
    "gateway.service.declare": "在插件清单中声明受宿主策略约束的网关转发服务入口",
    "gateway.route.dynamic": "通过宿主 SDK 动态注册、更新、续期和撤销本插件网关路由与授权",
    # —— 集群动作 / Playbook / 漂移 / 联邦 端口权限 ——
    "cluster.action.execute": "执行已注册的集群动作",
    "cluster.action.critical": "执行需要签名的集群动作",
    "cluster.task.read": "读取集群任务信息",
    "playbook.read": "读取 Playbook",
    "playbook.edit": "编辑 Playbook",
    "playbook.run": "执行 Playbook",
    "drift.read": "读取漂移检测结果",
    "drift.write": "写入漂移检测结果",
    "cluster.federation.read": "读取联邦执行状态",
    "cluster.federation.execute": "执行联邦操作",
}

PERMISSION_RISKS = {
    "low": [
        "event.subscribe",
        "event.publish",
        "event.define",
        "api.read",
        "cache.read",
        "database.read",
        "file.read",
        "node.info",
        "frontend.component",
        "frontend.page",
        "frontend.widget",
        "frontend.dashboard",
        "setting.read",
        "group.read",
        "command.read",
        "runtime.read",
        "runtime.lease.read",
        "scm.provider.use",
        "container.image.read",
        "plugin.gpu_process.read",
    ],
    "medium": [
        "plugin.api",
        "plugin.hook",
        "plugin.guard.kind",
        "plugin.guard.scope",
        "plugin.guard.reviewer_source",
        "plugin.guard.assessor",
        "plugin.guard.backend",
        "plugin.guard.events",
        "node.action",
        "api.route",
        "api.write",
        "ws.route",
        "database.write",
        "cache.write",
        "file.write",
        "node.command",
        "file.path",
        "auth.token",
        "auth.two_factor",
        "setting.define",
        "setting.write",
        "permission.define",
        "audit.define",
        "audit.write",
        "group.manage",
        "command.execute",
        "file.distribute",
        "screen.hook",
        "screen.transform_data",
        "screen.inject_panel",
        "screen.inject_stat",
        "package.import",
        "plugin.storage.read",
        "plugin.preference.read",
        "plugin.preference.write",
        "plugin.debug",
        "help.search",
        "plugin.telemetry.read",
        "plugin.telemetry.write",
        "plugin.source.archive.create",
        "plugin.source.edit.commit",
        "plugin.source.add.commit",
        "plugin.external_archive.lease.issue",
        "plugin.scheduler.register",
        "plugin.scheduler.manage",
        "plugin.realtime.publish",
        "notification.send",
        "worker.handler",
        "plugin.artifact.upload",
        "scm.provider.register",
        "gateway.service.declare",
    ],
    "high": [
        "node.action.critical",
        "api.route.signed_webhook",
        "api.route.download_stream",
        "node.action.guarded_input",
        "network.access",
        "plugin.probe.execute",
        "plugin.authenticated_http.request",
        "plugin.transfer.download",
        "plugin.s3.inventory.read",
        "plugin.external_archive.import",
        "webhook.deliver",
        "runtime.async",
        "package.install",
        "package.os.preheat",
        "package.os.session",
        "package.manage",
        "plugin.storage.write",
        "plugin.storage.delete",
        "plugin.storage.guarded.read",
        "plugin.storage.guarded.write",
        "plugin.storage.guarded.tombstone",
        "plugin.secret.write",
        "plugin.secret.read",
        "plugin.secret.delegate",
        "plugin.secret.delegation.accept",
        "plugin.invocation.delegate",
        "worker.enqueue",
        "plugin.local_service.manage",
        "host.process.managed",
        "host.sftp.upload",
        "host.git.push",
        "plugin.gpu_process.enable",
        "runtime.control",
        "runtime.release.verify",
        "runtime.image.admit",
        "runtime.volume.migrate",
        "runtime.volume.delete",
        "runtime.ticket.issue",
        "llm.relay.ticket",
        "runtime.event.consume",
        "node.service_proxy",
        "gateway.route.dynamic",
    ],
    "critical": ["sandbox.disable"],
}

RISK_LABELS = {"low": "低风险", "medium": "中风险", "high": "高风险", "critical": "极高风险"}

RISK_DESCRIPTIONS = {
    "network.access": "允许插件通过宿主 NetworkPort 发起受控 HTTP 请求；不等价于允许直接 socket、任意库或任意目标。",
    "plugin.probe.execute": "允许插件请求宿主对声明出口内的目标执行 HTTP、TCP、ICMP、DNS 或 TLS 探测；套接字、DNS 应答全集与证书原始字节仍由宿主持有，插件只得到判定结论。",
    "webhook.deliver": "允许插件通过宿主 Webhook 端口发送 HTTPS POST；URL 校验、SSRF 防护和响应限制由宿主统一执行。",
    "package.install": "允许插件在隔离环境中安装第三方Python包，包可能包含恶意代码。",
    "package.os.preheat": "仅依有权用户申请预热系统仓库，会占用缓存容量。",
    "package.os.session": "读取已授权维护任务限定仓库的临时凭证；任务结束立即失效。",
    "package.manage": "允许插件安装、卸载第三方包，具备 package.install 所有风险并可修改依赖。",
    "sandbox.disable": "完全禁用沙箱保护，插件可执行任意代码、访问所有系统资源。仅在完全信任插件时使用。",
    "runtime.async": "允许插件使用 asyncio 异步运行时，包括创建异步任务、WebSocket消费者、流式响应等。插件仍受沙箱其他限制约束。",
    "file.path": "允许插件读写插件数据目录之外的文件系统路径，可能访问敏感文件。",
    "node.command": "允许插件向节点发送命令，可能被用于在远程节点执行操作。",
    "node.action.critical": "允许注册需要签名的关键节点动作，操作涉及节点安全。",
    "auth.token": "允许插件为本地用户签发系统 JWT，需要严格限制调用范围。",
    "auth.two_factor": "允许插件检查用户二次验证状态并验证一次性验证码；仅用于已授权的敏感操作门控。",
    "plugin.guard.kind": "允许插件声明自有受控操作类型；类型名由宿主补全为 plugin:<id>/<kind>，payload schema 必须位于插件目录内。",
    "plugin.guard.scope": "允许插件声明资源范围及审批人、可见者解析；只能解析本插件命名空间的范围。",
    "plugin.guard.reviewer_source": "允许插件提供 Guard 动态审批人来源；返回结果在投票前仍由 Guard 校验成员资格。",
    "plugin.guard.assessor": "允许插件在 Guard 同步预算内提供风险评估结果；插件不得覆盖确定性风险下限。",
    "plugin.guard.backend": "允许插件声明团队审批后端；回执、哈希、状态机、执行与审计仍由 Guard 掌握。",
    "plugin.guard.events": "允许插件订阅 Guard 生命周期事件；事件不含审批 payload 明文。",
    "runtime.read": "允许插件读取启用的 Runtime Pool 脱敏目录；不得暴露 Host、节点、endpoint 或 fencing 权威事实。",
    "runtime.lease.read": "允许插件读取 Resource 活动 lease ID、epoch 和过期时间及本插件当前 Placement 的架构、Pool ID 及已验证磁盘硬配额能力；不得暴露 Host、节点或 endpoint。",
    "runtime.control": "允许插件提交冻结 Runtime spec 并请求宿主启动或停止；Host、节点、endpoint、Secret 明文和 Gateway 凭据始终由宿主管理。",
    "runtime.image.admit": "仅允许后台 Worker 登记或收回受信构建结果；实际 Guard 执行或在职系统超管的 HTTP 调用仅可进行只读实时验证。仅授权本插件、指定仓库、架构和显式配置的运行池。",
    "runtime.release.verify": "允许插件把 Runtime 镜像发布信封交给宿主验签；宿主只接受受信 Ed25519 发布密钥、短时证明和无高危漏洞的发布。",
    "runtime.volume.migrate": "允许插件请求宿主在当前 Placement 上创建 RecoveryPoint、执行版本化卷迁移、恢复或按保留策略清理；物理 Host、路径和控制隧道不暴露给插件。",
    "runtime.volume.delete": "允许插件请求宿主删除已停止且无活动租约的受管持久卷；宿主必须校验工作区归属、Placement、卷引用和控制隧道，插件不得访问物理路径或 Docker 卷名。",
    "runtime.ticket.issue": "允许插件为其已完成最终用户授权校验的活动 Resource 请求一次性 IDE 票据；lease、epoch、Placement 和路由由宿主绑定。",
    "runtime.event.consume": "允许插件消费宿主按 Placement owner、活动 lease、fencing epoch 和 placement version 校验后路由的 Runtime 事件。",
    "scm.provider.register": "允许插件注册中性 SCM Provider 回调；Provider ID 必须等于插件自身 ID。",
    "scm.provider.use": "允许插件调用管理员选定的 SCM Provider；宿主注入可信调用插件身份。",
    "setting.define": "允许插件创建系统设置入口，可能影响管理员配置面。",
    "permission.define": "允许插件创建用户权限项，可能扩大系统授权面。",
    "audit.write": "允许插件写入审计日志，应避免伪造或污染安全审计。",
    "plugin.storage.read": "允许插件读取其对象存储命名空间下的对象（S3存储 元数据/内容），仅限本命名空间。",
    "plugin.storage.write": "允许插件向其对象存储命名空间写入对象（S3存储 上传），可能写入大文件或不可审计内容。",
    "plugin.storage.delete": "允许插件删除其对象存储命名空间下的对象（S3存储 删除），删除不可逆。",
    "plugin.storage.guarded.read": "仅核验并读取本插件专用 Guarded Bucket 的精确内容。",
    "plugin.storage.guarded.write": "仅条件创建本插件专用 Guarded Bucket 的不可覆盖内容。",
    "plugin.storage.guarded.tombstone": "仅对本插件已绑定摘要的精确对象进行条件脱敏，永久保留空围栏。不可逆。",
    "plugin.secret.read": "允许插件读取宿主加密密钥明文，应仅用于短时运行时注入，禁止写入日志或普通配置。",
    "plugin.secret.write": "允许插件通过宿主 Secret 端口保存、轮换或吊销密钥；宿主负责加密和响应脱敏。",
    "plugin.secret.delegate": "允许插件把自有短期 Secret 通过最长 600 秒、目标绑定且一次消费的宿主令牌委托给另一个插件；不返回明文。",
    "plugin.secret.delegation.accept": "允许插件接受明确绑定到自身的 Secret 委托；宿主复制到本插件命名空间并消费源 Secret，插件只得到 SecretRef。",
    "plugin.invocation.delegate": "允许插件为已持久化且已授权的用户操作签发最长 600 秒、caller/target/API/项目范围绑定的宿主签名后台调用委托。",
    "plugin.telemetry.read": "允许插件通过受控 telemetry 端口读取 TDengine 时序数据，仅限 manifest telemetry_access 白名单中的 supertable。",
    "plugin.telemetry.write": "允许插件通过受控 telemetry 端口写入 manifest telemetry_write 声明的流；宿主自动绑定插件命名空间。",
    "plugin.gpu_process.enable": "允许插件通过受控 per-process GPU 端口启停和配置节点的按进程加速器采样；采样进程仍由节点侧安全开关约束，插件不能提高采样上限或读取原始 /proc。",
    "plugin.gpu_process.read": "允许插件通过受控 per-process GPU 端口读取节点的按进程加速器采样配置；不返回进程环境、命令行或原始套接字数据。",
    "plugin.source.edit.commit": "允许获得宿主专门授权的插件使用实际用户短期 SSH 密钥提交单个文本文件；要求分支 HEAD 原子比较。",
    "plugin.source.add.commit": "允许获得宿主专门授权的插件以实际用户短期 SSH 密钥提交有限数量普通新文件；要求准确的分支版本以及新分支不存在，禁止覆盖与 LFS 过滤旁路。",
    "plugin.source.archive.create": "允许插件通过宿主受控 Git 归档端口创建源码快照；插件不会获得宿主文件系统或凭据明文访问权限。",
    "plugin.authenticated_http.request": "允许宿主解析调用插件自有 Secret 并注入认证头；插件代码不会获得 Secret 明文。",
    "plugin.transfer.download": "允许宿主在自有传输线程池内为插件并行下载大文件，完成分块合成、断点续传、重试与摘要校验；插件不获得 socket 或线程能力，目标对象限定在自身命名空间。",
    "plugin.s3.inventory.read": "允许宿主使用调用插件自有 S3 Secret 通过命名出口读取桶版本、对象版本和未完成分片的聚合用量；不向插件返回 key、upload id 或凭据。",
    "plugin.external_archive.lease.issue": "允许目标插件签发短期、调用方绑定且带配额的跨插件 CAS 写入租约。",
    "plugin.external_archive.import": "允许调用插件使用有效租约下载并安全展开外部归档；目标命名空间和配额由租约固定。",
    "plugin.scheduler.register": "允许插件向系统调度器注册周期任务，可能占用调度资源。",
    "plugin.scheduler.manage": "允许插件管理本插件注册的周期任务（取消/重置），影响周期任务执行。",
    "plugin.realtime.publish": "允许插件向实时流推送事件（日志/状态变更），可能向浏览器广播数据。",
    "worker.enqueue": "允许插件向后台 worker 队列入队任务，可能触发后台执行/外部副作用。",
    "worker.handler": "允许插件注册并处理后台 worker 队列任务，执行实际工作负载。",
    "plugin.artifact.upload": "允许插件请求节点将本地文件流式上传到插件对象存储命名空间，可能从节点拉取大文件。",
    "plugin.local_service.manage": "允许插件通过宿主端口启动其隔离环境中的本地 HTTP 服务；入口、工作目录、环境变量和代理目标均由宿主限制。",
    "host.process.managed": "允许插件向宿主提交经 SHA-256 校验的运行时包，并请求 worker 侧 supervisor 以受限 argv、环境变量白名单及非 root 权限托管长驻子进程。",
    "host.sftp.upload": "允许插件为自身对象存储前缀签发短期 SFTP 凭据，由宿主托管的 SFTPGo 以该前缀为根写入。凭据绑定插件、最终用户与显式作用域，宿主只向客户端返回连接信息，S3 凭据不下发前端。",
    "host.git.push": "允许插件为自身仓库路径签发短期 Git 推送 Token，由独立 Git 数据面解析 Smart HTTP 并流式写入对象存储。Token 绑定插件、最终用户、仓库路径与对象 key，S3 凭据不下发前端；数据面不落临时文件、不调用 git 子进程。",
    "node.service_proxy": "允许插件通过宿主代理到在线节点认证 WebSocket 对端上的指定端口；插件不能提供目标主机。HTTP/WebSocket 由宿主限制方法、路径、头和响应大小，TCP relay 使用固定端口范围并随插件生命周期清理。",
    "gateway.service.declare": "允许插件声明静态或动态网关转发服务模板；实际可开放的域名、路径、公开属性及目标范围均须经管理员策略批准后方可生效。",
    "gateway.route.dynamic": "允许插件在管理员策略允许的入口与端点范围内动态注册、更新、续期和撤销服务路由及主体级会话授权；插件不能提交任意拨号地址或延长宿主期限。",
    "plugin.preference.read": "允许插件读取当前用户在本插件命名空间下的偏好设置；不得读取其他用户或其他插件数据。",
    "plugin.preference.write": "允许插件写入当前用户在本插件命名空间下的偏好设置；宿主会拒绝敏感值和超大值。",
    "plugin.debug": "允许插件写入脱敏调试事件和源码定位辅助信息；不得记录 Secret、Token、预签名 URL 或明文凭据。",
    "help.search": "允许插件按最终用户权限检索系统和已启用插件声明的帮助文档；不允许读取插件目录中的任意文件。",
}

BLOCKED_MODULES_CRITICAL = {
    "subprocess",
    "multiprocessing",
    "ctypes",
    "cffi",
    "pickle",
    "shelve",
    "marshal",
}

BLOCKED_MODULES_SANDBOX = {
    "pluginsdk",
    "threading",
    "asyncio",
    "xmlrpc",
    "code",
    "codeop",
    "dis",
    "inspect",
    "pdb",
    "profile",
    "cProfile",
    "trace",
    "webbrowser",
    "cgi",
    "cgitb",
    "wsgiref",
    "poplib",
    "zipimport",
    "runpy",
    "site",
    "atexit",
    "faulthandler",
    "gc",
    "sysconfig",
    "importlib",
    "pkgutil",
    "http.server",
    "socketserver",
    "distutils",
    "setuptools",
    "pip",
    "wheel",
    "ensurepip",
    "venv",
    "zipapp",
    "test",
    "doctest",
    "pydoc",
    "compileall",
    "py_compile",
    "modulefinder",
    "smtpd",
    "curses",
    "tty",
    "termios",
    "pty",
    "fcntl",
    "pipes",
    "tkinter",
    "turtle",
    "idlelib",
    "turtledemo",
    "aifc",
    "sunau",
    "chunk",
    "imghdr",
    "sndhdr",
    "ossaudiodev",
    "audioop",
    "readline",
    "rlcompleter",
    "macpath",
    "os2emxpath",
    "riscospath",
    "riscosenviron",
    "posix",
}

BLOCKED_MODULES_BASE = BLOCKED_MODULES_CRITICAL | BLOCKED_MODULES_SANDBOX

BLOCKED_MODULES_NETWORK = {"socket", "ftplib", "smtplib", "telnetlib", "imaplib"}


def _permission_name(item: Any) -> str:
    """从权限声明项（字符串或字典）中提取权限名。"""
    if isinstance(item, str):
        return item.strip()
    if isinstance(item, dict):
        return str(item.get("permission") or item.get("name") or "").strip()
    return ""


def _permission_declared_required(item: Any) -> bool:
    """判断权限声明项是否标记为必需（字典缺省视为必需）。"""
    if isinstance(item, dict):
        return bool(item.get("required", True))
    return True


def _has_requirement_details(item: Any, requirement_map: dict[str, Any]) -> bool:
    """判断权限声明是否同时具备 purpose 与 effect 说明。"""
    if isinstance(item, str):
        details = requirement_map.get(item) or {}
    elif isinstance(item, dict):
        details = item
    else:
        details = {}
    return bool(details.get("purpose")) and bool(details.get("effect"))


def _iter_permission_items(manifest_or_permissions: Any) -> list[Any]:
    """统一从清单字典或权限列表中取出权限声明项列表。"""
    if isinstance(manifest_or_permissions, dict):
        return list(manifest_or_permissions.get("permissions") or [])
    return list(manifest_or_permissions or [])


def get_manifest_permission_names(manifest_or_permissions: Any) -> list[str]:
    """返回清单声明的权限名列表（去重保序）。"""
    names: list[str] = []
    for item in _iter_permission_items(manifest_or_permissions):
        name = _permission_name(item)
        if name and name not in names:
            names.append(name)
    return names


def get_declared_capability_approval_ids(manifest_or_permissions: Any) -> list[str]:
    """返回需要显式审批的声明式数据能力 ID。

    API v2 的系统服务、插件数据和缓存操作不是传统 ``permissions``，但它们
    同样必须进入同一持久化审批集合；未审批能力绝不可在运行时得到 grant。
    """
    if not isinstance(manifest_or_permissions, dict) or manifest_or_permissions.get("api_version") != 2:
        return []
    from src.apps.plugin.core.manifest_v2 import normalize_api_v2_data_contract

    contract = normalize_api_v2_data_contract(manifest_or_permissions)
    identifiers = [grant.approval_id for grant in contract.system_operations]
    identifiers.extend(identifier for model in contract.plugin_models for identifier in model.approval_ids)
    identifiers.extend(identifier for namespace in contract.cache_namespaces for identifier in namespace.approval_ids)
    return list(dict.fromkeys(identifiers))


def get_manifest_approval_ids(manifest_or_permissions: Any) -> list[str]:
    """传统插件权限与 API v2 结构化能力的完整审批白名单。"""
    values = get_manifest_permission_names(manifest_or_permissions)
    values.extend(get_declared_capability_approval_ids(manifest_or_permissions))
    return list(dict.fromkeys(values))


def is_scoped_plugin_permission(permission: str) -> bool:
    """判断权限是否为作用域化的跨插件权限（plugin.api:/plugin.hook:/plugin.api.bulk:）。"""
    return permission.startswith("plugin.api:") or permission.startswith("plugin.hook:") or permission.startswith("plugin.api.bulk:")


def build_scoped_plugin_permission(permission: str, plugin_id: str, callable_name: str = "") -> str:
    """构造作用域化跨插件权限名（基础权限 + 目标插件/可调用名后缀）。"""
    suffix = f"{plugin_id}.{callable_name}" if callable_name else plugin_id
    return f"{permission}:{suffix}"


def scoped_plugin_permission_matches(declared: str, requested: str) -> bool:
    """判断声明的作用域权限是否覆盖请求的作用域权限（支持通配符匹配）。

    私有批量权限（plugin.api.bulk）要求声明与请求完全一致且不含通配符。
    """
    if not is_scoped_plugin_permission(declared) or not is_scoped_plugin_permission(requested):
        return False
    declared_base, declared_scope = declared.split(":", 1)
    requested_base, requested_scope = requested.split(":", 1)
    if requested_base == "plugin.api.bulk":
        return declared == requested and not any(ch in declared_scope for ch in "*?[]")
    return declared_base == requested_base and fnmatch.fnmatchcase(requested_scope, declared_scope)


def _path_permission_matches(declared: str, requested: str) -> bool:
    """判断文件路径权限的声明是否覆盖请求路径（前缀目录匹配）。"""
    if requested.startswith("file.path:") and declared == "file.path":
        return True
    if not declared.startswith("file.path:") or not requested.startswith("file.path:"):
        return False
    declared_path = declared[len("file.path:") :].rstrip("/")
    requested_path = requested[len("file.path:") :].rstrip("/")
    return requested_path == declared_path or requested_path.startswith(f"{declared_path}/")


def permission_matches(permissions: Iterable[str], requested: str) -> bool:
    """判断权限声明集合是否覆盖请求权限。

    依次尝试作用域权限匹配、精确匹配、路径权限匹配与 ``.*`` 前缀通配。
    """
    requested = str(requested or "").strip()
    for declared in permissions or []:
        declared = str(declared or "").strip()
        if not declared:
            continue
        if is_scoped_plugin_permission(requested):
            if scoped_plugin_permission_matches(declared, requested):
                return True
            continue
        if declared == requested:
            return True
        if _path_permission_matches(declared, requested):
            return True
        if declared.endswith(".*") and requested.startswith(declared[:-1]):
            return True
    return False


def is_path_permission(permission: str) -> bool:
    """判断权限是否为文件路径权限（``file.path:`` 前缀）。"""
    return permission.startswith("file.path:")


def parse_path_permission(permission: str) -> str:
    """提取文件路径权限的路径部分；非路径权限返回空串。"""
    if permission.startswith("file.path:"):
        return permission[len("file.path:") :]
    return ""


def is_known_plugin_permission(permission: str) -> bool:
    """判断权限名是否为已知插件权限（含通配、路径与作用域变体）。"""
    if permission in PLUGIN_PERMISSIONS or permission == "*":
        return True
    if is_path_permission(permission) or is_scoped_plugin_permission(permission):
        return True
    if permission.endswith(".*"):
        prefix = permission[:-2]
        return any(code == prefix or code.startswith(f"{prefix}.") for code in PLUGIN_PERMISSIONS)
    return False


def get_permission_risk(permission: str) -> str:
    """返回权限的风险等级；未收录的权限默认低风险。

    通配 ``*`` 为 critical；路径权限与私有批量权限为 high；
    作用域权限为 medium；敏感前缀通配为 high。
    """
    if permission == "*":
        return "critical"
    if permission.startswith("file.path:"):
        return "high"
    if permission.startswith("plugin.api.bulk:"):
        return "high"
    if is_scoped_plugin_permission(permission):
        return "medium"
    if permission.endswith(".*"):
        prefix = permission[:-2]
        if prefix in {"node", "file", "database", "command", "plugin", "auth", "setting", "permission", "audit"}:
            return "high"
        return "medium"
    for risk_level, permissions in PERMISSION_RISKS.items():
        if permission in permissions:
            return risk_level
    return "low"


def get_permission_warning(permission: str) -> str:
    """返回权限的风险说明文案；作用域与路径权限动态生成，未收录返回空串。"""
    if permission.startswith("plugin.api.bulk:"):
        return "允许精确批准的私有 API 同步传输有界二进制数据；禁止通配。：" + permission.split(":",1)[1]
    if is_scoped_plugin_permission(permission):
        permission_type = "API" if permission.startswith("plugin.api:") else "Hook"
        scope = permission.split(":", 1)[1]
        return f"允许插件访问跨插件 {permission_type}: {scope}。"
    if permission.startswith("file.path:"):
        return f"允许插件访问指定文件路径: {permission[len('file.path:'):]}"
    return RISK_DESCRIPTIONS.get(permission, "")


def _requires_approval(item: Any) -> bool:
    """判断权限声明项是否需要显式审批（有权限名且未被标记为非必需）。"""
    permission = _permission_name(item)
    if not permission or not _permission_declared_required(item):
        return False
    return True


def get_permissions_requiring_approval(manifest_or_permissions: Any) -> list[dict[str, Any]]:
    """汇总需要审批的权限项；API v2 清单追加系统服务、数据模型与缓存能力。"""
    need_approval = []
    for item in _iter_permission_items(manifest_or_permissions):
        permission = _permission_name(item)
        if not permission or not _requires_approval(item):
            continue
        risk = get_permission_risk(permission)
        need_approval.append(
            {
                "permission": permission,
                "risk": risk,
                "risk_label": RISK_LABELS.get(risk, risk),
                "warning": get_permission_warning(permission),
            }
        )
    if isinstance(manifest_or_permissions, dict) and manifest_or_permissions.get("api_version") == 2:
        from src.apps.plugin.core.manifest_v2 import normalize_api_v2_data_contract

        contract = normalize_api_v2_data_contract(manifest_or_permissions)
        for grant in contract.system_operations:
            need_approval.append(
                {
                    "permission": grant.approval_id,
                    "risk": "high",
                    "risk_label": RISK_LABELS["high"],
                    "warning": f"允许插件调用系统服务 {grant.service}.{grant.operation}。",
                    "group": "system",
                }
            )
        for model in contract.plugin_models:
            optional_counts = {query.restricted_approval_id(model.name) for query in model.named_queries if query.restricted_count is not None}
            for identifier in model.approval_ids:
                if identifier in optional_counts:
                    # Exact sensitive count capabilities are independently
                    # approved optional scopes; absence cannot disable plugins.
                    continue
                need_approval.append(
                    {
                        "permission": identifier,
                        "risk": "medium" if identifier.rsplit(":", 1)[-1] in {"create", "create_many", "update", "delete", "upsert"} else "low",
                        "risk_label": RISK_LABELS["medium"] if identifier.rsplit(":", 1)[-1] in {"create", "create_many", "update", "delete", "upsert"} else RISK_LABELS["low"],
                        "warning": f"允许插件访问已声明数据模型 {model.name}。",
                        "group": "data",
                    }
                )
        for namespace in contract.cache_namespaces:
            for identifier in namespace.approval_ids:
                need_approval.append(
                    {
                        "permission": identifier,
                        "risk": "medium" if namespace.sensitive else "low",
                        "risk_label": RISK_LABELS["medium"] if namespace.sensitive else RISK_LABELS["low"],
                        "warning": f"允许插件访问逻辑缓存命名空间 {namespace.name}。",
                        "group": "cache",
                    }
                )
    return need_approval


def get_effective_permission_names(
    manifest_or_permissions: Any,
    approved_permissions: Iterable[str] | None = None,
) -> list[str]:
    """返回生效权限名列表：剔除未获审批的必需权限项（去重保序）。"""
    approved = set(approved_permissions or [])
    effective: list[str] = []
    for item in _iter_permission_items(manifest_or_permissions):
        permission = _permission_name(item)
        if not permission:
            continue
        if _requires_approval(item) and permission not in approved:
            continue
        if permission not in effective:
            effective.append(permission)
    return effective


def get_permission_requirement_details(
    manifest_or_permissions: Any,
    only_permissions: Iterable[str] | None = None,
) -> list[dict[str, Any]]:
    """返回权限需求详情（风险、警示、purpose/effect）；
    API v2 清单追加系统服务、数据模型与缓存命名空间条目。
    """
    only = set(only_permissions or [])
    requirement_map = {}
    if isinstance(manifest_or_permissions, dict):
        requirement_map = manifest_or_permissions.get("permission_requirements") or {}
    details = []
    for item in _iter_permission_items(manifest_or_permissions):
        permission = _permission_name(item)
        if not permission or (only and permission not in only):
            continue
        source = item if isinstance(item, dict) else requirement_map.get(permission, {})
        risk = get_permission_risk(permission)
        details.append(
            {
                "permission": permission,
                "required": _permission_declared_required(item),
                "risk": risk,
                "risk_label": RISK_LABELS.get(risk, risk),
                "warning": get_permission_warning(permission),
                "purpose": source.get("purpose", {}) if isinstance(source, dict) else {},
                "effect": source.get("effect", {}) if isinstance(source, dict) else {},
            }
        )
    if isinstance(manifest_or_permissions, dict) and manifest_or_permissions.get("api_version") == 2:
        from src.apps.plugin.core.manifest_v2 import normalize_api_v2_data_contract

        contract = normalize_api_v2_data_contract(manifest_or_permissions)
        for grant in contract.system_operations:
            if only and grant.approval_id not in only:
                continue
            details.append(
                {
                    "permission": grant.approval_id,
                    "capability_id": grant.approval_id,
                    "group": "system",
                    "required": True,
                    "risk": "high",
                    "risk_label": RISK_LABELS["high"],
                    "warning": f"允许插件调用系统服务 {grant.service}.{grant.operation}。",
                    "purpose": {"zh-CN": grant.purpose},
                    "effect": {"zh-CN": "通过宿主受控服务执行"},
                }
            )
        for model in contract.plugin_models:
            count_queries = {query.restricted_approval_id(model.name):query for query in model.named_queries if query.restricted_count is not None}
            for identifier in model.approval_ids:
                if only and identifier not in only:
                    continue
                if identifier in count_queries:
                    query = count_queries[identifier]
                    details.append({
                        "permission":identifier, "capability_id":identifier, "group":"data",
                        "required":False, "risk":"medium", "risk_label":RISK_LABELS["medium"],
                        "warning":"仅允许经用户权限和资源归属校验的精确计数；不得读取、枚举或修改记录。",
                        "purpose":{"zh-CN":f"{model.name}.{query.name} 精确关联计数"},
                        "effect":{"zh-CN":"返回单个计数并记录宿主审计，不授予普通列表、读取或写入能力"},
                    })
                    continue
                operation = identifier.rsplit(":", 1)[-1]
                risk = "medium" if operation in {"create", "create_many", "update", "delete", "upsert"} else "low"
                details.append(
                    {
                        "permission": identifier,
                        "capability_id": identifier,
                        "group": "data",
                        "required": True,
                        "risk": risk,
                        "risk_label": RISK_LABELS[risk],
                        "warning": f"允许插件访问已声明数据模型 {model.name}。",
                        "purpose": {"zh-CN": f"{model.name} 的批量创建操作" if operation == "create_many" else f"{model.name} 的 {operation} 操作"},
                        "effect": {"zh-CN": "每批最多 200 条，须同时具备创建授权并执行同一作用域、字段与幂等校验" if operation == "create_many" else "仅通过宿主声明式仓储执行"},
                    }
                )
        for namespace in contract.cache_namespaces:
            for identifier in namespace.approval_ids:
                if only and identifier not in only:
                    continue
                risk = "medium" if namespace.sensitive else "low"
                details.append(
                    {
                        "permission": identifier,
                        "capability_id": identifier,
                        "group": "cache",
                        "required": True,
                        "risk": risk,
                        "risk_label": RISK_LABELS[risk],
                        "warning": f"允许插件访问逻辑缓存命名空间 {namespace.name}。",
                        "purpose": {"zh-CN": f"访问缓存命名空间 {namespace.name}"},
                        "effect": {"zh-CN": "仅通过宿主逻辑命名空间读写"},
                    }
                )
    return details


def get_missing_permission_requirement_declarations(manifest: dict[str, Any]) -> list[dict[str, Any]]:
    """返回缺少 purpose/effect 需求说明的权限项列表（清单校验用）。"""
    requirement_map = manifest.get("permission_requirements") or {}
    missing = []
    for item in _iter_permission_items(manifest):
        permission = _permission_name(item)
        if permission and not _has_requirement_details(item, requirement_map):
            missing.append({"permission": permission})
    return missing


BLOCKED_MODULES_ASYNC = {"asyncio"}

# 限制缓存大小，防止权限组合无限增长撑爆进程内存
_BLOCKED_CACHE_MAX_SIZE = 256
_blocked_cache: dict[frozenset, frozenset] = {}


def get_blocked_modules_for_permissions(permissions: Iterable[str]) -> frozenset:
    """按权限组合计算沙箱屏蔽模块集合（带容量受限缓存）。

    默认屏蔽基础与网络模块；持有 ``runtime.async`` 权限时放开 asyncio。
    """
    key = frozenset(permissions or [])
    cached = _blocked_cache.get(key)
    if cached is not None:
        return cached
    blocked = set(BLOCKED_MODULES_BASE)
    blocked.update(BLOCKED_MODULES_NETWORK)
    if "runtime.async" in key:
        blocked -= BLOCKED_MODULES_ASYNC
    result = frozenset(blocked)
    # 超过上限时整体清空重建，避免引入额外的 LRU 记账开销
    if len(_blocked_cache) >= _BLOCKED_CACHE_MAX_SIZE:
        _blocked_cache.clear()
    _blocked_cache[key] = result
    return result


def get_critical_blocked_modules() -> set[str]:
    """返回极高风险屏蔽模块集合的副本（任何权限组合下均屏蔽）。"""
    return set(BLOCKED_MODULES_CRITICAL)
