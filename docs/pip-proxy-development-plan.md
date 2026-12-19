# pip 中央代理开发任务单

面板发起的 pip 下载统一经过系统自带的中央代理，避免各节点镜像源不同导致安装失败，并复用已缓存的包文件。

## 已确定范围

- 插件可通过宿主授权的接口使用中央缓存与代理。

- 面板管理的节点安装和环境构建统一使用代理。配置只对任务生效，不修改主机 pip 配置，不影响用户手动安装。

- 中央代理定期检测各镜像的可用性和速度，优先选择健康且较快的镜像，下载失败时自动切换。

- 系统根据目标节点架构、包名等规则自动匹配独立源组。插件和节点任务也可显式指定获准使用的源组。镜像测速与故障切换限于组内。

- 依赖清单中的主镜像和附加镜像地址由面板识别并映射到获授权的源组，不原样传给 pip。无法识别时停止安装，提示管理员登记对应源。

- 管理员可单独登记安装包下载地址。清单中的直接链接由网关按授权下载并缓存指定文件，未知地址拒绝。重定向也须通过来源校验。

- 首次下载时按需缓存。上游不可用时，目标环境所需的包和依赖已缓存齐全即可离线安装。

- 管理员和获授权的插件可主动预热指定依赖，提前为目标环境备齐安装文件。

- 缓存达到容量上限时，优先清理最久未使用的文件。预热文件默认参与清理。管理员和获授权的插件可手动锁定依赖，锁定期间免于自动清理。

- 自动清理后空间仍不足时，在线安装继续通过中央代理下载，不缓存新文件，并通知管理员。需要新增缓存的预热任务明确报错，提示空间不足。

- 节点无法连接中央代理时，需要下载依赖的任务自动重试最多 5 分钟。期间恢复则自动继续，超时则报错并支持手动重试。全程不回退到主机配置的源。

- S3 故障时，网关从获准的同组上游流式转发，暂停缓存写入，不落本地缓存。S3 恢复后自动恢复缓存。若上游也不可用且执行端没有完整离线包，任务明确报错。

## 鉴权与下载路径

- Django 签发短期任务凭证。任务未完成且仍获授权时，由任务执行端自动续期。任务取消、结束或授权撤销后停止续期。

- 建议由现有 Go 网关提供统一 pip 入口，处理索引、凭证校验、回源和无法直连时的流式转发。Django 不转发包文件。

- S3 存储缓存包。建议对已验证可直连的节点，缓存命中后按文件签发短时只读链接。下载中断且链接过期时，执行端重新通过统一入口获取授权链接。已签发链接在过期前可能仍可用。

## 分派规则

每轮只派一个编号。执行者先读仓库 AGENTS.md、目标子仓规则、下方共同契约和该任务的前置成果。路径均相对主仓。P 代表拟新增的 src/apps/package_proxy/，G 代表拟新增的 gateway/internal/pipproxy/。下列接口和文件名是开发约定，已有等价公共能力时复用，避免平行实现。当前仅做规划，所有编号均待执行。

每轮开始检查主仓以及 gateway、node、web_develop、src/plugins/training 的 git status --short 和 HEAD。保留现有改动。先写可失败的用例，执行后再改实现。每轮交接列出编号、实际修改、契约变动、测试命令和结果、未验证项、下一项。未通过前置契约时退回对应编号，禁止用占位实现、跳过断言或关闭安全检查换取通过。自动化测试可用本地上游夹具，真实验收单列。

建议顺序为 T00 → T01 → T02 → T03 → T04 → T05 → T06 → T07 → T08 → T09 → T10 → T11 → T12 → T13 → T14 → T15 → T16 → T17 → T18 → T19 → T20。可单独交接的分支以每项依赖为准。首次只执行 T00。

## 跨仓共同契约

- 面板负责授权和持久事实。网关服务在线 pip 请求。Worker 自己解析、回源、下载和写 S3，预热不依赖网关存活。Scheduler 只入队。Redis 丢失不能使锁、权限或任务事实消失。插件通过 SDK 请求能力，不能得到长期凭证。禁止将某个插件的规则或包名硬编码进宿主。
- 统一目标 Target = {platform, architecture, python_version, implementation, abi, accelerator?}。以实际安装目标为准。平台、架构和 ABI 做枚举及一致性校验。示例 linux / x86_64 / 3.11 / cp / cp311。GPU 变体由受信任务配置提供，缺失且有多个候选时报告冲突。字段缺失不可偷偷用面板机器信息补齐。
- 解析输入 Resolve = {requirements[], target, group_id?, policy_revision}。actor、plugin_id、project_id、node_id、task_id 来自已认证上下文和任务记录，不能从普通请求体信任。输出按规范包名返回授权组、匹配原因和规则版本，禁止返回上游密钥。传递依赖也要重新匹配。
- 文件身份为授权域、源组、规范项目名、原始文件名、可信摘要。缺少摘要时先按受控来源与版本临时去重，完成后计算 SHA-256，再登记正式对象。无可信摘要时禁止自动跨镜像替换已选文件。索引、元数据、压缩包分开记录。不得用文件名作为唯一键。
- 任务状态 queued → resolving → downloading → verifying → succeeded。活动态可转 cancel_requested → cancelled、failed 或 partial。partial 仅在有成功文件和失败项时使用。重试新建关联尝试，复用成功对象。终态不复活。下载进度以已确认字节统计，未知总量允许为空。
- 管理接口沿用项目统一响应。建议分类为 400 参数错误、401 凭证失效、403 无权限、404 不可见资源、409 版本或幂等冲突、429 限流、503 上游不可用或预热存储不可用。异步失败在任务详情返回稳定业务码与可重试标志。pip 接口直接遵循 Simple API 和 HTTP 文件语义，不套管理 API 的 JSON 外壳。
- 受管下载失败时禁止回到主机镜像。仅网关连接故障累计重试最多 300 秒，使用单调时钟和有上限退避，取消立即打断。鉴权拒绝、摘要错误、明确缺包不进入五分钟重试。断线后从稳定文件地址重新申请签名，不能依赖过期 S3 URL 自行续期。

## 任务卡

### T00　冻结入口清单和测试基线

依赖无。只读检查 src/apps/plugin/core/{venv_manager,packages_capability,sdk_adapter}.py、src/plugin_sdk/context.py、src/apps/node_manager/services/node_installer/、node/scripts/install.sh、node/scripts/install.ps1、训练插件 wheelhouse.py 与各部署编排。追踪 pip、python -m pip、pip download、PIP_*、--find-links、构建子进程和容器入口。区分实际执行、帮助文本、开发机命令和纯离线安装。

交付入口表，每行含文件和函数、发起者、目标环境、凭证交付、当前源、是否联网、改造编号、对应测试。记录主仓和子仓基线。运行下方 B1 的既有用例。特别核对 Linux 自升级 pip 发生在判断 wheelhouse 之前，Windows 现有二进制安装不应强加 Python。此项不改业务代码。

### T01　固定协议样本与跨语言测试向量

依赖 T00。按附录协议建立脱敏、最小化的自制 HTML/JSON 样本与期望结果。主仓测试目录保存中性向量，Go 测试使用同版本向量，提供一致性校验。包含 Foo_Bar.baz → foo-bar-baz、%2Bcu124、相对路径、跨域链接、撤回理由、两个元数据字段、404 和错误 HTML。不得复制完整外部索引。

验收 Python 与 Go 用同一输入得到一致的文件名、URL、摘要、撤回和 Python 限制。解析实现分属 T05、T06，本项先验证样本结构及期望值完整性。

### T02　模块注册、配置与数据迁移

依赖 T00。参考 src/apps/container_image/manifest.py，在 P 新增 apps.py、manifest.py、permissions.py、urls.py、models.py、migrations/。按项目现有方式启用模块。不要在 Tenon/urls.py 硬编码。先建 SourceGroup、Mirror、SourceRule、AllowedFileOrigin、CachePolicy，含启停、范围、版本和 Secret 引用。组内镜像地址唯一，默认组约束和并发更新由数据库保护。无配置时显式显示未配置，安装向导提供公共组初始化，不导入主机私有凭证。

验收 P/tests/test_config.py 覆盖重复初始化、并发默认组、更新回滚、未知字段及禁用后不可分配。隔离库运行 B2。不得在 ready() 联网写库。

### T03　源规则与清单接管

依赖 T01、T02。实现 P/services/{policy,requirements}.py。先检查授权范围，再按显式源组、清单登记映射、目标与包规则、默认组解析；显式来源与安全限定冲突时拒绝。处理 -i、--index-url、--extra-index-url、等号写法、续行、注释和哈希，保留版本约束、extras、markers。禁止把多个不同信任域候选直接混给 pip。

已登记的 HTTPS 文件链接保留原指定文件并改写为受控引用。区分本地已验证 wheelhouse 和远程 --find-links。原入口禁止的 VCS、任意路径、--trusted-host 仍拒绝。允许嵌套清单的入口要递归验证、限制深度和检测环。验收 P/tests/test_policy.py 和 test_requirements.py 覆盖未登记源、禁用组、规则冲突、私有包同名及绕过尝试。

### T04　任务会话与续期验证

依赖 T02、T03。P/services/sessions.py 和 G/auth.go。Django 绑定任务、目标、源组和权限，签发短期授权。建议采用 pip 可稳定使用的随机会话标识与服务端短租约，执行端经既有认证通道自动续租。网关逐请求校验短时授权和撤销状态。不得用固定长期 token 伪装续期。只存摘要，日志与追踪排除凭证，任务完成即撤销并清理。

先在隔离环境用真实 pip 验证认证适配。可选任务专用临时 HOME 与仅用户可读的 netrc，必须验证当前 pip 支持、同域隔离和退出清理。不得更改用户 HOME 内容或把秘密放 URL、进程参数。若该方式不兼容，先交回实测证据，再确定适配。验收同一 pip 进程跨两次续租、任务取消、重放、错误节点、Redis 清空、跨域跳转不携带凭证。B3 和 B4。

### T05　Worker 侧上游与镜像健康

依赖 T01、T03。P/services/{upstream,simple_index,health}.py。只处理已登记的受信地址，校验 TLS、DNS、端口和每次跳转，私有仓库按授权网络范围单独配置。限制超时、响应大小、重定向次数和并发。解析项目候选并输出 T01 格式。按组定期检测，结合实际成功率、延迟和吞吐，限流遵循 Retry-After，短暂故障有冷却和恢复试探。不要因单包 404 判整个源失效。

验收 P/tests/test_upstream.py 和 test_health.py 采用可控时钟验证连续故障、同组备用、恢复、DNS 变化、无效证书、429 与同名不同摘要。预热环境禁用网关地址后仍可查询上游。

### T06　Gateway 只读索引入口

依赖 T01、T04、T05。G/{handler,index,links}.go 及 gateway/cmd/tenon-gateway/main.go、gateway/internal/config/。增加受限 HTTP 路由，独立并发预算、超时、退出清理。保持原有 gRPC、mTLS、WS、遥测不变。实现附录的 HTML/JSON 协商、根页、项目页与受控文件引用。策略由 Panel 内部认证接口提供，不允许客户端传上游 URL。明确离线索引只能暴露可用文件。

验收 B4，增加 httptest 和真实 pip index versions 对照。验证根页按权限过滤、索引缓存按授权域和策略版本隔离、错误页不入库、旧 pip 接收 HTML。未完成文件服务前不开放生产路由。

### T07　文件发布、并发与 S3

依赖 T02、T03。P/models.py 新增 ProjectSnapshot、Artifact、DownloadAttempt、ArtifactLock，带迁移。P/services/{catalog,storage,leases}.py 复用 src/util/s3Utils.py 的签名和存储配置，显式识别本地降级，禁止把本组件大文件转给 Django 票据代理。在 src/apps/core/config/cache_key_registry.py 对接现有登记机制。

文件状态 missing → fetching → ready，损坏转 invalid，清理先标 deleting。数据库短事务申领下载代次，事务外上传临时对象并校验，条件更新发布当前代次；旧持有者不能覆盖新结果。清理孤儿和失败分片。容量预留需并发安全。验收 P/tests/test_storage.py、test_leases.py 覆盖双请求、Redis 丢失、上传中断、旧代次回写、DB 回滚、S3 已写但发布失败。B2、B3。

### T08　在线下载与 S3 直连

依赖 T06、T07。G/{files,transfer}.go 与 P 的内部文件接口。按文件引用重新鉴权，命中且节点可直连时返回临时跳转，否则网关转发。未命中由网关向已选上游读取，同步有限缓冲写入 S3。读取中断、长度不符、摘要不符时取消发布。需要强校验的文件在校验完成前不能作为可信结果；绕开缓存的流式响应必须让客户端核实可信摘要。

按附录实现 Range 等语义。禁止在缓存和日志中保留签名查询串。用真实 S3 兼容服务验证一个冷请求、一次热命中、禁直连节点、签名过期重试、并发同文件、S3 故障和容量耗尽。计量 GET 流量时区分跳转次数和真实字节，不能把签发链接当作下载成功。B4。

### T09　预热任务、队列和取消

依赖 T03、T07。P/models.py、services/preheats.py、tasks.py、manifest.py。新增 PreheatJob、PreheatItem 及迁移。创建时校验项目、权限和目标，记录规范请求摘要；同作用域同幂等键同载荷返回既有结果，不同载荷报冲突。提交后经现有 Worker 机制派发，只传任务 ID 与尝试代次。补偿入队失败，重复投递幂等。状态见共同契约。

验收 P/tests/test_preheats.py 覆盖事务回滚不入队、重复事件、排队中取消、运行中取消、重启恢复、终态拒绝重派，失败重试不重复发布。B2、B3。

### T10　Worker 独立预热下载

依赖 T05、T07、T09。P/services/{resolver,preheat_download}.py。Worker 自己请求镜像，按目标标签、环境标记、版本约束与 extras 解析完整依赖，复用成熟解析器，不手写“取最大版本”逻辑。用目标环境测试向量验证解析。读取可校验的独立元数据或 wheel 内 METADATA；限制压缩包资源消耗。仅源码且必须运行不受信构建代码时标明无法安全预热，不能把它标为完成。

Worker 直接从上游读取并通过 T07 写 S3，禁止请求 Gateway 的 /pip/ 或把下载委托给网关。先停测试网关，预热带传递依赖的锁定版本，记录 Worker 上游连接及对象摘要；恢复网关、断开上游，在另一节点用空缓存安装。并发在线下载与预热争用同一文件时验证只发布一次。S3 不可用或容量不足，预热明确失败。B3。

### T11　清理、锁定、监控与恢复

依赖 T07、T10。P/services/{maintenance,locks}.py、tasks.py 和 manifest。Scheduler 只投递短任务，Worker 分批刷新、清理和恢复。锁按主体与资源唯一，按环境锁定时展开完整依赖集合并事务写入。释放自己的锁不能释放别人的锁。最近使用时间应包含授权命中，已签发链接按有效期保留读保护。删除前重新检查所有锁、在用引用和下载代次。

验收 P/tests/test_maintenance.py 模拟满额、并发加锁、删除失败、只剩锁定文件、告警去重与恢复。在线流量仍可回源，预热提示容量不足。重复调度不重复清理。区分 S3 未配置、暂时故障与单对象不存在。

### T12　管理 API、权限与审计

依赖 T09、T11。P/api/、serializers.py、urls.py、permissions.py、manifest.py。管理前缀 /api/package-proxy/。列表支持分页、筛选和稳定排序。groups、mirrors、rules、origins、policy 支持权限内读写和乐观版本控制。POST resolve-preview 仅解释匹配。GET usage、artifacts 用于统计和列表。POST preheats 返回任务，GET preheats/{id} 返回进度，POST 对应 cancel、retry。POST locks、DELETE locks/{id}、POST cleanup 支持幂等及审批。

按对象和动作分别控制 view、configure、preheat、lock、cleanup。跨项目查询不泄露资源存在性。记录脱敏审计与失败原因。补 scripts/generate_security_matrix.py 和 src/tests/security/test_package_proxy.py。验收真实 API 覆盖管理员、受限管理员、普通成员、无权限者和跨项目请求，核对 DB、副作用和审计。B3。

### T13　宿主 pip 执行与插件安装

依赖 T03、T04、T08。P/services/pip_execution.py、src/apps/plugin/core/venv_manager.py。按子进程构造环境，移除继承的源配置，使用目标 OS 的空设备禁用配置文件，设置受控入口和证书信任，避免读取原用户凭证。不修改全局 os.environ。解析后重写清单，隔离用户缓存，保留哈希和目标标签。离线安装不得隐式升级 pip。为依赖构建及直接链接设置同等出口约束，仅改 --index-url 不能保证全部网络请求受控。

验收两台节点不同主机源、用户与虚拟环境配置并存、恶意附加源、直接链接、取消与续期。记录执行前后配置摘要一致、手动 pip 行为一致。B1、B3。

### T14　插件 SDK 与训练离线链路

依赖 T10、T12、T13。src/plugin_sdk/context.py 的 _PackagesApi、src/apps/plugin/core/sdk_adapter.py 的映射与处理器、packages_capability.py 的 PackagesBuildWheelhouseHandler。新增 preheat、status、cancel、lock、unlock，结构与 T12 统一；宿主从调用上下文推导权限，拒绝伪造身份。保留 build_wheelhouse 的既有调用契约和本地离线目录模式。

训练适配仅在 src/plugins/training/training-core/backend/services/wheelhouse.py 及插件自有测试中完成。训练节点继续从已校验归档 --no-index 安装。验收插件卸权、禁用后停止续租、跨项目拒绝、目标 marker 差异和完整离线复装。B1、B5。不能将训练任务的完成条件降为“已提交预热”。

### T15　首次装机与已注册节点

依赖 T04、T08、T13。联改 src/apps/node_manager/services/node_installer/{platform_linux,contracts,ssh_executor}.py、node/scripts/install.sh 及 T00 发现的受管入口。移除面板读取 PIP_INDEX_URL 拼入命令的行为。区分面板托管与用户手动安装。托管模式没有授权就明确失败，不能走默认清华镜像。首次引导由安装任务交付短期凭证，不依赖尚未安装的 Agent。

分别处理创建 venv 后的 pip 自升级和 install_deps。纯离线模式不做联网升级，若必须升级则使用已验包。保留独立脚本原有手动行为。Windows 二进制路径不新增 pip。检查安装脚本摘要和发布清单。新增协议时同步 Panel、Node、契约及测试。验收凭证不在 ps、输出、临时残留中，安装中断可重试，安装后关闭授权。B1、B6。

### T16　面板管理界面

依赖 T12。参考 web_develop/src/modules/settings/manifest.ts、src/layouts/admin/setting_layout.vue、src/components/settings/。接入现有菜单、路由、权限、API 客户端和实时订阅。提供源组配置与匹配预览、镜像健康、缓存容量和锁定、预热任务详情与取消重试。只显示允许的操作，直接打开受限 URL 也要校验。凭证仅可替换，不能回显。

验收真实页面新建规则、发起预热、刷新恢复、冲突修改、清理审批、无权访问、空状态和异常恢复，覆盖移动端与深色模式。组件测试和浏览器证据分开。B7。

### T17　部署与网络路径

依赖 T08、T10、T15。核对 deploy/nginx/ 和 docker-compose.yml、docker-compose.lite.yml、docker-compose.loongarch.yml、开发与测试编排。复用面板 HTTPS 地址将 /pip/ 转到 Go 网关，保留路径编码、Accept、Range、条件头及认证语义。禁止缓存私有跳转和记录完整查询串。内部接口不公开，下载限流与节点控制分开。核验 Node、Worker、Gateway 各自的 DNS、CA、出口和 S3 可达性。

验收各编排 config --quiet 后在隔离栈验证大文件下载期间节点心跳正常。分别断开网关和 S3，验证预热与在线任务行为不同。未部署的架构标记未验证。禁止对已有生产栈做故障注入。

### T18　安全、并发与恢复矩阵

依赖 T11 至 T17。使用隔离 DB、Redis、S3、上游和真实进程。三次场景分别为同组同包并发、不同授权域同名包、在线请求与预热并发。记录上游 GET 次数、对象数、数据库状态和请求结果。验证不同摘要不会混用，半成品不可下载。

逐项模拟上游超时、429、S3 断开、容量耗尽、Redis 清空、Worker 被终止、取消与续租竞争、清理和下载竞争。验证 300 秒重试上限、临时对象及租约回收、锁不丢失、告警不重复，拒绝失效授权。运行 B1 至 B7。

### T19　真实端到端验收

依赖 T18。管理员登记镜像和文件来源，普通用户通过真实面板发起获授权任务。两台节点配置不同源，使用空 pip 缓存完成首次下载与二次复用。停止网关单独验证 Worker 预热，再隔离上游复装。记录实际出站域名、任务号、脱敏请求、日志、对象摘要和设置前后差异。单独核对插件升级、SDK、训练离线包、Linux 首装和 Windows 无回归。

验收表逐项填写环境、预期、实测、证据、通过或阻塞原因。不得用组件测试、模拟源或跨平台下载代替目标机安装。真实 GPU、龙架构或 Windows 环境缺失时单列阻塞。

### T20　发布与回滚

依赖 T19。提交前按独立仓库核对差异，迁移必须随所属仓库交付。先部署向后兼容的表和内部接口，再上线网关、Worker 和 Web，最后切换托管入口。未就绪不得回退到主机源。配置版本和对象索引可追溯，停发新任务后排空或取消在途工作。演练回滚并核验存量缓存、锁、权限及审计，未经明确要求不推送或操作生产环境。

## 验证命令索引

从主仓根目录运行，使用项目虚拟环境和隔离测试配置。新增路径在对应任务创建后执行。先检查实际脚本和依赖，禁止在用户正在使用的数据库上跑迁移或清理。

- B1　.venv/bin/python -m pytest src/apps/plugin/tests/ports/test_packages_build_wheelhouse.py src/apps/node_manager/tests/test_node_installer_scripts.py
- B2　隔离库依次执行 .venv/bin/python manage.py makemigrations package_proxy、.venv/bin/python manage.py migrate、.venv/bin/python manage.py makemigrations --check --dry-run 和 .venv/bin/python manage.py check。仅模型变动时生成迁移。
- B3　DJANGO_SETTINGS_MODULE=Tenon.settings DEBUG=True SKIP_READY_DB_ACCESS=1 .venv/bin/python -m pytest src/apps/package_proxy/tests src/tests/unit/test_cache_key_registry.py 。T12 后追加 src/tests/security/test_package_proxy.py。
- B4　在 gateway 内执行 go test -race ./internal/pipproxy/...，再执行 go test ./... 和 go vet ./...。
- B5　.venv/bin/python scripts/check_plugin_boundaries.py --repository-root . --companion-root ./node 和 .venv/bin/python scripts/check_plugin_sandbox.py。另从主仓针对 T14 新增的插件目录测试执行 pytest。
- B6　在 node 内执行 python -m pytest tests/security/test_installer_scripts.py tests/unit/test_installer_script_manifest.py。主仓执行 python3 scripts/check_action_registry_parity.py --node-repo ./node --contract src/protocol-contract/actions.json --json。
- B7　在 web_develop 内分别执行 npm run type-check、npm run test:run 和 npm run test:e2e。测试环境无法覆盖的真实页面场景另记。

## 单轮派发模板

只执行任务 Txx。先读共同契约、对应任务卡、依赖项的交接记录及仓库规则。确认当前代码与任务描述是否一致。完成本项实现、回归和对应验证，不提前做后续任务。遇到跨仓契约矛盾时给出具体文件与失败证据，保留原安全边界。结束时列明变更文件、实际接口、运行结果、尚未验证的场景和下一项编号。

## 附录　pip 源协议与兼容性验收

### 真实上游抽查

使用系统 CA 校验证书，分别发送 Accept 为 text/html 和 application/vnd.pypi.simple.v1+json, text/html;q=0.1 的 GET 请求。四个项目页均返回 200。结果仅代表本次样本。

| 项目页 | 优先 JSON 时的响应 | 文件位置与差异 |
|---|---|---|
| [PyPI packaging](https://pypi.org/simple/packaging/) | JSON 1.4 | files.pythonhosted.org 绝对链接，含元数据摘要和来源证明字段 |
| [清华 packaging](https://pypi.tuna.tsinghua.edu.cn/simple/packaging/) | JSON 1.1 | 相对链接，样本未声明独立元数据 |
| [阿里云 packaging](https://mirrors.aliyun.com/pypi/simple/packaging/) | HTML | 相对链接，含 Python 版本限制和撤回标记 |
| [PyTorch CUDA 12.4 torch](https://download.pytorch.org/whl/cu124/torch/) | HTML | 文件样本指向 download-r2.pytorch.org，含独立元数据标记 |

PyPI 的 packaging-24.2-py3-none-any.whl.metadata 实测返回 200，内容 SHA-256 与索引声明一致。请求对应 wheel 的前 32 字节返回 206，Content-Range 为 bytes 0-31/65451。未下载完整 wheel，未运行安装。

### 网关对外契约

- 按 [PyPA Simple Repository API](https://packaging.python.org/en/latest/specifications/simple-repository-api/) 实现只读索引。示例基址 /pip/simple/，根页列出授权项目，项目页 /pip/simple/{name}/ 列出候选文件。根页按组缓存并流式输出，不在每次安装时拉取全量项目。名称转小写，连续的点、下划线和连字符归一为单个连字符。规范路径带尾斜杠，未知项目返回 404，上游故障不可伪装成缺包。

- 依据 Accept 权重选择 application/vnd.pypi.simple.v1+json、application/vnd.pypi.simple.v1+html 或 text/html，通配请求默认 HTML，均不接受返回 406。设置 Vary: Accept，按授权范围区分缓存。上游按实际 Content-Type 解析，拒绝登录页、异常页和不兼容的主版本。按实际支持程度声明输出版本。

- HTML 根页每项目一个锚点，项目页每文件一个锚点，文本为原文件名。JSON 保留 meta.api-version、根页 projects、项目页 name、files，文件含 filename、url、hashes。保留 requires-python、yanked 的真假及理由、大小、上传时间、版本列表、项目状态等可用信息。撤回文件不直接删除，版本与 wheel 兼容性由 pip 选择。

- 相对链接依据最终响应 URL 解析。保留原始编码、文件名和哈希片段，尤其是 CUDA 本地版本的 %2B。把下载地址改写为 /pip/files/{opaque_id}/{filename}，逐次校验授权。源组需明确允许索引域、文件域和重定向目标，不能把索引凭证转发给其他域。禁止以任意 URL 作为代理参数。

- 按 [PEP 658](https://peps.python.org/pep-0658/) 和 [PEP 714](https://peps.python.org/pep-0714/) 兼容新旧元数据字段。HTML 读取 data-core-metadata 和 data-dist-info-metadata，JSON 读取 core-metadata 和 dist-info-metadata，容忍样本中的旧别名。仅在可提供时声明，文件路径追加 .metadata 并独立校验其摘要。来源证明、签名等链接同样要受控，无法提供时不发布可选链接。

- 文件支持 GET、HEAD、Range、206、416 和条件请求。索引链接保持稳定，鉴权后才生成短期 S3 跳转。禁止共享缓存签名跳转。校验重定向后 Authorization 未泄漏，验证失效链接能重新回到稳定入口。不得依赖 pip 自动刷新签名。

### 解析与故障测试

- [pip 安装规则](https://pip.pypa.io/en/stable/cli/pip_install/)会综合多个位置的候选。按包先确定获准源组，再暴露候选。主源和附加源存在冲突时要求显式规则，不能把私有源与公共源无条件合并。缺包可查同组镜像，已选文件切换镜像须验证摘要一致。

- 测试 HTML 与 JSON 双向转换、空项目、404、无尾斜杠、重定向、非 ASCII 和转义、源站限流、延迟同步、损坏元数据、同名不同摘要、条件刷新和过期缓存。离线只公布文件齐全的候选，缺少独立元数据时去掉相应声明。

- 使用受支持的真实 pip 版本执行 download、install、--require-hashes、嵌套构建依赖和离线复装。覆盖 x86_64、ARM64、LoongArch、CPU 与 CUDA，不假设每个架构都有 wheel。记录所选版本、目标标签、摘要、回源次数及实际下载域名。
