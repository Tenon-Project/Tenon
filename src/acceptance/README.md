# 验收框架（src.acceptance）

把历史验收会话中散落的一次性脚本（API 流、浏览器自动化、节点接线、栈运维）
收敛为可重复调用的宿主内置能力。

**验收主体是 Playwright 浏览器测试**（真实页面、真实角色、真实点击、截图留证）。
Python 侧只做三类非浏览器职责：统一参数管理、环境适配/探测、栈与节点运维
（安装、插件启用、降级演练、回收），并驱动 Playwright、汇总统一报告。
数据面旁路核验只能作为前置/后置运维步骤，不替代页面断言。

## 快速开始

```bash
# 查看解析后的参数（敏感值掩码）
python3 -m src.acceptance env --param run_name=sm1

# 探测环境并回写运行态（面板地址/节点 UUID/TOTP 种子等）
python3 -m src.acceptance discover

# 完整验收运行（test-stack profile：栈启动→安装→插件启用→节点接线→浏览器套件→报告→回收）
python3 -m src.acceptance run --param run_name=sm1

# 等价入口（转发，无 Django 运行期依赖）
python3 manage.py acceptance run --param run_name=sm1
```

退出码：`0` 无失败阶段；`1` 存在失败阶段；`2` 参数/环境错误。

## 参数管理

- 声明式注册表：`params.py`（`ParamSpec` 冻结 dataclass，显式注册，无反射扫描）。
- 取值优先级（低→高）：`profile`（内置/YAML）< `env`（`ACCEPTANCE_<参数名大写>`
  或 spec 显式 `env_var`）< `cli`（`--param k=v`）< `run`（运行态文件回写的探测值）。
- 派生联动：`derive` 参数按 `depends_on` 拓扑序求值（如 `panel_base_url` 跟随
  `port_nginx`、`image_django` 跟随 `run_name`），依赖变化整体重解析即生效。
- 探测自动填充：`discovery` 参数只在未被显式指定时执行具名探测器
  （`discover.py`：本机外网 IP、安装状态、节点 UUID、admin 用户 ID、TOTP 种子）；
  显式值永远覆盖探测值。
- 敏感参数（`password`/`secret` 类型）在 `env` 展示与报告中恒以 `********` 输出；
  完整值只落运行目录 `params.json`（0600）与浏览器桥 `params.browser.json`（0600）。
- 严格类型：`int`/`bool` 拒绝歧义输入（布尔不是整数、字符串 '4x' 不是整数）。

## 运行产物布局

```
<work_root>/<run_name>/            # work_dir
  params.json                      # 完整参数（0600，含敏感值）
  params.browser.json              # 浏览器参数子集（0600，TS spec 读取）
  compose.yml                      # 独立 compose 副本（容器名 ac_<run>_ 前缀）
  stack-receipt.json               # 栈回执（容器名/端口，0600，回收依据）
  reports/<时间戳>/
    console.log                    # 运行器日志
    ledger.json                    # 本轮创建资源台账（回收按台账精确执行）
    report.json / report.md        # 统一报告（区分 通过/失败/跳过+原因）
    playwright/                    # Playwright 结果（json/截图/trace/视频）
```

## 测试栈（test-stack profile）

从 `docker-compose.test.yml` 生成独立副本并启动：

- 容器名加 `ac_<run_name>_` 前缀（compose 项目名同为 `ac_<run_name>`）；
  卷/网络不做预改名——compose 按项目名自动前缀，回执记录实际创建名
  （`<项目名>_<原名>`）供回收按名精确执行；宿主端口按参数分配：socket
  双地址探测（127.0.0.1 与 0.0.0.0 均可绑）+ `docker ps` 已发布端口
  簿记双重避让，且多参数顺延互不重复（避免同容器双绑同端口）；冲突自动
  顺延改绑并回写运行态（`allocate_ports` + `_reresolve`）；compose up
  bind 仍冲突（孤儿端口分配等）时解析报错端口 +1 改绑、回收半成品重试；
- 面板就绪等待（/healthz 轮询，上限 900s——高负载首启的完整迁移链实测
  可超 600s）同时监视核心容器
  （postgres/redis/django/nginx）：任一核心容器处于退出态且持续超 15s
  即快速失败并附容器日志尾部——栈被外部停止（人工 compose down/stop）
  或核心服务崩溃时，继续轮询只会空耗整个窗口并留下无信息量的 0 阶段
  报告；restart 策略的瞬时崩溃宽限内自动恢复，不误判；
- 就绪等待期间每 30s 打一行进度：已等待时长 + 核心容器状态 + django
  日志末行（迁移进度）——长迁移不再是一段静默等待，卡住时可直接读出
  卡在哪个容器/哪条迁移；
- 应用镜像固定为 run tag（`build_images` 先行构建，`image_build=always` 强制重建）；
- 剔除 profile 门控的测试辅助服务（test-node/test-runner）；
- S3 公共端点（`S3_PUBLIC_ENDPOINT`）按**实际分配端口**固定为
  `external_ip:port_s3`（基础文件默认值对验收无效；端口改绑时跟随改绑值——
  不得跟随派生参数，回灌运行态的旧派生值可能停留在旧端口）；
- 无头安装（`manage.py install --config`，`/api/install/state` 幂等），
  安装后幂等确保 S3 bucket 存在（产品侧 bucket 由上传路径惰性创建，
  而 git 数据面 preflight 把 s3 列为必需依赖查 bucket——全新栈首启
  否则必进崩溃循环；S3 降级时仅告警不阻断）；
- 插件启用审批闭环（`plugins_to_enable` 逗号清单）：按失败 code 分流——
  权限审批（`approved_permissions` 字段，LOCKED 时按 `required_approval`
  全集重试、NOT_DECLARED 时剔除未声明者）、协议接受、级联依赖确认；
  沙箱禁用确认（`PLUGIN_SANDBOX_CONFIRMATION_REQUIRED`）绝不自动通过，
  必须人工处理。
- 插件测试开关（`plugin_test_settings`，JSON：插件 ID → 设置对象）：
  启用闭环收尾逐项经 `PUT /api/plugins/<id>/config` 写入；未启用插件
  跳过并记录（设置端点对未启用插件 404），已启用但写入失败则阶段失败
  。默认打开图形验证码的 `skip_verification`（内置认证适配器由安装流程
  自动启用，不经过 `plugins_to_enable`）——否则登录错误口令用例会触发
  验证码墙阻塞后续浏览器用例；需要验收验证码流程本身时用
  `--param plugin_test_settings='{}'` 关闭。

回收按回执精确执行（`stack down -v` 仅本轮前缀 + 台账镜像删除），不做全局
prune。失败时 `keep_on_failure=true` 保留现场。

## 节点接线（nodeops）

- CPU 节点 = Mac 本地进程：独立 venv（缺失时自动创建）+ 仓库 `node/main.py`，
  CWD 为运行目录；GPU 节点 = 远程机容器：`docker run --gpus device=<idx>`
  （只挂指定卡）+ `host_data_root` 指向宿主侧数据根（容器化节点必配）。
- mTLS：节点凭 bootstrap token 自取 CA → CSR 注册 → 客户端证书（PKI 落
  `data/pki`）；重接线时删除陈旧 PKI 强制重新注册。
- `trusted_signing_keys` 由面板公钥描述符（`mldsa87:<id>:<base64>`）填充。
- 面板节点行随栈卷回收；本地进程/远程容器按台账与 pid/容器名精确回收。

## 套件（suites）

套件是**数据**：

- 内置宿主域套件（`host`）：认证/2FA、用户 CRUD、确认中心、节点、插件管理、
  S3 降级演练（op）+ 降级 UI（浏览器）。
- 插件域套件：YAML 放在插件目录（如
  `src/plugins/training/training-core/tests/acceptance-suites.yml`），
  经 `--suite-file` 载入——宿主代码不内置任何插件 ID 或插件路径。

```bash
python3 -m src.acceptance run --suite-file src/plugins/training/training-core/tests/acceptance-suites.yml
python3 -m src.acceptance run --steps auth,nodes    # 只跑指定阶段
```

浏览器阶段的 `requires` 参数缺失时整阶段 SKIP（记原因，不报错）：
同一套件在无 GPU 节点/无 CVAT/无 LLM 的环境自动裁剪。
内置宿主域套件在节点浏览器阶段前含 `node_health` op 前置检查：接线进程
已死或接线未执行时 fail-fast 并附进程状态与 node.log 尾部，浏览器断言
不再 30 秒超时后只留「元素不可见」。

降级演练 op 的驱动语义：`s3_degrade` 停 S3 容器后必须由面板侧执行一次
S3 读——产品降级检测是**读写驱动**的（S3 操作连接失败 → `mark_degraded`
→ `s3.degraded` 域事件 → 消息中心通知），无周期存活探测，只停容器面板
永不降级，通知用例会 90s 超时；op 以产品状态机 `mode=degraded` 为成功
判据（S3 仍可达即显式失败）。`s3_recover` 的健康探测走
`docker inspect` 的 `.State.Health`（顶层 `.Health` 键不存在，Go 模板
直接报错）。

## 浏览器 spec 契约

- 宿主域：`web_develop/tests/e2e/acceptance/`（auth/users/guard/nodes/plugins/
  degradation + `support/` 参数桥/TOTP/登录/Vuetify 助手 + 基线配置）。
- 插件域：插件目录内 `tests/frontend_playwright/acceptance/`（testDir 锚定该子目录，
  不收集存量 live spec）。
- spec 内 `@tag` 与套件 YAML 的 `grep` 对应；运行器按阶段生成覆盖配置
  （`baseURL`/`testDir`/`testMatch`/`testIgnore`/`webServer: undefined`/报告输出），
  基线配置中的 vite devServer 与 testMatch 白名单一律被中和。
- 超时语义：生成配置**不覆盖顶层 `timeout`**——每测试预算跟随 base 配置
  （宿主 120s / training 300s）；`browser_timeout_ms` 是**动作超时**
  （`use.actionTimeout`），`expect` 上限 `min(5000, actionTimeout)`。
  曾把顶层 timeout 覆盖为 30s，两轮真实 E2E 共 15 例长等待用例被强杀。
- 默认无头浏览器运行（`browser_headless` 默认 true）；需人工旁观或调试
  时用 `--param browser_headless=false`。
- 报告含逐项用例明细（`report.md` 的「用例明细（耗时、页面加载与卡点）」表、
  `report.json` 的 `phases[].items`）：每条用例的耗时（`results[].duration`
  之和，含重试）+ 页面加载耗时（逐导航明细，`support/pageTiming` 自动采集
  落 `page-timing-<阶段>.jsonl`，报告展示 Σ 总时长与最慢 3 次导航）+
  失败/超时卡点（spec 文件:行 + 错误摘要）；阶段失败消息同样携带卡点段。
- spec 禁止硬编码端口/凭据/地址：一律经 `support/params.ts` 读取
  `ACCEPTANCE_PARAMS_FILE`（运行器注入）。

## 边界

- 宿主（`src/acceptance/`）只持有中性能力；插件域验收步骤与 spec 位于插件目录，
  随插件归档（`test_placement: plugin_only` 语义）。
- 台账原则：框架创建的每个资源立即登记；回收按台账精确执行，
  禁止全局 prune/模糊匹配误删既有资源。
- 镜像 tag 派生自 `run_name`（`tenon-django:<run_name>` 等）：选用
  `run_name` 前确认该 tag 未被其他常驻栈引用——`image_build=missing`
  下同名 tag 会被判「已存在」直接复用；重建同名 tag 则会影响引用它的
  常驻栈。
- 注册表为单一宿主注册表：插件域参数（`cvat_*`/`training_*`/`asset_*`
  等）也声明在宿主注册表，但宿主代码**不引用任何插件 ID**——参数只作为
  中性数据存在，消费方是套件 YAML 的 `requires` 声明（插件域套件随插件
  目录提供）。已知代价：新增插件域验收参数需改宿主注册表；若插件参数
  数量膨胀，应收敛为「插件随套件声明附加参数」的扩展点（当前未做，
  参数总数仍可控）。
