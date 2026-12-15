# 验收框架（src.acceptance）

把历史验收会话中散落的一次性脚本（API 流、浏览器自动化、节点接线、栈运维）
收敛为可重复调用的宿主内置能力。

**验收主体是 Playwright 浏览器测试**（真实页面、真实角色、真实点击、截图留证）。
Python 侧只做三类非浏览器职责：统一参数管理、环境适配/探测、栈与节点运维
（安装、插件启用、降级演练、回收），并驱动 Playwright、汇总统一报告。
数据面旁路核验只能作为运维步骤（op 点），不替代页面断言。

## 快速开始

```bash
# 查看解析后的参数（敏感值掩码）
python3 -m src.acceptance env --param run_name=sm1

# 列出已注册套件（内置 host + 双根发现的插件域套件，含每点依赖摘要）
python3 -m src.acceptance suites

# 完整验收运行（test-stack profile：栈启动→安装→插件启用→节点接线→逐点执行→报告→历史索引）
python3 -m src.acceptance run --suite host --param run_name=sm1

# 插件域套件（入库后经 ID 引用；宿主代码不内置任何插件 ID）
python3 -m src.acceptance run --suite training-core --param run_name=sm1

# 独立执行单点（自动并入前置依赖闭包）
python3 -m src.acceptance run --suite host --points tdengine_degraded_notify

# 等价入口（转发，无 Django 运行期依赖）
python3 manage.py acceptance run --suite host --param run_name=sm1
```

退出码：`0` 无失败点；`1` 存在失败/中止点；`2` 参数/环境错误
（含 `--points` 点名了套件中不存在的点——先于栈启动 fail-fast，不浪费资源）。

## 测试点与套件

**测试点（Point）是一等执行单元**，两种形态：

- `browser` 点 = 一条 Playwright 用例：`config`（基线配置）+ `spec`（spec 文件）
  + `test_title`（用例标题）。运行前以 `--list` 输出对账：标题在 `--list`
  中逐字出现才算就位，漂移即报错（防「声明了但收集不到」的空点）。
- `op` 点 = OPS 注册表里的运维动作（显式冻结映射，无反射收集）：降级演练
  （停/起栈内 S3、TDengine 容器并驱动面板侧读写探测）、节点接线健康检查等。

**套件 = 有序点序列**（声明序 = 执行序）：

- 内置宿主域套件（`host`）：认证/2FA、用户 CRUD、确认中心（guard，含预授权
  发放/撤销深流与权限边界）、节点、插件管理、S3/TDengine 降级演练（op）+
  降级 UI/通知（浏览器）。
- 插件域套件：YAML 放在插件目录 `tests/acceptance-suites.yml`，宿主按**双根约定**
  发现（`src/plugins/**/tests/` 内置根 + `plugins/**/tests/` 外置根），经
  `--suite <id>` 引用；`--suite-file` 供临时/未入库套件。宿主代码不内置任何
  插件 ID 或插件路径。
- 套件可声明 `param_declarations`（运行期参数）与 `params`（套件级默认值，
  优先级最低：suite < profile < env < cli < run）；套件声明与宿主注册表重名
  即 fail-fast（两套声明竞争同一参数语义）。

### 依赖与传递跳过

点间依赖两类边：

- **参数流边（自动）**：A `produces` 参数 p 且 B `requires` p ⇒ B 依赖 A。
- **显式边**：B `depends: [A]`（非参数流依赖，如降级操作 → 降级 UI 断言）。

前置点必须在声明序上先于依赖方（环在构建期即被拒绝）。执行语义：

- 前置点 **failed / skipped / aborted** ⇒ 闭包内所有直接及间接依赖点标
  **skipped**，`skip_reason` 记 `dep:<id>:<状态>`（多根因 `;` 连接），
  报告与历史索引可定位失败源头（根因进 detail）。
- 点的 `requires` 参数缺失（环境无该资源，如无既有实验/无节点）⇒ 该点
  **skipped**，`skip_reason` 记 `env-missing-params:<清单>`——同一套件在
  无 GPU/无 CVAT/无 LLM 的环境自动裁剪，不报错。
- **跳过与失败永不计为通过**：报告四态独立计数（passed/failed/skipped/
  aborted），verdict = failed（有失败或中止）/ passed（无失败且有通过）/
  incomplete（其余，如全跳过）。
- 点的 `on_failure` 策略（仅对点**失败**触发，跳过不触发）：`continue`
  （默认）/ `abort`（剩余点 aborted，`aborted-by:<触发点>`）/ `skip`
  （剩余点 skipped，`strategy-skip:<触发点>`）。
- 内置宿主域套件在节点浏览器点前含 `node_health` op 前置检查：接线进程
  已死或接线未执行时 fail-fast 并附进程状态与 node.log 尾部，浏览器断言
  不再 30 秒超时后只留「元素不可见」。

### 运行期产出（produced）与参数流消费

点可声明 `produces`，把运行期创建的资源标识（如数据集版本 UUID）共享回
统一参数表，供后续点 `requires` 消费——**消除硬编码**，参数变更后无需逐个
改脚本：

- 浏览器点：spec 内 `produce(key, value)`（`support/produce`）登记；
  `pointResult` fixture 在用例**通过**时把 produced 写入
  `ACCEPTANCE_POINT_RESULT_FILE`（JSONL），运行器读回注入参数表（来源层
  标注 `produced:<点 ID>`）。失败用例的产出不生效——依赖点将被传递跳过。
- op 点：`ctx.produce(key, value)`（strict：key 必须声明、值域内、不重复）。
- 优先级：显式来源（cli/env/运行态）与 `discovered:*` 探测值恒优先于
  produced 注入；冲突时告警并保留原值。

### 按点超时

- 点声明 `timeout_ms` ⇒ 生成配置写 `timeout:` 行（该点每测试预算）；
  未声明跟随 base 配置默认（宿主 120s / training 300s）。
- 浏览器点进程 deadline = `timeout_ms + 180s`（缺省 3600s）；op 点线程
  deadline = `timeout_ms + 60s`（缺省同）。`browser_timeout_ms` 是**动作
  超时**（`use.actionTimeout`），不是每测试预算。

## 参数管理

- 声明式注册表：`params.py`（`ParamSpec` 冻结 dataclass，显式注册，无反射扫描）。
- 取值优先级（低→高）：`suite`（套件 `params:` 默认值）< `profile`
  （内置/YAML）< `env`（`ACCEPTANCE_<参数名大写>` 或 spec 显式 `env_var`）
  < `cli`（`--param k=v`）< `run`（运行态文件回写的探测值）
  < `produced:<点>`（运行期产出注入）。
- 派生联动：`derive` 参数按 `depends_on` 拓扑序求值（如 `panel_base_url` 跟随
  `port_nginx`、`image_django` 跟随 `run_name`），依赖变化整体重解析即生效。
- 探测自动填充：`discovery` 参数只在未被显式指定时执行具名探测器
  （`discover.py`：本机外网 IP、安装状态、节点 UUID、admin 用户 ID、TOTP 种子）；
  显式值永远覆盖探测值。
- 敏感参数（`password`/`secret` 类型）在 `env` 展示与报告中恒以 `********` 输出；
  完整值只落运行目录 `params.json`（0600）与浏览器桥 `params.browser.json`（0600）。
- 严格类型：`int`/`bool` 拒绝歧义输入（布尔不是整数、字符串 '4x' 不是整数）。

## 运行产物与历史

```
<work_root>/<run_name>/            # 工作层（缺省 work/，可整体清理）
  params.json                      # 完整参数（0600，含敏感值）
  params.browser.json              # 浏览器参数子集（0600，TS spec 读取）
  compose.yml                      # 独立 compose 副本（容器名 ac_<run>_ 前缀）
  stack-receipt.json               # 栈回执（容器名/端口，0600，回收依据）

<repo_root>/.acceptance/           # 记录层（gitignore 不入库，持久；
                                   # records_root 参数可改）
  history/index.jsonl              # 历史索引（0600，每轮 run 追加一行）
  runs/<run_name>/<时间戳>/         # 每轮运行证据（report 目录）
    console.log                    # 运行器日志
    ledger.json                    # 本轮创建资源台账（回收按台账精确执行）
    logs/<点 ID>.log               # 每点独立日志（浏览器点=Playwright 输出，op 点=动作流水）
    report.json / report.md        # 统一报告（四态+verdict+跳过原因+用例明细）
    playwright/                    # Playwright 结果（json/截图/trace/视频；
                                    # 含每点生成的 config-<点>.ts 覆盖配置——
                                    # 生成物随本轮证据归档，spec 源码在
                                    # web_develop/tests/e2e/acceptance/ 源树）
```

- **工作层与记录层分离**：`work/` 是可清理的单轮工作目录（compose 副本/
  运行态/回执），清理它不丢失任何记录；运行证据（截图/trace/日志/报告）
  不可再生，与历史索引同锚仓库根 `.acceptance/` 记录层。

- `report.md` 含逐点明细（四态、耗时、跳过/失败原因、用例明细表：
  `results[].duration` 之和 + 页面加载耗时（逐导航，`support/pageTiming`
  自动采集落 `page-timing-<点>.jsonl`，展示 Σ 与最慢 3 次导航）+
  失败/超时卡点（spec 文件:行 + 错误摘要））；`report.json` 同构机读
  （`points[]` + `verdict` + `skip_reason`）。
- 历史索引支持跨轮回归对比：

```bash
python3 -m src.acceptance history list            # 历轮摘要（套件/verdict/时间）
python3 -m src.acceptance history diff <run_a> <run_b>   # 两轮逐点状态迁移对比
```

`diff` 按时间序解析两轮，逐点比对状态迁移：较早轮 passed → 较新一轮非
passed 判**回归**，退出码 1（供 CI 阻断）；无迁移退出 0；run_id 未知退出 2。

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
  或核心服务崩溃时，继续轮询只会空耗整个窗口并留下无信息量的 0 点报告；
  restart 策略的瞬时崩溃宽限内自动恢复，不误判；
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
  跳过并记录（设置端点对未启用插件 404），已启用但写入失败则运行失败
  。默认打开图形验证码的 `skip_verification`（内置认证适配器由安装流程
  自动启用，不经过 `plugins_to_enable`）——否则登录错误口令用例会触发
  验证码墙阻塞后续浏览器用例；需要验收验证码流程本身时用
  `--param plugin_test_settings='{}'` 关闭。

回收按回执精确执行（`stack down -v` 仅本轮前缀 + 台账镜像删除），不做全局
prune。失败时 `keep_on_failure=true` 保留现场。

### 降级演练 op 的驱动语义

产品降级检测是**读写驱动**的（操作连接失败 → `mark_degraded` →
`s3.degraded`/`tdengine.degraded` 域事件 → 消息中心通知），无周期存活探测：
只停容器面板永不降级，通知用例会 90s 超时。故 `s3_degrade`/`tdengine_degrade`
停容器后必须由面板容器自己执行一次读/查询（预期连接失败），并以产品状态机
（`mode=degraded` / `degraded=True`）为成功判据——服务仍可达即显式失败
（不静默通过）。`s3_recover` 的健康探测走 `docker inspect` 的
`.State.Health`（顶层 `.Health` 键不存在，Go 模板直接报错）。

## 节点接线（nodeops）

- CPU 节点 = Mac 本地进程：独立 venv（缺失时自动创建）+ 仓库 `node/main.py`，
  CWD 为运行目录；GPU 节点 = 远程机容器：`docker run --gpus device=<idx>`
  （只挂指定卡）+ `host_data_root` 指向宿主侧数据根（容器化节点必配）。
- mTLS：节点凭 bootstrap token 自取 CA → CSR 注册 → 客户端证书（PKI 落
  `data/pki`）；重接线时删除陈旧 PKI 强制重新注册。
- `trusted_signing_keys` 由面板公钥描述符（`mldsa87:<id>:<base64>`）填充。
- 面板节点行随栈卷回收；本地进程/远程容器按台账与 pid/容器名精确回收。

## 浏览器 spec 契约

- 宿主域：`web_develop/tests/e2e/acceptance/`（auth/users/guard/nodes/plugins/
  degradation + `support/` 参数桥/TOTP/登录/鉴权 API 助手/Vuetify 助手
  + 基线配置）。
- 插件域：插件目录内 `tests/frontend_playwright/acceptance/`（testDir 锚定该子目录，
  不收集存量 live spec）。
- 一个浏览器点 = 一条用例：运行器按点生成覆盖配置（`baseURL`/`testDir`/
  `testMatch` 单 spec/`webServer: undefined`/报告输出/点级 `timeout`），
  以 `--list` 对账 `test_title` 后按完整标题精确 grep 执行该点；基线配置中的
  vite devServer 一律被中和。
- spec 禁止硬编码端口/凭据/地址/资源 UUID：一切经 `support/params.ts`
  读取 `ACCEPTANCE_PARAMS_FILE`（运行器注入）；运行期资源 UUID 经 API 回读
  （`page.request` + JWT 头，`support/api.ts`）或 `produce()` 参数流传递。
- 默认无头浏览器运行（`browser_headless` 默认 true）；需人工旁观或调试
  时用 `--param browser_headless=false`。

## 边界

- 宿主（`src/acceptance/`）只持有中性能力；插件域验收套件与 spec 位于插件目录，
  随插件归档（`test_placement: plugin_only` 语义）。
- 台账原则：框架创建的每个资源立即登记；回收按台账精确执行，
  禁止全局 prune/模糊匹配误删既有资源。
- 镜像 tag 派生自 `run_name`（`tenon-django:<run_name>` 等）：选用
  `run_name` 前确认该 tag 未被其他常驻栈引用——`image_build=missing`
  下同名 tag 会被判「已存在」直接复用；重建同名 tag 则会影响引用它的
  常驻栈。
- 注册表为单一宿主注册表：插件域参数（`cvat_*`/`training_*`/`asset_*`
  等）声明在宿主注册表，套件级运行期参数经 `param_declarations` 由套件
  自身声明（合并进克隆注册表，不污染宿主表）；宿主代码**不引用任何插件
  ID**——参数只作为中性数据存在，消费方是套件 YAML 的 `requires`/`produces`
  声明（插件域套件随插件目录提供）。已知代价：新增跨套件共享的插件域参数
  需改宿主注册表；单套件私有参数走 `param_declarations` 即可。
