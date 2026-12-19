# T00 交付：pip 受管入口清单与测试基线

pip 中央代理任务单（`docs/pip-proxy-development-plan.md`）T00 轮交付物。只读调查，未改任何业务代码。执行日期 2026-12-20。

## 受管入口表

列说明：发起者 → 触发链路；目标环境 → pip 实际执行的目标；凭证交付 → 该链路向执行端传递的凭据；当前源 → pip 取包源现状；联网 → 是否需要网络；改造编号 → 任务单编号；测试 → 验证命令索引。

### Panel 侧（容器内 django / worker / scheduler 三进程，flock 互斥）

| # | 文件和函数 | 发起者 | 目标环境 | 凭证交付 | 当前源 | 联网 | 改造编号 | 测试 |
|---|---|---|---|---|---|---|---|---|
| P1 | `src/apps/plugin/core/venv_manager.py` — `create_venv`（:140-152，含 `pip install --upgrade pip`）、`_install_requirements`（:213-216，`pip install -r ... --no-cache-dir`）、`install_package`/`uninstall_package`（:248-302） | 插件启用/加载：`PluginEnableAPIView` → `plugin_api.enable_plugin` → `manager.load_plugin` → `loader._setup_plugin_venv`；三进程均可触发（worker 启动加载已启用插件） | Panel 容器插件 venv（linux，容器架构） | 无（继承容器 env） | 容器 env `PIP_INDEX_URL`（compose 默认 pypi.org；lite 默认清华）；requirements 禁止自带 index/`--trusted-host`/VCS/路径（:19-31） | 是 | T13 | B1、B3 |
| P2 | `src/apps/plugin/core/packages_capability.py` — `PackagesBuildWheelhouseHandler`（:235-242，`pip download --only-binary=:all: --no-cache-dir -r ... -d ...`；:244-269 `PLUGIN_PIP_FIND_LINKS` 目录优先、未命中回源） | SDK `ctx.packages.build_wheelhouse`（需 `package.install` 权限）；training-core wheelhouse 构建经此（`wheelhouse.py:399,444-470`，envpreset 保存时 worker 任务触发） | 可跨架构（`--platform`/`--python-version` marker 注入 :107-136,254-304） | 无 | 容器 env `PIP_INDEX_URL`/`PIP_EXTRA_INDEX_URL` + 可选 `PLUGIN_PIP_FIND_LINKS` | 是 | T13（宿主封装）、T14（SDK 适配） | B1、B5 |
| P3 | 根 `Dockerfile:35-37`、`Dockerfile.arm64:49-51`、`Dockerfile.loongarch:39-48` — 构建期 `pip install -r requirements.txt` | 镜像构建（CI / 部署） | Panel 容器镜像 | 无 | 硬编码清华 index + pypi.org extra-index（构建参数级） | 构建期 | T17 仅核对（不强制切缓存） | 无 |

### 节点侧

| # | 文件和函数 | 发起者 | 目标环境 | 凭证交付 | 当前源 | 联网 | 改造编号 | 测试 |
|---|---|---|---|---|---|---|---|---|
| N1 | `node/scripts/install.sh` — `create_venv`（:273-274，**无条件先 `pip install --upgrade pip --index-url`**）；`install_deps`（:282-294，wheelhouse 分支 `--no-index --find-links` / 在线分支 `--index-url`）；`pip_install_with_retry`（:98-111，3 次递增重试） | Panel `platform_linux.py:146-150` SSH 下发（`--pip-index-url` 显式透传 Panel 进程 `PIP_INDEX_URL`，:148） | 目标主机系统 Python venv（root 身份） | bootstrap_token 仅写 config.toml（:459-475），不进 pip 命令行 | 参数 > env > 内置清华默认（:25,186） | wheelhouse 缺失时是；**已知问题：纯离线 wheelhouse 模式也先联网升级 pip**（升级在 :273，wheelhouse 判断在 :282 之后） | T15 | B1、B6 |
| N2 | `node/scripts/upgrade.sh` — `:240-256` 依赖更新双分支（wheelhouse 离线 / `--index-url` 在线），失败回滚安装目录（:246-258） | Panel `agent_upgrade.py:45-63` → gRPC `lifecycle.py:232-291` detached 执行（root；URL 过 `validate_trusted_download_url`） | 节点已有 venv | 无（升级 URL 预签名 + sha256） | 同 N1 解析顺序（:23,148） | 同 N1 | T15 | B6 |
| N3 | `node/scripts/install.ps1` — Windows 二进制安装，**全文无 pip、无 Python 依赖** | Panel Windows 安装流程 | Windows 服务（`main.exe`） | bootstrap_token 写 config.toml | 不适用 | 否 | T15 仅核对（不新增 Python） | B6（现状已核） |
| N4 | `src/apps/node_manager/repair_policy.py:40-41` — SSH 修复通道白名单命令 `pip3 install --force-reinstall --no-deps tenon-node`（`plugin_service.py:172` 展示） | 节点修复服务 | 节点宿主/venv | 无 | 节点默认（无 index 参数 → 主机 pip 配置） | 是 | T15 顺带评估（受管化范围裁决） | B6 |
| N5 | `src/plugins/training/training-runner-venv/node/handler.py:871-925` — `pip install --only-binary :all: --find-links <dir> --no-index -r`（超时 1800s，env 空字典，Runtime Port 受限进程）；:225-226 拒绝直连网络安装 | 训练任务 prepare（节点插件 handler） | 节点任务 venv | 无（wheelhouse 预签名 URL + sha256，经 Runtime Port download） | 无（`--no-index` 离线） | 否 | T14（**保持离线安装不动**，构建侧 P2 走缓存受益） | B1、B5 |

### 训练 Panel 侧与构建期

| # | 文件和函数 | 发起者 | 目标环境 | 凭证交付 | 当前源 | 联网 | 改造编号 | 测试 |
|---|---|---|---|---|---|---|---|---|
| T1 | `src/plugins/training/training-core/backend/services/wheelhouse.py:457-465` — 经宿主 P2 构建 wheelhouse，tar.gz 存对象存储（:471-528），预签名 URL 下发 | envpreset 版本保存触发 worker 任务 `training_core.build_wheelhouse` | 按声明架构（跨架构 marker 引导） | 无 | 同 P2 | 是（构建期） | T14 | B5 |
| T2 | `src/plugins/training/training-workspace/python/workspace_runtime_gateway/Dockerfile:10`、`workspace_runtime_agent/Dockerfile:29` — 构建期 `pip install -r requirements.txt` | workspace 运行时镜像构建 | 运行时容器镜像 | 无 | 基镜像默认（无 index 参数） | 构建期 | T17 仅核对 | 无 |

### 非生产入口（记录备查，不纳入改造）

| # | 位置 | 性质 |
|---|---|---|
| D1 | `src/acceptance/stack.py:297-304,946-970` | 验收栈注入 `PIP_INDEX_URL` + prewarm `docker exec pip install`（开发设施；T19 真实验收可复用） |
| D2 | `node/Dockerfile.x86:18-19`、`Dockerfile.loongarch:41-43`、`Dockerfile.test:9-10` | 节点镜像构建期 pip |
| D3 | `node/utils/dockerManager.py:96,393`、`node/node_agent/services/docker.py:931,1347` | 仅错误提示文案（"请执行 pip install docker"），非执行点 |
| D4 | `training-core/backend/services/tracking.py:2223`、`timeline.py:70` | 用户可见文案/日志归因关键词，非执行点 |

## 特别核对项结论（任务单点名）

- **Linux 自升级 pip 顺序**：确认缺陷。`install.sh` 的 pip 自升级（:273-274）发生在 wheelhouse 分支判断（:282）之前且无条件联网；纯离线 wheelhouse 安装也会先走在线 `--index-url` 升级 pip。T15 须处理（离线模式不联网升级，必须升级时用已验包）。
- **Windows 现有二进制安装不应强加 Python**：确认现状合规。`install.ps1` 无 pip/无 Python 依赖，T15 只做核对不新增。

## 基线记录

- 主仓 HEAD：`f8397f09`（工作区含其它会话在途改动约 22 文件 + 子模块 training/web_develop dirty，均与本任务无关，保留不动）
- 子模块 HEAD：gateway `81809a88` / node `751ea903` / training `833732f8` / web_develop `de4a2773` / captcha `46f4bf48` / message `b2eec197` / oauth2 `f419540e` / ups `012558b9`
- B1：`.venv/bin/python -m pytest src/apps/plugin/tests/ports/test_packages_build_wheelhouse.py src/apps/node_manager/tests/test_node_installer_scripts.py` → **38 passed, 0 failed**（2.03s，Python 3.13.12 / pytest 9.1.1 / Django 5.2.18）
- 未运行：B2–B7（属后续编号交付时执行）

## 未验证项与下一轮

- 真实 pip 对 Simple API 的授权/重定向/续期行为 → T01 协议样本与 T04 认证适配。
- 下一项编号：**T01（固定协议样本与跨语言测试向量）**，依赖本入口表已冻结。
