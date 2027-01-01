<p align="center">
  <img src="docs/assets/logo.svg" alt="Tenon" width="88" height="88" />
</p>

<h1 align="center">Tenon</h1>

<p align="center">
  开源跨平台服务器集群管理系统 —— 统一纳管节点、容器、批量编排、监控告警与 AI 运维协作。
</p>

<p align="center">
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-GPLv3-2563EB?style=flat-square" alt="GPLv3" height="20" /></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/Python-3.11%2B-3776AB?style=flat-square" alt="Python 3.11+" height="20" /></a>
  <a href="https://vuejs.org/"><img src="https://img.shields.io/badge/Vue-3%20%2B%20TS-42B883?style=flat-square" alt="Vue 3 + TS" height="20" /></a>
  <a href="#环境要求"><img src="https://img.shields.io/badge/Arch-x86__64%20%7C%20ARM64%20%7C%20LoongArch64-475569?style=flat-square" alt="Multi-Arch" height="20" /></a>
</p>

---

**Tenon（榫枢）** 是一套面向多节点与异构环境的服务器集群控制面板，支持 Linux 与 Windows，覆盖 x86_64、ARM64 及 LoongArch64 架构（同时提供面向树莓派等单板机的 Lite 精简部署）。

> 基于 [ServerManager](https://github.com/infinite-superstring/ServerManager) 发展而来，持续独立演进。

## 仓库矩阵

| 模块 | 仓库 | 说明 |
|---|---|---|
| **控制面板（本仓库）** | [Tenon-Project/Tenon](https://github.com/Tenon-Project/Tenon) | Django 5.2 + Channels 后端、协议契约、插件宿主与部署编排 |
| **Web 控制台** | [Tenon-Project/Tenon-UI](https://github.com/Tenon-Project/Tenon-UI) | Vue 3 + Vuetify 3 + TypeScript 前端 SPA（`web_develop/`） |
| **节点探针** | [Tenon-Project/Tenon-Node](https://github.com/Tenon-Project/Tenon-Node) | 轻量级跨平台节点代理与 CLI（`node/`） |
| **验证码插件组** | [Tenon-Project/Tenon-Captcha](https://github.com/Tenon-Project/Tenon-Captcha) | 图形验证码、Turnstile、hCaptcha、reCAPTCHA、腾讯防水墙 |
| **OAuth2 插件组** | [Tenon-Project/Tenon-OAuth2](https://github.com/Tenon-Project/Tenon-OAuth2) | GitHub / Google / Microsoft 第三方登录适配器 |
| **消息通知插件组** | [Tenon-Project/Tenon-Message](https://github.com/Tenon-Project/Tenon-Message) | SMTP、飞书、企业微信、阿里云短信通知渠道 |
| **训练任务插件组** | [Tenon-Project/Tenon-Training](https://github.com/Tenon-Project/Tenon-Training) | 训练调度、工作区运行时、CVAT 标注集成与多运行器 |
| **UPS 电源插件组** | [Tenon-Project/Tenon-UPS](https://github.com/Tenon-Project/Tenon-UPS) | NUT 多架构运行时、UPS 状态监控与品牌协议驱动 |

## 核心能力

- **单节点全周期运维**：实时状态与时序遥测（CPU / 内存 / 磁盘 IO / 网络 / GPU 加速器）、Web SSH/CMD 终端、进程与文件管理、远程桌面（Guacamole）、Docker 容器与镜像管理、告警规则与事件追踪。
- **集群编排与治理**：节点编组、并发批量命令执行、定时集群任务、基于 S3 预签名 URL 的高速文件分发、Playbook 编排、配置漂移检测、分批维护窗口。
- **AI Agent 与开放协议**：内置支持工具审批与用量审计的运维 AI Agent，原生提供 MCP（Model Context Protocol）开放接口供外部 Agent 安全调用。
- **安全与权限**：JWT 认证、细粒度 RBAC 权限树、TOTP 双因素认证、关键 WebSocket 指令双向 HMAC-SHA256 防重放签名、完整审计日志。
- **可扩展插件体系**：沙箱化插件运行时、动态路由与 WebSocket 扩展、节点侧签名 bundle 分发；内置站点监控、设备巡检、值班记录、Gitea 集成等业务模块。
- **弱依赖高可用降级**：TDengine 或 S3 不可用时自动降级写入主库 / 本地存储，服务恢复后后台任务自动按原时间戳回迁数据。

## 环境要求

| 项目 | 最低要求 | 建议配置 |
|---|---|---|
| CPU 架构 | x86_64 / ARM64 / LoongArch64，双核 1.5GHz+ | 4 核及以上 |
| 内存 | 2 GB | 4 GB 及以上 |
| 操作系统 | Linux / Windows（节点与控制面均支持） | Debian / Ubuntu / CentOS / Rocky |
| 磁盘空间 | 4 GB | 40 GB 及以上 |
| 核心依赖 | Python 3.11+、Redis、SQLite/PostgreSQL | 生产推荐 PostgreSQL + Redis + TDengine + RustFS(S3) |

## 快速开始

### 方式一：Docker Compose（推荐）

```bash
git clone --recursive https://github.com/Tenon-Project/Tenon.git
cd Tenon
cp .env.example .env

# x86_64 / arm64 全量部署（arm64 见 docker-compose.yml 顶部环境变量说明）
docker compose -f docker-compose.yml up -d

# LoongArch64 平台
docker compose -f docker-compose.loongarch.yml up -d

# 低配 / 单板机精简部署（树莓派、Orange Pi 等，不含 TDengine / RustFS / Gitea）
cp .env.lite.example .env.lite
docker compose --env-file .env.lite -f docker-compose.lite.yml up -d --build
```

启动后访问 Web 界面，首次运行会自动引导进入 `/install` 安装向导；也可直接通过无头 CLI 初始化（见下方）。

> 若宿主无法只读挂载 `/etc/localtime`，请在 `.env` 中设置 `TENON_TIME_ZONE=Asia/Shanghai`。精简部署登录依赖 WebCrypto，需经 HTTPS 访问，详见 [docs/lite-deployment.md](docs/lite-deployment.md)。

### 方式二：本地源码开发

```bash
# 1. 拉取主仓及全部子模块
git clone --recursive https://github.com/Tenon-Project/Tenon.git
cd Tenon

# 2. 准备 Python 环境
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt

# 3. 检查外部依赖并初始化
python3 manage.py check_environment
python3 manage.py migrate

# 首次安装：交互式或 JSON 配置文件二选一（也可启动后走 /install 网页向导）
python3 manage.py install
# 或：
python3 manage.py install --export-example install.json
python3 manage.py install --config install.json
```

启动开发服务（分别在不同终端运行）：

```bash
# 后端控制面（启动前会自动执行环境检查、迁移与系统状态同步）
python3 manage.py runserver 0.0.0.0:8000

# 独立任务 Worker 与定时调度器（生产及完整本地联调需要）
python3 manage.py run_worker
python3 manage.py run_scheduler

# 前端开发服务器
cd web_develop && npm install && npm run dev
```

使用 Docker 启动开发环境时：

```bash
docker compose -f docker-compose.dev.yml up -d --build
docker compose -f docker-compose.dev.yml exec django_app python manage.py install --config install.json
# 修改 Python 源码后 django_app 会自动重载；改到后台任务时重启对应容器即可：
docker compose -f docker-compose.dev.yml restart worker scheduler
```

> `docker-compose.dev.yml` 默认不拉起 `training-workspace` 的独立数据面组件（Agent / Gateway / Gitea），需要联调该链路时请参考 `src/plugins/training/training-workspace/tests/e2e/README.md`。

## 常用运维与校验命令

```bash
# 重置管理员密码
python3 manage.py resetAdmin

# 手动同步权限码、内置认证适配器与默认配置
python3 manage.py admin permissions sync

# 启动前外部环境检查（可用 SKIP_ENVIRONMENT_CHECK=1 跳过）
python3 manage.py check_environment

# 手动将主库降级遥测数据回迁到 TDengine
python3 manage.py migrate_fallback_to_tdengine --dry-run
python3 manage.py migrate_fallback_to_tdengine

# 常用开发自检
DJANGO_SETTINGS_MODULE=Tenon.settings DEBUG=True SKIP_READY_DB_ACCESS=1 python3 manage.py check
python3 scripts/check_action_registry_parity.py --node-repo ./node --contract src/protocol-contract/actions.json --json
python3 scripts/check_plugin_sandbox.py
```

## 目录结构

```text
Tenon/                  # Django 项目入口与核心配置（settings、urls、asgi、routing、consumers）
src/
  apps/                 # 业务与基础 Django 应用（core、node_manager、group、agent、mcp、plugin 等）
  middleware/           # JWT 认证、权限拦截、API 调用统计中间件
  util/                 # 日志、密钥与签名工具、命令安全校验
  plugin_sdk/           # 插件后端 SDK
  protocol-contract/    # Panel 与 Node 共享的 WebSocket 协议契约（actions.json + schema）
  plugins/              # 内置插件目录（含 5 个独立插件组子模块与平铺内置插件）
  tests/                # 跨模块安全、集成测试与公共夹具
plugins/                # 运行时外置插件安装目录（gitignore，用户上传 / Git 安装）
web_develop/            # 前端 SPA 子模块（Tenon-UI）
node/                   # 节点客户端子模块（Tenon-Node）
deploy/                 # Nginx、Lite 精简部署与远程桌面网关配置
scripts/                # 架构守卫、沙箱扫描、协议一致性与发布检查脚本
docs/                   # 开发规范、插件手册、部署与设计文档
```

## 相关文档

- 开发指南：[docs/DEVELOPMENT_GUIDE.md](docs/DEVELOPMENT_GUIDE.md)
- 插件开发手册：[docs/PLUGIN_DEVELOPMENT_GUIDE.md](docs/PLUGIN_DEVELOPMENT_GUIDE.md)
- 精简部署指南：[docs/lite-deployment.md](docs/lite-deployment.md)
- MCP 开放接口：[docs/mcp-open-api.md](docs/mcp-open-api.md)
- 设计规范：[docs/DESIGN.md](docs/DESIGN.md)

## 技术栈

| 层级 | 主要技术 |
|---|---|
| 后端 | Django 5.2 · DRF · Channels (WebSocket) · Daphne (ASGI) · Loguru |
| 数据库 | SQLite（开发）· PostgreSQL（生产）· OceanBase MySQL 模式 |
| 时序 / 缓存 / 存储 | TDengine（支持降级主库回迁）· Redis · S3 / RustFS（支持本地降级） |
| 异步与调度 | 独立 Worker 队列 · APScheduler（分布式锁） |
| 前端 | Vue 3 · TypeScript · Vuetify 3 · Pinia · ECharts · xterm.js · Monaco Editor |
| 节点端 | Python · aiohttp · Paramiko · 独立隔离插件 Worker |

## 许可证

本仓库采用 **GNU General Public License v3.0 (GPLv3)** 开源协议，详见 [LICENSE](./LICENSE)。

上游项目版权归 Infinite Superstring（ServerManager）所有。
