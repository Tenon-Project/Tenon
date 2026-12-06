# 本地原生代码管理联调

此栈仅用于本机开发。Gitea、PostgreSQL、S3存储 使用 `tenon-code-local` 命名空间的新卷，不挂载既有部署卷。浏览器入口为 `http://localhost`；控制面 API 通过 `127.0.0.1:33000` 转发到隔离网络中的 Gitea，SSH通过同一回环Ingress的443转发到Gitea容器22，不直接发布原始数据服务端口。只允许回环 HTTP，不改变生产 HTTPS 约束。

## 启动

在仓库根目录准备独立的 Gitea、Panel 与 S3存储 root 凭据。脚本仅补缺失文件，拒绝覆盖；S3存储 root 不复用 Gitea 签名密钥或 runtime S3 凭据。

```sh
python3 plugins/scm-gitea/deploy/local/prepare.py
GITEA_LOCAL_SECRETS_DIR="$PWD/data/gitea-code-local/secrets" \
  docker compose -f plugins/scm-gitea/deploy/local/compose.yml up -d
```

Panel 使用独立 SQLite 数据库和 Redis DB 14。需先启动本机 Redis；DB 14 不能由其他环境共用。以下命令仅初始化 `data/gitea-code-local/panel.sqlite3`，不会改根目录的数据库。管理员随机密码仅写入权限为 `0600` 的 `data/gitea-code-local/session.json.local`，不打印密码。

```sh
PYTHONPATH="$PWD/plugins/scm-gitea/tests/e2e:$PWD" \
  DJANGO_SETTINGS_MODULE=gitea_local_panel_settings DEBUG=True \
  SKIP_READY_DB_ACCESS=1 TENON_WORKER_MODE=disabled \
  python3 plugins/scm-gitea/tests/e2e/seed_local_code_panel.py

PYTHONPATH="$PWD/plugins/scm-gitea/tests/e2e:$PWD" \
  DJANGO_SETTINGS_MODULE=gitea_local_panel_settings DEBUG=True \
  SKIP_READY_DB_ACCESS=1 TENON_WORKER_MODE=disabled \
  python3 -m daphne -b 0.0.0.0 -p 8002 gitea_local_asgi:application
```

Docker Desktop 通过宿主网关访问 Panel，因此监听绑定所有接口，但本地 ASGI 入口在 HTTP/SSE/WebSocket 分流前仅接受 socket 回环对端，不信任客户端 X-Forwarded-For。其他 HTTP 来源返回空体403，WebSocket在握手前关闭；本地局域网请求也不能访问此测试实例。必须使用上述本地 ASGI 入口，不能替换为生产入口。此约束仅用于该本机联调配置，不用于生产。

另开终端启动宿主现有前端 `cd web_develop && npm run dev -- --port 3001 --strictPort`。Nginx 将 API 请求直达本地隔离 Panel，不经过 Vite 的默认 API 目标。

首次登录后，通过正式插件管理流程审批清单所需权限并启用 `scm-gitea`，保持沙箱开启。插件配置：

| 设置 | 本地值 |
| --- | --- |
| `api_base_url` | `http://127.0.0.1:33000/api/v1` |
| `public_url` / `panel_public_url` | `http://localhost` |
| `public_url_style` | `base_path` |
| `public_base_path` | `/gitea` |
| `ssh_domain` / `ssh_port` | `localhost` / `443` |
| `oauth_callback_url` | `http://localhost/api/plugins/scm-gitea/oauth/callback` |

管理员通过 `POST /api/plugins/scm-gitea/sso/rotate-secret`、请求体 `{"confirm":"ROTATE"}` 初始化签名 Secret。该接口不返回密钥明文。菜单入口签发 60 秒单次票据，以表单 POST 交换 HttpOnly assertion，再由 Nginx 内部认证子请求注入 Gitea 身份头。

## 验证范围

本地栈复用正式 Gitea 启动、S3存储 最小权限初始化与 Panel SSO。Gitea Actions 保持关闭。仓库与提交必须通过真实 Gitea 创建，不注入浏览器状态。

本机SSH 443转发源码已加入Ingress；启动脚本核对Nginx stream静态或动态模块，缺失时拒绝启动。尚未执行本次容器配置、真实SSH/Host Key或克隆验收，且不能当作生产HTTPS/SSH/mTLS公共443多协议分流的证明。若本机443已被其他服务占用，应先确认使用哪个环境，不得停止无关服务或改用随机公网端口。

`ssh_known_hosts`必须配置这套隔离Gitea的真实公钥，不能关闭Host Key校验或使用伪造公钥。Training Core的本机受管来源出口仅接受已登记托管仓库、SSH、localhost/127.0.0.1及443；普通外部仓库仍用拒绝私网的code_sources。新增出口须按正式插件权限/清单审批，不能用关闭沙箱替代。

集中验证时，先检查实际镜像的模块和配置，再启动入口并验证真实SSH公钥与受权仓库的固定提交克隆：

```sh
GITEA_LOCAL_SECRETS_DIR="$PWD/data/gitea-code-local/secrets" \
  docker compose -f plugins/scm-gitea/deploy/local/compose.yml run --rm ingress nginx -t
```

脚本保留这些检查参数；不应将仅文本配置检查算作SSH已经可用。Host归档端口对明确批准的本机来源优先固定IPv4回环地址，仍以原域名及端口核对Host Key；不依赖浏览器的IPv6到IPv4连接回退。

此栈尚不提供备份恢复、存储核算 sidecar、自动 Provider bootstrap 或成员同步调度。不要把原生界面可用当作这些能力已验收。项目命名空间本身不授予仓库权限；项目仓库绑定、成员授权和训练归档仍需通过现有 Provider 控制面完成。

## 停止

停止本地 Panel、前端进程后执行：

```sh
GITEA_LOCAL_SECRETS_DIR="$PWD/data/gitea-code-local/secrets" \
  docker compose -f plugins/scm-gitea/deploy/local/compose.yml stop
```

停止不删除卷、仓库或凭据。不要执行 `down -v` 或覆盖凭据文件；原生验收仓库保留供接续验证。
