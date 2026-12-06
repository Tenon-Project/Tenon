# 最小部署（lite）

面向树莓派、Orange Pi 等 ARM64 单板及各类低配服务器的 Panel 部署方式。
适用于 1GB 内存级别、不承载 Gitea / Workspace Runtime / 远程桌面 / 时序库的
轻量场景。默认按 ARM64 单板配置构建；x86 低配主机可覆盖构建文件。

## 与全量编排的差异

| 项 | 全量编排（docker-compose.yml / loongarch） | lite 精简编排 |
|---|---|---|
| 服务 | 24 个（含 Gitea、TDengine、guacd、Workspace 网关等） | 6 个（postgres、redis、django_app、nginx、worker、scheduler） |
| 数据库 | PostgreSQL | PostgreSQL（限制连接数与共享缓冲） |
| 时序库 | TDengine | 不部署；`/healthz` 中 `tdengine.required=false` |
| 对象存储 | S3 存储（RustFS 容器） | 不部署；文件分发、镜像仓库相关功能不可用 |
| 前端 | 容器内 `vite build` | 构建机预先生成后挂载 |
| TLS | 由 deploy/nginx/entrypoint.sh 生成 | 由 deploy/lite/nginx-entrypoint.sh 生成，缺失时自签 |

## 资源实测

Orange Pi Zero 3（4 × Cortex-A53，981MiB 内存，58G eMMC）：

| 容器 | 常驻内存 |
|---|---|
| django_app | 约 148 MiB |
| worker | 约 131 MiB |
| scheduler | 约 131 MiB |
| postgres | 约 47 MiB |
| nginx | 约 11 MiB |
| redis | 约 5 MiB |
| 合计 | 约 473 MiB |

首次启动（迁移 + 插件 manifest 同步 + 系统状态同步）约需 2 分钟；
重启后再次就绪约 110 秒。

## 部署步骤

1. 准备 `.env.lite`，密钥必须显式生成，不能沿用示例值（启动会直接拒绝
   `change-me-` 开头或缺失的密钥）：

```bash
cd /path/to/Tenon
cp .env.lite.example .env.lite
python3 -c "import secrets; print(secrets.token_urlsafe(48))"   # DJANGO_SECRET_KEY
python3 -c "import secrets; print(secrets.token_urlsafe(48))"   # JWT_SECRET_KEY
python3 -c "import secrets; print(secrets.token_urlsafe(24))"   # POSTGRES_PASSWORD
chmod 600 .env.lite
```

`POSTGRES_PASSWORD` 会被拼进 `DATABASE_URL`，含 `@ : / # ?` 会使连接串
解析失败；`secrets.token_urlsafe()` 生成的值安全。

2. 在构建机预先生成前端产物（单板内存不足以执行 `vite build`）：

```bash
cd web_develop && npm ci && npm run build
rsync -az --delete dist/ <board>:/home/<user>/tenon-static/
```

确认 `.env.lite` 的 `STATIC_DIRECTORY` 指向该目录（目录内应有
`index.html` 与 `assets/`）。该变量是必填项，缺失会在 `up -d` 阶段报错。

若该目录为空或挂错，nginx 仍会 healthy（`nginx -t` 只校验配置语法），但
访问 `https://<host>/` 返回 **403** 而 `/api/` 正常。出现「API 通、页面 403」
时先检查这个目录。

`ALLOWED_HOSTS` 只需填额外对外主机名/IP；回环地址与编排内服务名已由
编排自动追加，探针固定使用 `127.0.0.1`。

3. 在单板上拉起服务：

```bash
docker compose --env-file .env.lite -f docker-compose.lite.yml up -d --build
```

`setup.sh` 在检测到 `aarch64`/`arm64` 时会走这条路（要求 Docker 与
compose 插件已由发行版提供）。

4. 首次安装通过 Web 向导（浏览器访问 `https://<主机>/install`）完成：设置管理员账户与站点参数。无法使用浏览器的环境可在容器内执行无头安装：

```bash
docker compose --env-file .env.lite -f docker-compose.lite.yml exec django_app python manage.py install --config install.json
```

首次启动需串行完成迁移、插件清单同步与系统状态同步（不再自动创建管理员），
探针 `start_period` 为 90s、最多重试 20 次（约 6 分钟预算）。

注意 `worker` 与 `scheduler` 依赖 `django_app` 的 `service_healthy`：若
`django_app` 被判 unhealthy，这两个容器**根本不会被创建**，`docker ps` 里
看不到它们，容易被误判成编排漏配了服务。此时先看
`docker compose ... ps` 里 `django_app` 的状态与日志。

## 必须通过 HTTPS 访问

登录密码使用 WebCrypto 做 RSA-OAEP 加密，而浏览器只在安全上下文
（HTTPS 或 `localhost`）暴露 `crypto.subtle`。通过 `http://<内网IP>` 访问时
该 API 不存在，前端无法完成登录。

因此 nginx 首次启动会在 `Tenon_lite_tls` 卷内生成自签证书，并把
80 端口整体重定向到 443（跳转目标固定为 `TLS_HOSTNAME`，不跟随客户端
Host）。浏览器需要接受一次自签证书警告。

**证书处理原则：卷里只要存在任何材料，脚本就完全不写、不删、不移动。**

这不是保守，而是把「不可能出错」做成唯一保证。早期版本尝试过按
`issuer==subject`、`subject.stamp` 配置比对、证书指纹绑定来判断「这张证书是
不是脚本签的」，每一版都被真实场景证伪：企业 CA、私有 CA 根证书、运维自签、
口令保护私钥、分批投放的半套材料、fail-closed 回退、并发启动，总能在某种
组合下误删或覆盖运维材料。证书删除不可恢复，因此**放弃一切自动重签**：

| 卷内状态 | 脚本行为 |
|---|---|
| 空卷 | 生成自签证书（`TLS_SELF_SIGNED=true` 时），证书与私钥成对原子落盘 |
| 有任何材料（含只有一半、含损坏） | 原样使用，只输出提示，不写不删不移 |
| 空卷 + `TLS_SELF_SIGNED=false` | fail-closed 退出，不生成任何文件 |

因此**改 `TLS_HOSTNAME` / `TLS_IP` 不会重签已有证书**。需要让
自签证书跟随新地址时，删掉卷内那两个文件让脚本重新签发。

卷名前缀取自**项目目录名**（不是仓库名），不能写死。用下面的方式取真实卷名，
避免 `docker run -v <不存在的卷>` 自动建出一个空卷、让删除命令"成功但无效"：

```bash
cd /path/to/Tenon    # 与执行 compose 时相同的目录
TLS_VOLUME=$(docker compose --env-file .env.lite -f docker-compose.lite.yml config --format json \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["volumes"]["Tenon_lite_tls"]["name"])')

docker compose --env-file .env.lite -f docker-compose.lite.yml stop nginx
docker run --rm -v "$TLS_VOLUME":/tls alpine \
  sh -c 'rm -f /tls/fullchain.pem /tls/privkey.pem'
docker compose --env-file .env.lite -f docker-compose.lite.yml start nginx
```

删除后启动，`nginx startup: generating self-signed certificate for ...` 表示新
证书已按当前配置签发。

生产环境应挂载真实证书到该卷（`fullchain.pem` + `privkey.pem`），并把
`TLS_SELF_SIGNED` 设为 `false`。注意顺序：**先把证书放进卷，再把开关
改成 false**，否则空卷 + 禁止自签会让 nginx fail-closed 并以失败状态重启。
nginx 只接受 **PEM** 格式证书。

```bash
docker run --rm \
  -v tenon_Tenon_lite_tls:/tls \
  -v "$PWD/certs:/src:ro" alpine \
  sh -c 'cp /src/fullchain.pem /src/privkey.pem /tls/ && chmod 600 /tls/privkey.pem'
```

若私钥带口令（`Proc-Type: 4,ENCRYPTED`），脚本会保留它（不会删除或替换），
但 nginx 需要额外配置 `ssl_password_file` 才能加载；本编排未提供该配置，请
改用无口令私钥或自行扩展 `deploy/lite/` 的模板。

## 主机侧必需调整：Docker MTU

部分单板所在链路 MTU 小于 1500（家宽 PPPoE、部分无线中继）。此时宿主机
直连正常，但容器 NAT 后大包被丢弃，表现为 **TLS 握手超时、pip 安装卡死、
镜像层反复重试**，极易被误判为网络不通。

先测链路实际 MTU：

```bash
ping -M do -s 1472 223.5.5.5   # 失败则链路小于 1500
ping -M do -s 1400 223.5.5.5   # 成功说明至少 1400
```

在 `/etc/docker/daemon.json` 中固化（而非只改 `docker0`，否则新建网络仍取默认值）：

```json
{
  "mtu": 1450,
  "registry-mirrors": ["https://docker.m.daocloud.io"],
  "log-driver": "json-file",
  "log-opts": { "max-size": "10m", "max-file": "3" }
}
```

```bash
sudo systemctl restart docker
```

实测同一镜像内下载同一个小文件：MTU=1500 时 70 秒，MTU=1450 时 10.8 秒。

## 已知取舍

- 不部署 TDengine：节点遥测不写历史库，`/healthz` 会报告
  `tdengine.ok=false`，但因其 `required=false`，不影响就绪。该检查有 2s
  独立预算，指向外部实例且对方无响应时不会拖垮容器探针。
  需要遥测历史时把 `TDENGINE_URL` 指向外部实例即可。
- 不部署 S3 存储（RustFS 容器）：文件分发、容器镜像仓库临时凭证等能力不可用。
- 不部署 Gitea / Workspace Runtime：代码托管与在线 IDE 相关插件保持禁用。
- 前端产物不随镜像构建：镜像不含 `web_develop`，必须挂载 `dist`。
- **Redis 不持久化**（`--save "" --appendonly no`）：重启会清空 worker 队列、
  死信队列与登录设备会话。内存上限 160MB，策略为 `noeviction`。
  选择 `noeviction` 的原因：`jwt_blacklist_*`（access token 撤销 2 小时、
  refresh token 撤销 7 天）与 worker
  队列（TTL=7 天）本身都带 TTL，因此 `allkeys-lru` 与 `volatile-lru` 都会在
  内存压力下淘汰它们——前者让已登出的 token 重新有效，后者静默丢任务。
  用 `noeviction` 换成**显式失败**。

  必须了解的代价：内存写满时**整个面板不可用**，不是局部降级。实测表现：
  已认证请求 503（`touch_login_device` 的缓存写入失败）、登录 500
  （`get_permissions` 的缓存写入失败）、登出 503 且 access token 在其剩余
  有效期内仍可用、`/healthz` 报 `cache_unavailable` 导致容器被判 unhealthy、
  组播推送中断。填充键带 7 天 TTL（worker 队列）时该状态会持续较久：
  `noeviction` 只拒绝新分配，已有键仍会按各自 TTL 过期，写入停止后内存
  回落即恢复，但 7 天 TTL 意味着回落很慢。

  因此本编排需要监控 Redis 内存（`INFO memory` 的 `used_memory` 与
  `maxmemory`），在接近上限前扩容或清理。需要队列可靠且可承受内存压力时
  不应使用本编排，改用带持久化的独立 Redis 实例。
- Daphne 的 8000 端口默认只绑 `127.0.0.1`：对外唯一入口是 nginx 的 80→443，
  避免绕过 TLS 与安全上下文要求。直连调试需显式设置
  `PANEL_BIND_ADDRESS`。
- `/healthz` 是公开端点，只返回分类码（如 `database_unavailable`），不回显
  内网地址、账号名或认证失败原文。
- `nginx:latest` 的 `resolve` 参数要求开源版 ≥ 1.27.3；官方 `nginx:latest`
  与 `nginx:stable` 满足该要求。生产建议在 `NGINX_IMAGE` 钉住具体 tag
  以避免上游语义漂移，且该镜像必须含 `openssl`（见下一条）。
- **不要换用 alpine 变体**：它不含 `openssl`。此时已有证书会被原样保留
  （entrypoint 无法判定类型时不做任何删除），但**无法自动签发**自签证书；
  若卷为空会明确报 `openssl is absent from this image` 并退出。1GB 单板若
  为省内存改用它，必须自备证书。

## 验证清单

```bash
# 就绪与降级项
curl -k https://<host>/healthz

# 登录（需要 RSA-OAEP 加密，建议直接用浏览器）
# 浏览器打开 https://<host>/，使用日志中的初始管理员账户登录

# 未认证访问必须被拒绝
curl -k -o /dev/null -w '%{http_code}\n' https://<host>/api/users/   # 403

# Django 重启后 nginx 应自动恢复（不得返回 502）
docker compose --env-file .env.lite -f docker-compose.lite.yml restart django_app
```
