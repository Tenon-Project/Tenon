# Gitea 容器配置

Gitea 只通过 Compose 的隔离控制/存储网络提供 `:3000` 和官方容器内的 OpenSSH 服务，原始端口不得直接发布到公网。`START_SSH_SERVER=false` 是有意配置：官方镜像的 s6 已启动 OpenSSH，再启用 Gitea 内置 SSH 会争用容器 `:22`。Nginx 的 stream 模块在公共 `:443` 上按协议分流：非 TLS 的 SSH 转发到隔离网络内的 `gitea:22`，Runtime Control mTLS 按专用 SNI 转发到 Gateway，普通 HTTPS 交给 Panel。不得再发布 2222、8443 或其他随机公网端口。

首次启动前生成本地 Secret 文件：

```bash
sh plugins/scm-gitea/scripts/generate_gitea_secrets.sh ./data/secrets/gitea
```

升级到新增的 Gitea 操作身份时，已有生产 Secret 目录必须使用明确的缺失文件补齐模式，
不会改写现有数据库、JWT 或 RustFS runtime 凭据：

```bash
sh plugins/scm-gitea/scripts/generate_gitea_secrets.sh --add-missing ./data/secrets/gitea
```

生产环境应由 Secret 管理系统写入同名的单行文件，并通过 `GITEA_SECRETS_DIR` 指向该目录。不要把 `data/secrets/gitea` 加入版本控制。

`entrypoint.sh` 每次启动都会从 Secret 文件原子生成 `/data/gitea/conf/app.ini`。非敏感外部地址通过以下环境变量配置：

RustFS access key/secret 不写入持久化 `app.ini`；Gitea 1.26.4 的 S3 兼容存储配置使用 `minio-go/v7` 的 `EnvMinio` 凭据提供器，因此入口脚本仅在 Gitea 进程环境中导出它实际读取的 `MINIO_ACCESS_KEY` 与 `MINIO_SECRET_KEY`。数据库驱动没有对应的文件型密码配置，因此数据库密码仍保存在权限为 `0600` 的 Gitea 私有配置卷中。

`SECRET_KEY` 与 `INTERNAL_TOKEN` 使用 `*_URI` 文件提供器（Gitea 1.26.4 的
secret provider 覆盖 SECURITY 层）。oauth2 与 LFS 的 JWT 密钥则相反：该版本的
secret provider 不覆盖这两项，`*_URI` 不被视为“已设置”，Gitea 会在运行时生成
明文秘钥并回写 `app.ini`，与 URI 键同时存在时 `loadSecret` 直接 fatal（表现为
建仓等内部 git 操作 500）。因此入口脚本从 `gitea_oauth2_jwt_secret` 与
`gitea_lfs_jwt_secret` 读值后以明文写入 `app.ini` 的 `[oauth2]` 与 `[server]`
段，与数据库密码同等待遇（文件权限 `0600`，Gitea 私有配置卷）。

JWT 密钥的值必须使用 `generate_gitea_secrets.sh` 生成的格式（32 字节 base64、
URL-safe、无填充、43 字符）。该版本的 Gitea 对不符合格式的 JWT 密钥会**静默
重新生成并替换**（不报错、不落日志），操作者提供的密钥即失效；e2e 通过
「app.ini 值 == Secret 文件值」的断言拦截这类静默替换。

Gitea 上游 `[storage]` 段的 `MINIO_*` 键属于 Gitea 自身配置格式，不属于一方命名，
保持原样；以下仅为一方向 Gitea 容器注入的外部地址变量：

- `GITEA_DOMAIN`
- `GITEA_ROOT_URL`
- `GITEA_SSH_DOMAIN`
- `GITEA_SSH_PORT`
- `GITEA_MINIO_ENDPOINT`
- `GITEA_MINIO_USE_SSL`
- `GITEA_MINIO_SERVE_DIRECT`

`Tenon` 由 Gitea 管理代码仓库。裸 Git 仓库固定使用
`Tenon_gitea_repositories` Docker 默认命名卷，Gitea、备份和恢复容器
都在固定的 `/data/git/repositories` 路径挂载该卷；它不依赖 Runtime 数据根、
loop 设备或文件系统专用配额设置。

`GITEA_DOMAIN` 同时传给 Nginx 的受控模板入口；`deploy/nginx/entrypoint.sh`
会先拒绝非法域名，再原子生成实际配置。因此不能只修改 Gitea 的 `ROOT_URL`
而让 Nginx 继续使用旧域名。生产必须在该 Nginx 或其前置可信负载均衡器终止
TLS，并保证浏览器看到的 scheme/host 与 `GITEA_ROOT_URL` 一致。

初始化容器在 RustFS 暂未就绪时会每两秒重试，默认最多 60 次；可用
`RUSTFS_INIT_MAX_ATTEMPTS` 调整该上限。网络、DNS 或根凭据错误会在上限后明确
失败，不会无限阻塞部署。

RustFS 1.0.4 接受 bucket 级 `AbortIncompleteMultipartUpload` lifecycle action。初始化
容器导入 `rustfs-lifecycle-policy.json` 并回读规则，确保未完成分片在 1 天后清理。

RustFS 初始化会为备份和恢复配置专用的只读 inventory 凭据，用于生成对象版本清单。

Gitea 不再加入通用 `backend` 网络：

- `gitea_control` 仅允许 Gitea、Django 控制面和 Nginx 互通；
- `gitea_storage` 仅允许 Gitea、PostgreSQL、RustFS 和两个初始化容器互通；
- 两个网络均为 Docker internal network，其他业务容器不能直连 `gitea:3000`
  伪造 reverse-proxy authentication headers。

## 备份与恢复演练

备份和恢复只能在受控维护 lease 内执行。宿主脚本会停止 Gitea、确认其不再运行，并在独立
maintenance 卷中创建 lease；Gitea 启动入口在 lease 存在时 fail closed。`backup_set_id` 和
lease ID 必须只包含字母、数字、`.`、`_` 和 `-`，长度为 8 至 128 个字符。备份会在
`gitea-backup/sets/<backup_set_id>/` 写入 PostgreSQL dump、repository volume、配置与 SSH
host key、RustFS 对象版本清单和最终 manifest。维护 lease 保证同一时间只有一个备份，
上传前以 `rc stat` 拒绝已存在的集合 key；只有 manifest 成功上传后集合才可恢复。

先创建维护 lease。LoongArch 部署需要将 `GITEA_MAINTENANCE_IMAGE` 指向已验收的本架构
操作镜像，而不是拉取 x86 默认镜像：

```bash
GITEA_COMPOSE_FILE=docker-compose.yml \
GITEA_MAINTENANCE_LEASE_ID=20260715-maintenance-0001 \
sh plugins/scm-gitea/deploy/gitea/maintenance.sh begin
```

```bash
GITEA_BACKUP_SET_ID=20260715-0001 \
GITEA_MAINTENANCE_LEASE_ID=20260715-maintenance-0001 \
docker compose -f docker-compose.yml --profile gitea-operations run --rm gitea_backup
```

恢复不得注入 runtime、root 或 backup writer RustFS 凭据：

```bash
GITEA_RESTORE_SET_ID=20260715-0001 \
GITEA_MAINTENANCE_LEASE_ID=20260715-maintenance-0001 \
docker compose -f docker-compose.yml --profile gitea-operations run --rm gitea_restore
```

恢复会在写入数据库或卷前校验 manifest、每个 artifact 的大小与 SHA-256，并比对当前
`gitea` bucket 的对象版本清单。恢复身份只可读取和列举 `gitea-backup` 中的归档；
独立的 inventory reader 仅可列举 live bucket 版本、不能读取对象内容，二者均不复用
runtime、root 或 backup writer 凭据。检查失败时必须保持维护状态并调查原因，不能跳过检查。
恢复会在 Git repository 一致性检查成功后把 lease 标为 `restore_verified`；备份成功则标为
`backup_completed`。只有这两种状态可以释放 lease 并请求重新启动 Gitea：

```bash
GITEA_COMPOSE_FILE=docker-compose.yml \
GITEA_MAINTENANCE_LEASE_ID=20260715-maintenance-0001 \
sh plugins/scm-gitea/deploy/gitea/maintenance.sh release
```

同一 RustFS 集群只覆盖 R12 恢复演练；异地副本恢复仍需独立故障域。

启用 `scm-gitea` 后，系统管理员需授予 `plugin.scm-gitea.admin`，并显式初始化
SSO 签名 Secret：

```http
POST /api/plugins/scm-gitea/sso/rotate-secret
Authorization: Bearer <panel-access-token>
Content-Type: application/json

{"confirm":"ROTATE"}
```

Secret 由服务端随机生成并写入插件 Secret Store，响应不返回明文。再次调用即为
轮换，会使已有 Gitea SSO assertion 失效。`sso_secret_namespace` 与
`sso_secret_key` 必须与插件设置一致，不得用 SSO Secret 代替 Provider 服务 Token。

## Provider 服务账号初始化

Gitea 1.26.4 的 Access Token 管理 API 要求 Basic Auth，不能用 PAT 管理 PAT。首次
安装时先在 Gitea 容器中创建固定、专用且会被自动删除的一次性管理员：

```bash
docker compose -f docker-compose.yml exec -T --user git gitea \
  gitea admin user create \
  --username sm-bootstrap-admin \
  --email sm-bootstrap-admin@users.invalid \
  --admin \
  --random-password \
  --random-password-length 48 \
  --must-change-password=false
```

保存命令输出的一次性随机密码。随后由拥有 `plugin.scm-gitea.admin` 的 Panel
管理员调用初始化接口；密码只进入宿主 Secret Port，HTTP 请求线程不会调用 Gitea：

```http
POST /api/plugins/scm-gitea/provider/bootstrap
Authorization: Bearer <panel-access-token>
Content-Type: application/json

{
  "confirm": "BOOTSTRAP",
  "idempotency_key": "gitea-provider-initial-20260713",
  "password": "<上一步的一次性随机密码>"
}
```

Provider 初始化使用数据库唯一的 `default` 单例槽：相同幂等键可安全重放，不同幂等键
在已有初始化操作时返回冲突，避免两个管理员并发争用一次性账号。密码 Secret 的最大存活期
为 24 小时，初始化成功后会提前删除；若故障超过该窗口，应删除残留的一次性账号并重新部署，
不能把长期管理员密码写入设置或容器环境。

用同一管理权限查询状态：

```http
GET /api/plugins/scm-gitea/provider/bootstrap
Authorization: Bearer <panel-access-token>
```

Worker 会创建 `sm-scm-service` 管理账号和名为 `tenon-provider` 的服务
Token；数据库只保存 bootstrap/service token ID、名称、状态和 SecretRef，不保存明文。
每次 bootstrap PAT 都在 `finally` 中删除；服务 Token 验证成功后，Worker 使用该
账号删除整个 `sm-bootstrap-admin`。清理失败时状态保持 `cleanup_pending`，60 秒周期
任务继续收敛；在临时账号、密码和临时 Token 清理完成前 Provider 不进入 ready。

LoongArch Compose 不会回退拉取其他架构镜像，必须显式提供经过签名和 E2E 验证的 `GITEA_LOONGARCH_IMAGE`。
