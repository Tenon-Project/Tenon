# 数据集 SFTP 上传（SFTPGo）

默认部署由 Panel 在 ASGI 启动时自动拉起并监管内置 SFTPGo，用户不需要单独启动服务。
本目录只描述外置模式与排障方式。

## 默认模式（embedded）

1. Docker 镜像内置 SFTPGo 2.7.6（`Dockerfile` / `Dockerfile.arm64`）。
2. Panel 的 ASGI 进程通过 Redis 单实例锁选出唯一宿主，生成
   `data/sftpgo/sftpgo.json` 并执行 `sftpgo serve`。
3. SFTPGo 在密码登录时调用 `POST /internal/sftp/auth/`，Panel 校验共享密钥与
   临时凭据后返回 S3 filesystem 用户 JSON。
4. 用户用 FileZilla / WinSCP / `sftp` 连接 `SFTPGO_PUBLIC_HOST:SFTPGO_PUBLIC_PORT`。

关键环境变量：

| 变量 | 默认 | 说明 |
|---|---|---|
| `SFTPGO_ENABLED` | `true` | 关闭后数据集只支持 Web/Git 上传（布尔为词式 `true`/`false`，`1`/`0` 会解析为关闭） |
| `SFTPGO_MODE` | `embedded` | `embedded` / `external` / `disabled` |
| `SFTPGO_SFTP_PORT` | `2022` | 容器内监听端口 |
| `SFTPGO_PUBLIC_PORT` | `2022` | 展示给用户的端口（需在 compose 发布） |
| `SFTPGO_PUBLIC_HOST` | 空 | 留空使用请求 Host；反向代理/独立域名时显式设置 |
| `SFTPGO_BINARY` | 空 | 显式二进制路径；留空用 `/usr/local/bin/sftpgo` 或 PATH |
| `SFTPGO_HOME_DIR` | `/tmp` | S3 后端本地缓冲目录，必须可写 |
| `SFTPGO_AUTO_DOWNLOAD` | `true`（Compose/镜像模板默认 `false`） | Linux amd64/arm64 原生首次启动自动下载并校验（词式 `true`/`false`，Docker 镜像已内置二进制故模板设为 `false`） |
| `SFTPGO_HOOK_SECRET` | 空 | 外置模式必须与 SFTPGo 容器一致；内置模式留空自动生成 |

## 外置模式

适用于 LoongArch 或希望独立部署 SFTPGo 的场景：

```bash
export SFTPGO_MODE=external
export SFTPGO_HOOK_SECRET="$(openssl rand -hex 32)"
export SFTPGO_PANEL_INTERNAL_URL="http://panel-internal:8000"
export SFTPGO_PUBLIC_PORT=2022
docker compose -f docker-compose.sftpgo.yml up -d
```

- 外置容器必须与 Panel 位于同一 Docker 网络（默认
  `servermanager_backend`），并可访问 RustFS/S3 内网 endpoint。
- Panel 侧的 `SFTPGO_TRUSTED_CIDRS` 必须包含外置 SFTPGo 的来源网段
  （Docker 默认桥接网络通常为 `172.16.0.0/12`），否则 Hook 会以 403 拒绝；
  共享密钥校验仍然始终生效。
- 主编排 `django_app` 默认也发布 2022；外置模式请设置
  `SFTPGO_PUBLISH_PORT=12022` 或移除该端口，避免冲突。
- `SFTPGO_HOOK_SECRET` 必须同时传给 Panel 与外置容器。
- LoongArch 没有官方 SFTPGo 二进制，编排默认 `SFTPGO_MODE=disabled`，状态接口
  返回 `disabled`，不会伪装可用；需要时显式设置 `SFTPGO_MODE=external` 并部署
  `docker-compose.sftpgo.yml`。

## 排障

```bash
python manage.py sftpgo status     # 能力状态与二进制解析
python manage.py sftpgo provision  # 手动下载固定版本（Linux amd64/arm64）
python manage.py sftpgo config     # 打印脱敏后的生成配置
```

- 日志：`data/sftpgo/logs/sftpgo.log`（内置模式）。
- Host key 由 SFTPGo 自动生成在 `data/sftpgo/`，跨重启保持稳定。
- 单文件上限 1 GiB、单次最多 50000 个文件；提交时由 Panel worker 逐文件计算
  sha256 并写入 CAS，页面会显示处理进度。
