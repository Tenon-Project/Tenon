# Gitea 访问地址与域名

Panel 根路径始终属于 Panel：`http://localhost/` 直接打开 Panel，Gitea 不占用根路径。

路径风格配置为 `base_path` 时，默认设置为：

```text
Gitea 外部 Origin: http://localhost
Gitea URL 风格:    base_path
Gitea Base Path:    /gitea
```

Gitea 根入口为：

```text
http://localhost/gitea
```

项目入口为：

```text
http://localhost/gitea/<project_id>/gitea
```

如果需要把 Gitea 放到其他独立路径，可修改 Base Path；例如 `/source-control`。
它不能与 Workspace Base Path 相同或互为前缀，否则 Nginx 无法无歧义分流并会拒绝启动。
`GITEA_PUBLIC_BASE_PATH` 必须与插件设置一致，`PANEL_DOMAIN` 也不能与 `GITEA_DOMAIN` 相同。
生产只开放稳定的 80/443，不要把随机端口写进 Origin；Git Smart HTTP、LFS 和 API 请求由 Nginx 直接转发给 Gitea，不能改成 Django 代理。

选择 `subdomain` 时，为 Gitea 外部域名配置 A/AAAA 记录和 HTTPS 证书；Panel 根域名仍由 `PANEL_DOMAIN` 接管。修改域名或路径后必须重新生成 Nginx 配置，并验证 OAuth/SSO、浏览器页面、clone、fetch、push 和无权限项目路径。

## DNS 与反向代理配置

生产示例：

```text
PANEL_DOMAIN=panel.example.com
GITEA_DOMAIN=git.panel.example.com       # 仅 subdomain 风格使用
GITEA_PUBLIC_BASE_PATH=/gitea             # base_path 风格使用
```

为 `panel.example.com` 和（subdomain 风格时）`git.panel.example.com` 配置 A/AAAA 记录和 TLS 证书。Workspace 选择子域名风格时，再为
`*.workspaces.panel.example.com` 配置通配 DNS 和证书。防火墙只开放 80/443 以及管理员明确启用的 SSH 端口，禁止公开 Gitea、Gateway 或 Workspace 容器随机端口。
