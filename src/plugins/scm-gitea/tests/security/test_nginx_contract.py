from __future__ import annotations
from src.tests.plugin_modules import REPOSITORY_ROOT, plugin_paths_for

import os
import subprocess
import tempfile
from pathlib import Path


ROOT = REPOSITORY_ROOT
# 内置插件源码位于 ``src/plugins/``；``ROOT`` 是仓库根，不能直接拼插件路径。
PLUGIN_ROOT = plugin_paths_for(__file__).root
CONFIG = ROOT / "deploy/nginx/default.conf"
ENTRYPOINT = ROOT / "deploy/nginx/entrypoint.sh"
GITEA_DOMAIN = "git.panel.example.com"
S3_PUBLIC_DOMAIN = "storage.panel.example.com"
PANEL_DOMAIN = "localhost"


def _text() -> str:
    return (
        CONFIG.read_text(encoding="utf-8")
        .replace("__PANEL_DOMAIN__", PANEL_DOMAIN)
        .replace("__GITEA_DOMAIN__", GITEA_DOMAIN)
        .replace("__S3_PUBLIC_DOMAIN__", S3_PUBLIC_DOMAIN)
    )


def _block(text: str, marker: str) -> str:
    start = text.index(marker)
    brace = text.index("{", start)
    depth = 0
    for index in range(brace, len(text)):
        if text[index] == "{":
            depth += 1
        elif text[index] == "}":
            depth -= 1
            if depth == 0:
                return text[start:index + 1]
    raise AssertionError(f"unclosed nginx block: {marker}")


def _server_block(text: str, server_name: str) -> str:
    marker = f"server_name {server_name};"
    marker_start = text.index(marker)
    server_start = text.rfind("server {", 0, marker_start)
    if server_start < 0:
        raise AssertionError(f"server block not found: {server_name}")
    return _block(text[server_start:], "server {")


def _validate_nginx_config(**overrides: str) -> subprocess.CompletedProcess[str]:
    environment = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "WORKSPACE_GATEWAY_WORKSPACE_ORIGIN": "https://workspaces.panel.example.com",
        "WORKSPACE_GATEWAY_WORKSPACE_URL_STYLE": "base_path",
        "WORKSPACE_GATEWAY_WORKSPACE_BASE_PATH": "/panel/plugins/training",
    }
    environment.update(overrides)
    with tempfile.NamedTemporaryFile(mode="w", encoding="ascii") as secret_file:
        secret_file.write("A" * 48)
        secret_file.flush()
        environment["TRUSTED_INGRESS_SECRET_FILE"] = secret_file.name
        return subprocess.run(
            ["sh", str(ENTRYPOINT), "validate-config"],
            check=False,
            capture_output=True,
            env=environment,
            text=True,
        )


def test_nginx_rejects_overlapping_gitea_and_workspace_base_paths():
    valid = _validate_nginx_config(GITEA_PUBLIC_BASE_PATH="/plugins/training")
    assert valid.returncode == 0, valid.stderr

    for gitea_path in ("/panel/plugins/training", "/panel/plugins/training/git"):
        result = _validate_nginx_config(GITEA_PUBLIC_BASE_PATH=gitea_path)
        assert result.returncode == 64
        assert "base paths must not overlap" in result.stderr

    ancestor = _validate_nginx_config(
        WORKSPACE_GATEWAY_WORKSPACE_BASE_PATH="/plugins/training/workspaces"
    )
    assert ancestor.returncode == 64
    assert "base paths must not overlap" in ancestor.stderr


def test_nginx_accepts_shared_panel_domain_for_base_path_services():
    result = _validate_nginx_config(
        PANEL_DOMAIN="localhost",
        GITEA_DOMAIN="localhost",
        GITEA_PUBLIC_URL_STYLE="base_path",
        S3_PUBLIC_DOMAIN="storage.localhost",
        WORKSPACE_RUNTIME_WORKSPACE_DOMAIN="localhost",
        WORKSPACE_GATEWAY_WORKSPACE_URL_STYLE="base_path",
    )

    assert result.returncode == 0, result.stderr


def test_nginx_rejects_shared_panel_domain_for_subdomain_services():
    result = _validate_nginx_config(
        PANEL_DOMAIN="panel.example.com",
        GITEA_DOMAIN="panel.example.com",
        GITEA_PUBLIC_URL_STYLE="subdomain",
    )

    assert result.returncode == 64
    assert "Gitea subdomain must differ" in result.stderr


def test_gitea_has_a_dedicated_virtual_host_and_private_upstream():
    text = _text()

    assert "upstream gitea_backend" in text
    assert "server gitea:3000 resolve;" in _block(text, "upstream gitea_backend")
    gitea = _server_block(text, GITEA_DOMAIN)
    assert "proxy_pass http://gitea_backend;" in gitea
    data_plane = gitea
    for marker in (
        "location = /_panel_gitea_auth",
        "location = /_panel_workspace_git_auth",
        "location = /_panel_sso",
        "location = /_panel_gitea_logout",
        "location @workspace_lfs_metadata",
    ):
        data_plane = data_plane.replace(_block(gitea, marker), "")
    assert "proxy_pass http://django_backend" not in data_plane


def test_git_smart_http_and_lfs_only_validate_workspace_proof_and_stream_directly():
    text = _text()
    smart_http = _block(text, "location ~ ^/[^/]+/[^/]+\\.git/")

    assert "auth_request /_panel_workspace_git_auth;" in smart_http
    assert "proxy_pass http://gitea_backend;" in smart_http
    assert "proxy_request_buffering off;" in smart_http
    assert "proxy_buffering off;" in smart_http
    assert "client_max_body_size 0;" in smart_http
    assert "X-WEBAUTH-USER $tenon_domain_git_user;" in smart_http
    assert "X-WEBAUTH-EMAIL \"\"" in smart_http
    assert "Authorization $tenon_git_upstream_auth;" in smart_http
    for endpoint in ("info/refs", "git-upload-pack", "git-receive-pack", "info/lfs"):
        assert endpoint in smart_http
    for server, upstream_host in ((_server_block(text, GITEA_DOMAIN), "panel-internal"),
                                  (_server_block(text, PANEL_DOMAIN), "$http_host")):
        auth = _block(server, "location = /_panel_workspace_git_auth")
        assert "internal;" in auth
        assert "proxy_pass_request_body off;" in auth
        assert 'proxy_set_header Content-Length "";' in auth
        assert "proxy_set_header Accept application/json;" in auth
        assert 'proxy_set_header Content-Type "";' in auth
        assert "if ($tenon_git_workspace_credential = 0) { return 204; }" in auth
        assert "X-Original-URI $request_uri" in auth
        assert "X-Original-Host $http_host" in auth
        assert f"proxy_set_header Host {upstream_host};" in auth
        assert f"proxy_set_header X-Forwarded-Host {upstream_host};" in auth
        assert "proxy_set_header X-Forwarded-Proto $scheme;" in auth
        assert "proxy_pass http://django_backend/api/plugins/training-workspace/git-http/auth;" in auth
        metadata = _block(server, "location @workspace_lfs_metadata")
        assert "client_max_body_size 128k;" in metadata
        assert "proxy_request_buffering on;" in metadata
        assert "rewrite ^ /api/plugins/training-workspace/git-http/lfs-metadata break;" in metadata
        assert "proxy_pass http://django_backend;" in metadata
        assert "X-Original-Method $request_method" in metadata
        assert "X-Original-URI $request_uri" in metadata
        assert "X-Original-Host $http_host" in metadata
        assert f"proxy_set_header Host {upstream_host};" in metadata
        assert f"proxy_set_header X-Forwarded-Host {upstream_host};" in metadata
        assert "proxy_set_header X-Forwarded-Proto $scheme;" in metadata
        assert "Authorization $http_authorization" in metadata
        assert "X-Original-LFS-Content-Type $http_content_type" in metadata
        assert "proxy_set_header Content-Type application/json;" in metadata
        assert "proxy_set_header Accept application/json;" in metadata
        assert 'Cookie "";' in metadata
        assert "if ($tenon_git_lfs_metadata = 1) { return 418; }" in server
        assert "if ($tenon_git_lfs_metadata_too_large = 1) { return 413; }" in server
        assert "error_page 418 = @workspace_lfs_metadata;" in server
    assert "return 404;" in _block(text, "location = /api/plugins/training-workspace/git-http/lfs-metadata")
    assert "return 404;" in _block(text, "location ^~ /api/plugins/training-workspace/git-http/")
    assert '1:.*[.]git/info/lfs/(?:objects/batch|verify)$' in _block(text, 'map "$tenon_git_workspace_credential:$request_uri"')
    assert "default $http_authorization;" in _block(text, "map $http_authorization $tenon_git_upstream_auth")


def test_gitea_api_and_oauth_token_endpoints_never_use_django_auth_request():
    # 必须在 Gitea server 块内定位：Panel 也有 /api/ 前缀（S3 票据代理
    # /api/s3/storage/object/），从全文 index 会错抓 Panel 的块。
    gitea = _server_block(_text(), GITEA_DOMAIN)
    api = _block(gitea, "location ^~ /api/")
    token = _block(gitea, "location = /login/oauth/access_token")
    introspect = _block(gitea, "location = /login/oauth/introspect")

    for block in (api, token, introspect):
        assert "auth_request" not in block
        assert "proxy_pass http://gitea_backend;" in block
        assert "X-WEBAUTH-USER \"\"" in block
        assert "X-WEBAUTH-EMAIL \"\"" in block


def test_only_web_ui_uses_internal_bodyless_panel_auth_subrequest():
    text = _text()
    gitea = _server_block(text, GITEA_DOMAIN)
    auth = _block(gitea, "location = /_panel_gitea_auth")
    sso = _block(gitea, "location = /_panel_sso")
    ui = _block(gitea, "location / {")

    assert "internal;" in auth
    assert "proxy_pass_request_body off;" in auth
    assert 'proxy_set_header Content-Length "";' in auth
    assert "proxy_pass http://django_backend/api/plugins/scm-gitea/sso/auth;" in auth
    assert "proxy_pass http://django_backend/api/plugins/scm-gitea/sso/exchange;" in sso
    assert "limit_req zone=gitea_sso_exchange burst=5 nodelay;" in sso
    assert "auth_request /_panel_gitea_auth;" in ui
    assert "auth_request_set $gitea_sso_user $upstream_http_x_webauth_user;" in ui
    assert "proxy_set_header X-WEBAUTH-USER $gitea_sso_user;" in ui
    assert "auth_request_set $gitea_sso_cookie $upstream_http_set_cookie;" in ui
    assert "add_header Set-Cookie $gitea_sso_cookie always;" in ui


def test_client_supplied_reverse_proxy_identity_headers_are_always_cleared():
    text = _text()
    gitea = _server_block(text, GITEA_DOMAIN)

    assert gitea.count('proxy_set_header X-WEBAUTH-USER "";') >= 4
    assert gitea.count('proxy_set_header X-WEBAUTH-EMAIL "";') >= 4
    assert "ENABLE_REVERSE_PROXY_AUTHENTICATION_API = false" in (
        PLUGIN_ROOT / "deploy/gitea/entrypoint.sh"
    ).read_text(encoding="utf-8")


def test_gitea_s3_credentials_are_not_persisted_in_app_ini():
    entrypoint = (PLUGIN_ROOT / "deploy/gitea/entrypoint.sh").read_text(encoding="utf-8")

    assert "export MINIO_ACCESS_KEY=" in entrypoint
    assert "export MINIO_SECRET_KEY=" in entrypoint
    assert "export MINIO_ACCESS_KEY_ID" not in entrypoint
    assert "export MINIO_SECRET_ACCESS_KEY" not in entrypoint
    assert "MINIO_ACCESS_KEY_ID = %s" not in entrypoint
    assert "MINIO_SECRET_ACCESS_KEY = %s" not in entrypoint


def test_gitea_logout_clears_cookie_and_revokes_assertion_without_proxying_body():
    gitea = _server_block(_text(), GITEA_DOMAIN)
    logout = _block(gitea, "location = /user/logout")
    revoke = _block(gitea, "location = /_panel_gitea_logout")

    assert "proxy_pass http://gitea_backend;" in logout
    assert "mirror /_panel_gitea_logout;" in logout
    assert "mirror_request_body off;" in logout
    assert "Max-Age=0" in logout
    assert "internal;" in revoke
    assert "proxy_pass_request_body off;" in revoke
    assert "proxy_pass http://django_backend/api/plugins/scm-gitea/sso/logout;" in revoke


def test_gitea_domain_is_rendered_from_a_strict_compose_environment_template():
    template = CONFIG.read_text(encoding="utf-8")
    entrypoint = (ROOT / "deploy/nginx/entrypoint.sh").read_text(encoding="utf-8")

    assert "server_name __GITEA_DOMAIN__;" in template
    assert "GITEA_DOMAIN" in entrypoint
    assert "*[!A-Za-z0-9.-]*" in entrypoint
    assert "*[^A-Za-z0-9.-]*" not in entrypoint
    assert 's|__GITEA_DOMAIN__|$domain|g' in entrypoint
    assert 's|__GITEA_PUBLIC_BASE_PATH__|$gitea_base_path|g' in entrypoint
    assert "server_name __PANEL_DOMAIN__;" in template
    assert "PANEL_DOMAIN" in entrypoint
    assert 's|__PANEL_DOMAIN__|$panel_domain|g' in entrypoint
    assert '[ "$panel_domain" = "$domain" ]' in entrypoint


def test_panel_root_is_not_owned_by_gitea_and_gitea_has_a_path_mount():
    text = _text().replace("__GITEA_PUBLIC_BASE_PATH__", "/gitea")
    panel = _server_block(text, PANEL_DOMAIN)
    assert "location = /" in panel
    root = _block(panel, "location = /")
    assert "try_files /index.html =404;" in root
    assert "return 308 /panel/;" not in panel
    root_gitea = _block(panel, 'location ~ "^/gitea(?:/|$)"')
    assert "auth_request /_panel_gitea_path_auth;" in root_gitea
    assert "error_page 401 = @panel_gitea_sso_launcher;" in root_gitea
    assert "proxy_pass http://gitea_backend;" in root_gitea
    launcher = _block(panel, "location @panel_gitea_sso_launcher")
    assert "return 302 /plugins/scm-gitea?next=$gitea_sso_next_uri;" in launcher


def test_panel_path_gitea_routes_keep_sso_and_git_data_on_the_gitea_upstream():
    text = _text().replace("__GITEA_PUBLIC_BASE_PATH__", "/panel/plugins/training")
    root_sso = _block(
        text,
        "location = /panel/plugins/training/_panel_sso",
    )
    path_sso = _block(
        text,
        'gitea/_panel_sso$" {',
    )
    path_data = _block(
        text,
        'gitea/(?:api/|[^/]+/[^/]+\\.git/|login/oauth/|user/login(?:/|$))" {',
    )
    for sso in (root_sso, path_sso):
        assert "/api/plugins/scm-gitea/sso/exchange" in sso
        assert "proxy_pass http://django_backend" in sso
        assert "limit_req zone=gitea_sso_exchange burst=5 nodelay;" in sso
        assert "client_max_body_size 8k;" in sso
    assert "proxy_pass http://gitea_backend;" in path_data
    assert "auth_request" not in path_data
    assert "proxy_request_buffering off;" in path_data

    project_ui = _block(text, 'gitea(?:/|$)" {')
    assert "set $gitea_sso_next_uri $uri;" in project_ui
    assert "error_page 401 = @panel_gitea_sso_launcher;" in project_ui


def test_path_mounted_gitea_oauth_login_bypasses_panel_sso_without_opening_other_ui_routes():
    text = _text().replace("__GITEA_PUBLIC_BASE_PATH__", "/gitea")
    protocol = _block(text, 'location ~ "^/gitea/(?:api/')
    root_ui = _block(text, 'location ~ "^/gitea(?:/|$)"')

    assert "user/login(?:/|$)" in protocol
    assert "auth_request" not in protocol
    assert "proxy_pass http://gitea_backend;" in protocol
    assert "auth_request /_panel_gitea_path_auth;" in root_ui


def test_panel_path_gitea_static_assets_bypass_sso_and_rewrite_to_gitea():
    text = _text().replace("__GITEA_PUBLIC_BASE_PATH__", "/panel/plugins/training")
    assets = _block(
        text,
        'gitea/(?:assets/|img/|css/|js/|fonts/|favicon\\\\.ico$)" {',
    )
    assert "auth_request" not in assets
    assert "proxy_pass http://gitea_backend;" in assets
    assert "rewrite" in assets
    assert 'proxy_set_header X-WEBAUTH-USER "";' in assets


def test_root_gitea_static_and_protocol_paths_bypass_panel_sso():
    text = _text().replace("__GITEA_PUBLIC_BASE_PATH__", "/gitea")
    assets = _block(text, 'location ~ "^/gitea/(?:assets/')
    protocol = _block(text, 'location ~ "^/gitea/(?:api/')
    assert "auth_request" not in assets
    assert "auth_request" not in protocol
    assert "proxy_pass http://gitea_backend;" in assets
    assert "proxy_pass http://gitea_backend;" in protocol
    assert "proxy_set_header X-WEBAUTH-USER \"\";" in assets
    assert "proxy_set_header X-WEBAUTH-USER \"\";" in protocol


def test_panel_path_gitea_routes_accept_a_plugin_segment_with_or_without_project_id():
    text = _text()

    assert "(?:/[A-Za-z0-9._~-]+)?(?:/[0-9a-f]{8}" in text
    assert 'gitea/?(.*)$" /$1 break;' in text


def test_s3_storage_has_a_dedicated_streaming_host_without_django_or_console():
    storage = _server_block(_text(), S3_PUBLIC_DOMAIN)

    # 后端名从 minio 更名为 rustfs，并以变量形式声明（便于按部署覆写）。
    assert "set $s3_backend rustfs:9000;" in storage
    assert "proxy_pass http://$s3_backend;" in storage
    assert "proxy_set_header Host $http_host;" in storage
    assert "proxy_set_header Authorization $http_authorization;" in storage
    assert "proxy_request_buffering off;" in storage
    assert "proxy_buffering off;" in storage
    assert "client_max_body_size 0;" in storage
    assert "proxy_pass http://django_backend" not in storage
    assert "auth_request" not in storage
    assert "9001" not in storage


def test_s3_storage_domain_is_rendered_from_the_same_strict_template_path():
    template = CONFIG.read_text(encoding="utf-8")
    entrypoint = (ROOT / "deploy/nginx/entrypoint.sh").read_text(encoding="utf-8")

    assert "server_name __S3_PUBLIC_DOMAIN__;" in template
    assert "S3_PUBLIC_DOMAIN" in entrypoint
    assert "__S3_PUBLIC_DOMAIN__" in entrypoint


def test_s3_storage_host_has_bounded_connection_and_request_rates():
    text = _text()
    storage = _server_block(text, S3_PUBLIC_DOMAIN)

    assert (
        "limit_conn_zone $binary_remote_addr zone=minio_s3_connections:10m;"
        in text
    )
    assert (
        "limit_req_zone $binary_remote_addr zone=minio_s3_requests:10m rate=50r/s;"
        in text
    )
    assert "limit_conn minio_s3_connections 32;" in storage
    assert "limit_req zone=minio_s3_requests burst=100 nodelay;" in storage
