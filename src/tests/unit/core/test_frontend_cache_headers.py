"""前端静态资源缓存策略测试。"""

from pathlib import Path


def test_nginx_disables_index_cache_and_keeps_hashed_assets_immutable() -> None:
    """SPA 入口不得缓存，带哈希资源应使用长期不可变缓存。"""

    config = Path("deploy/nginx/default.conf").read_text(encoding="utf-8")

    assert "location = /index.html" in config
    assert 'Cache-Control "no-cache, no-store, must-revalidate"' in config
    assert "location /assets/" in config
    assert 'Cache-Control "public, max-age=31536000, immutable"' in config


def test_nginx_reresolves_django_after_container_replacement() -> None:
    """Nginx 不得永久缓存 Docker 服务启动时的旧容器 IP。"""

    config = Path("deploy/nginx/default.conf").read_text(encoding="utf-8")

    assert "resolver 127.0.0.11" in config
    assert "upstream django_backend" in config
    assert "server django_app:8000 resolve;" in config
    assert "proxy_pass http://django_backend" in config
    assert "proxy_pass http://django_app:8000" not in config


def test_nginx_websocket_proxy_has_transport_guards() -> None:
    """节点 WebSocket 应关闭代理缓冲并为上游 socket 启用 TCP keepalive。"""

    config = Path("deploy/nginx/default.conf").read_text(encoding="utf-8")
    websocket_location = config.split("location /ws/ {", 1)[1].split("}", 1)[0]

    assert "proxy_socket_keepalive on;" in websocket_location
    assert "proxy_buffering off;" in websocket_location
