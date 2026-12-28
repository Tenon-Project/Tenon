"""scm-gitea 插件公开入口测试：基础路径、子域名与来源校验。"""

import pytest

from backend.services.public_endpoint import (
    DEFAULT_GITEA_PUBLIC_BASE_PATH,
    GiteaPublicEndpoint,
    deployment_gitea_public_base_path,
)


PROJECT_ID = "123e4567-e89b-12d3-a456-426614174001"


def test_gitea_path_endpoint_contains_project_and_never_adds_a_random_port():
    """验证路径式入口包含项目段且不附加随机端口。"""
    endpoint = GiteaPublicEndpoint(
        "http://localhost",
        url_style="base_path",
        base_path="/panel/plugins/training",
    )

    assert endpoint.url_for(PROJECT_ID) == (
        "http://localhost/panel/plugins/training/"
        f"{PROJECT_ID}/gitea"
    )
    assert endpoint.clone_url_for(PROJECT_ID, "sm-p-123", "demo") == (
        "http://localhost/panel/plugins/training/"
        f"{PROJECT_ID}/gitea/sm-p-123/demo.git"
    )
    assert ":" not in endpoint.url_for(PROJECT_ID).removeprefix("http://localhost")


def test_gitea_subdomain_endpoint_remains_available():
    """验证子域名式入口仍然可用。"""
    endpoint = GiteaPublicEndpoint(
        "https://git.panel.example.com",
        url_style="subdomain",
    )

    assert endpoint.url_for(PROJECT_ID) == "https://git.panel.example.com/"
    assert endpoint.clone_url_for(PROJECT_ID, "sm-p-123", "demo") == (
        "https://git.panel.example.com/sm-p-123/demo.git"
    )


def test_deployment_default_path_uses_the_generic_scm_mount(monkeypatch):
    """验证部署默认路径使用通用 SCM 挂载。"""
    monkeypatch.delenv("GITEA_PUBLIC_BASE_PATH", raising=False)
    endpoint = GiteaPublicEndpoint(
        "http://localhost",
        base_path=deployment_gitea_public_base_path(),
    )

    assert endpoint.url_for() == "http://localhost/plugins/gitea"
    assert (
        endpoint.url_for(PROJECT_ID)
        == f"http://localhost/plugins/gitea/{PROJECT_ID}/gitea"
    )


def test_explicit_administrator_base_path_overrides_deployment_default(monkeypatch):
    """环境变量不得影响挂载路径：插件沙箱禁止读取进程环境。

    部署挂载路径只能来自管理员配置，未配置时回落到默认值。
    """
    monkeypatch.setenv("GITEA_PUBLIC_BASE_PATH", "/plugins/training")

    assert deployment_gitea_public_base_path() == DEFAULT_GITEA_PUBLIC_BASE_PATH
    assert deployment_gitea_public_base_path("/services/scm") == "/services/scm"


@pytest.mark.parametrize(
    "value",
    [
        "http://git.example.com",
        "https://panel.example.com/path/../escape",
        "https://panel.example.com/?query=1",
    ],
)
def test_gitea_endpoint_rejects_non_loopback_http_or_invalid_origin(value):
    """验证非回环 HTTP 与非法源站被拒绝。"""
    with pytest.raises(ValueError):
        GiteaPublicEndpoint(value, url_style="base_path")


def test_gitea_endpoint_preserves_configured_public_port():
    """公开入口端口不做白名单：合法端口按配置原样保留。"""
    for value in ("http://localhost:3000", "https://git.example.com:8080"):
        endpoint = GiteaPublicEndpoint(value, url_style="base_path")
        assert endpoint.url_for(PROJECT_ID).startswith(value + "/")


def test_gitea_endpoint_accepts_deployment_panel_port():
    """部署现场面板使用非标准端口 18443，公网地址必须放行该端口。"""
    endpoint = GiteaPublicEndpoint(
        "https://panel.example.com:18443",
        url_style="base_path",
        base_path="/panel/plugins/training",
    )

    assert endpoint.url_for(PROJECT_ID) == (
        "https://panel.example.com:18443/panel/plugins/training/"
        f"{PROJECT_ID}/gitea"
    )
