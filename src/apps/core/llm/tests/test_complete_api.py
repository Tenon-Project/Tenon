"""行内补全 API 端点的测试。

重点验证权限边界与开关语义：
  - 未登录必须被拒
  - 全局开关关闭时返回 DISABLED，且不调用模型
  - 普通登录用户（无系统设置权限）在开关开启后可以调用
  - 未知字段、非法语言与空上下文必须被拒
  - 模型失败返回 ok=False 而不是 5xx
"""

from __future__ import annotations

from typing import Any

import pytest
from rest_framework.test import APIClient

from src.apps.core.llm import views as llm_views
from src.apps.core.llm.complete import CompletionResult

pytestmark = pytest.mark.django_db


class _AssistConfig:
    """模拟 editor_assist 配置节。"""

    def __init__(self, enabled: bool = True) -> None:
        """初始化 editor_assist 配置桩（可控制开关与默认参数）。"""
        self.enable = enabled
        self.connector = ""
        self.model = ""
        self.timeout_s = 3.0
        self.debounce_s = 0.35
        self.max_prefix_lines = 60
        self.thinking_mode = "auto"


@pytest.fixture
def client() -> APIClient:
    """未认证的 API 客户端。"""
    return APIClient()


@pytest.fixture
def plain_user(db) -> Any:
    """创建一个普通登录用户（不带系统设置权限）。"""
    from src.apps.user_manager.models import User

    user, _ = User.objects.get_or_create(
        userName="completion-plain-user",
        defaults={"realName": "Completion Plain", "email": "completion@example.com"},
    )
    return user


@pytest.fixture
def auth_client(plain_user: Any) -> APIClient:
    """已登录的普通用户客户端。

    认证由项目自定义的 JWT 中间件完成（不走 DRF 的 force_authenticate），
    因此这里签发真实 access token 并通过 Authorization 头传递。
    """
    from src.util.jwtUtils import generate_access_token

    client = APIClient()
    token = generate_access_token(plain_user.id, plain_user.userName)
    client.credentials(HTTP_AUTHORIZATION=f"Bearer {token}")
    return client


@pytest.fixture
def assist_enabled(monkeypatch: pytest.MonkeyPatch) -> None:
    """让配置读取返回「已启用」的 editor_assist。"""
    class _Config:
        """仅含已启用 editor_assist 的配置替身。"""

        editor_assist = _AssistConfig(enabled=True)

    # views 以模块级绑定引用 loadConfig，patch views 的属性即可；
    # 不能 patch apps.setting.util.Config.loadConfig——URLConf 懒加载期间
    # 首次 import 会把替身永久绑进 apps.setting.api.settings，污染后续测试。
    monkeypatch.setattr(
        "src.apps.core.llm.views.loadConfig",
        lambda: _Config(),
        raising=False,
    )


@pytest.fixture
def assist_disabled(monkeypatch: pytest.MonkeyPatch) -> None:
    """让配置读取返回「已关闭」的 editor_assist。"""
    class _Config:
        """仅含已关闭 editor_assist 的配置替身。"""

        editor_assist = _AssistConfig(enabled=False)

    monkeypatch.setattr(
        "src.apps.core.llm.views.loadConfig",
        lambda: _Config(),
        raising=False,
    )


def test_anonymous_request_is_rejected(client: APIClient) -> None:
    """未登录用户不能使用补全端点。"""
    response = client.post(
        "/api/llm/complete",
        {"language": "shell", "prefix": "ls"},
        format="json",
    )
    assert response.status_code in (401, 403)


def test_disabled_switch_short_circuits(
    auth_client: APIClient,
    assist_disabled: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """开关关闭时返回 DISABLED，且绝不调用模型。"""
    called: list[int] = []
    monkeypatch.setattr(
        "src.apps.core.llm.complete.complete",
        lambda *args, **kwargs: called.append(1),
        raising=False,
    )
    response = auth_client.post(
        "/api/llm/complete",
        {"language": "shell", "prefix": "ls"},
        format="json",
    )
    assert response.status_code == 200
    assert response.json()["code"] == "DISABLED"
    assert called == []


def test_unknown_field_is_rejected(
    auth_client: APIClient,
    assist_enabled: None,
) -> None:
    """未知字段必须被拒绝，避免未经校验的数据进入服务层。"""
    response = auth_client.post(
        "/api/llm/complete",
        {"language": "shell", "prefix": "ls", "unexpected": "x"},
        format="json",
    )
    assert response.status_code == 400


def test_invalid_language_is_rejected(
    auth_client: APIClient,
    assist_enabled: None,
) -> None:
    """非法语言枚举值必须被拒绝。"""
    response = auth_client.post(
        "/api/llm/complete",
        {"language": "brainfuck", "prefix": "ls"},
        format="json",
    )
    assert response.status_code == 400


def test_blank_prefix_is_rejected(
    auth_client: APIClient,
    assist_enabled: None,
) -> None:
    """空上下文应被拒绝（没有可补全的内容）。"""
    response = auth_client.post(
        "/api/llm/complete",
        {"language": "shell", "prefix": ""},
        format="json",
    )
    assert response.status_code == 400


def test_successful_completion_for_plain_user(
    auth_client: APIClient,
    assist_enabled: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """普通登录用户（无 changeSettings）在开关开启后可以使用补全。"""
    monkeypatch.setattr(
        "src.apps.core.llm.complete.complete",
        lambda request, **kwargs: CompletionResult(
            ok=True,
            text="ls -al",
            latency_ms=12,
        ),
        raising=False,
    )
    response = auth_client.post(
        "/api/llm/complete",
        {"language": "shell", "prefix": "ls"},
        format="json",
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["ok"] is True
    assert payload["text"] == "ls -al"


def test_model_failure_returns_structured_error(
    auth_client: APIClient,
    assist_enabled: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """模型侧失败必须返回 ok=False，而不是 5xx。"""
    monkeypatch.setattr(
        "src.apps.core.llm.complete.complete",
        lambda request, **kwargs: CompletionResult(
            ok=False,
            error="upstream timeout",
            latency_ms=3000,
        ),
        raising=False,
    )
    response = auth_client.post(
        "/api/llm/complete",
        {"language": "shell", "prefix": "ls"},
        format="json",
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["ok"] is False
    assert payload["code"] == "COMPLETION_FAILED"
    assert "timeout" in payload["message"]


def test_empty_completion_is_ok(
    auth_client: APIClient,
    assist_enabled: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """模型给出空补全时仍然 ok=True，前端据此不显示幽灵文本。"""
    monkeypatch.setattr(
        "src.apps.core.llm.complete.complete",
        lambda request, **kwargs: CompletionResult(ok=True, text=""),
        raising=False,
    )
    response = auth_client.post(
        "/api/llm/complete",
        {"language": "json", "prefix": '{"a"'},
        format="json",
    )
    assert response.status_code == 200
    assert response.json()["text"] == ""
