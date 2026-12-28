"""验证码 registry 对服务商 ``required`` 语义的尊重。

插件可以用 ``required=False`` 声明本次不需要作答（测试环境跳过校验、或
服务商自身判定放行）。宿主若把该值覆盖成必填，登录页会继续拦人，插件侧
的任何跳过开关都失效。
"""
from __future__ import annotations

from typing import Any

import pytest

from src.apps.core.captcha.registry import CaptchaRegistry


def _provider() -> dict[str, Any]:
    """构造传统验证码服务商的声明字典。"""
    return {"id": "traditional", "type": "traditional", "enabled": True}


def _stub_challenge(
    monkeypatch: pytest.MonkeyPatch,
    challenge: dict[str, Any],
) -> CaptchaRegistry:
    """把 registry 的 challenge 生成替换成固定返回值。"""
    registry = CaptchaRegistry()
    monkeypatch.setattr(
        registry,
        "_public_challenge",
        lambda provider, error="": dict(challenge),
    )
    return registry


def test_required_false_from_provider_skips_verification(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """服务商声明无需作答时，登录不应被要求提供验证码。"""
    registry = _stub_challenge(monkeypatch, {"id": "traditional", "required": False, "image": ""})
    result = registry._captcha_required(_provider())
    assert result == {"required": False, "verified": True, "provider": "traditional"}


def test_required_true_from_provider_still_blocks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """默认路径仍然要求验证码。"""
    registry = _stub_challenge(
        monkeypatch,
        {"id": "traditional", "required": True, "image": "data:image/svg+xml;base64,x"},
    )
    result = registry._captcha_required(_provider())
    assert result["required"] is True
    assert result["verified"] is False
    assert result["code"] == "CAPTCHA_REQUIRED"


def test_provider_error_stays_blocking_even_if_required_false(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """服务商异常必须阻断，不能被 required=False 掩盖成放行。"""
    registry = _stub_challenge(
        monkeypatch,
        {"id": "traditional", "required": False, "provider_error": True},
    )
    result = registry._captcha_required(_provider())
    assert result["required"] is True
    assert result["code"] == "CAPTCHA_PROVIDER_ERROR"
