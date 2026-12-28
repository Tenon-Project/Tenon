"""F1 小插件 YAML 瘦身迁移的契约测试。

验证已迁移到代码声明的 plugin_hooks / plugin_apis / database_models
等段不再残留在 plugin.yaml 中，且仍可通过 Hook 注册表暴露。
"""
from pathlib import Path
import importlib.util
import sys
import warnings

import pytest
import yaml

from src.apps.plugin.core.loader import PluginLoader
from src.apps.plugin.permissions import get_manifest_permission_names
from src.plugin_sdk.hook_registry import HookDefinitions, HookRegistry


ROOT = Path(__file__).resolve().parents[3] / "plugins"
YAML_DECLARED_BUSINESS_FIELDS = frozenset({"database_models"})


def _plugin_dir(plugin_id: str) -> Path:
    """按新布局解析插件目录：家族组成员位于 <family>/<plugin_id>/，其余平铺。"""
    for family in ("training", "captcha", "oauth2", "message"):
        if plugin_id.startswith(family + "-"):
            return ROOT / family / plugin_id
    return ROOT / plugin_id


F1_SMALL_PLUGIN_EXPECTATIONS = {
    "2fa-totp": {
        "migrated_keys": ("database_models", "plugin_hooks"),
        "database_models": {
            "UserTotpBinding": {
                "table": "bindings",
                "fields": {"user_id", "secret", "confirmed", "version", "idempotency_key", "created_at"},
                "index": "twofa_totp_user_confirmed_idx",
            },
        },
        "plugin_hooks": {
            "user_state": "返回指定用户是否已绑定 TOTP。",
            "bind_start": "生成 TOTP 密钥和二维码。",
            "bind_confirm": "校验并确认 TOTP 绑定。",
            "verify": "校验 TOTP 动态口令。",
            "unbind": "删除当前用户 TOTP 绑定。",
            "challenge": "TOTP 无需主动发送 Challenge。",
        },
    },
    "auth-email-code": {
        "migrated_keys": ("database_models", "plugin_hooks"),
        "database_models": {
            "UserEmailCodeBinding": {
                "table": "bindings",
                "fields": {"user_id", "email", "confirmed", "version", "idempotency_key", "created_at"},
                "index": "auth_email_2fa_user_confirmed_idx",
            },
        },
        "plugin_hooks": {
            "status": "返回邮箱验证码插件是否可用。",
            "send": "发送指定用途的一次性邮箱验证码。",
            "verify": "校验指定用途的一次性邮箱验证码。",
            "user_state": "返回指定用户是否已绑定邮箱验证码。",
            "bind_start": "发送绑定邮箱验证码。",
            "bind_confirm": "校验并确认邮箱验证码绑定。",
            "unbind": "删除当前用户邮箱验证码绑定。",
            "challenge": "发送登录、操作或解绑使用的邮箱验证码。",
        },
    },
    # agent-embedding-openai-compatible / agent-memory-milvus：随插件版
    # Agent 系统下线（宿主 apps/agent 记忆为纯 DB 实现，无向量依赖），
    # 三个 LLM 连接器插件（openai-compatible / anthropic-compatible /
    # openai-responses）也已内置为宿主适配器 apps/core/llm/adapters.py，
    # 均不再作为插件存在，因此不在此表的覆盖范围内。
    "captcha-hcaptcha": {
        "migrated_keys": ("plugin_hooks",),
        "plugin_hooks": {"verify": "验证 hCaptcha token。"},
    },
    "captcha-recaptcha": {
        "migrated_keys": ("plugin_hooks",),
        "plugin_hooks": {"verify": "验证 Google reCAPTCHA token。"},
    },
    "captcha-tencent": {
        "migrated_keys": ("plugin_hooks",),
        "plugin_hooks": {"verify": "验证腾讯云验证码 ticket 和 randstr。"},
    },
    "captcha-traditional": {
        "migrated_keys": ("plugin_hooks",),
        "plugin_hooks": {
            "challenge": "生成传统图形验证码 Challenge。",
            "verify": "验证传统图形验证码答案。",
        },
    },
    "captcha-turnstile": {
        "migrated_keys": ("plugin_hooks",),
        "plugin_hooks": {"verify": "验证 Cloudflare Turnstile token。"},
    },
    "message-aliyun-sms": {
        "migrated_keys": ("plugin_hooks",),
        "plugin_hooks": {"message_channel": "提供阿里云短信消息渠道描述和发送能力。"},
    },
    "message-smtp": {
        "migrated_keys": ("plugin_hooks",),
        "plugin_hooks": {"message_channel": "提供 SMTP 邮件消息渠道描述、投递和连接测试能力。"},
    },
    "message-wecom": {
        "migrated_keys": ("plugin_hooks",),
        "plugin_hooks": {"message_channel": "提供企业微信消息渠道描述和发送能力。"},
    },
    "oauth2-github": {
        "migrated_keys": ("plugin_apis",),
        "plugin_apis": {"get_provider_definition": "返回 GitHub OAuth2 服务商定义。"},
    },
    "oauth2-google": {
        "migrated_keys": ("plugin_apis",),
        "plugin_apis": {"get_provider_definition": "返回 Google OAuth2 服务商定义。"},
    },
    "oauth2-microsoft": {
        "migrated_keys": ("plugin_apis",),
        "plugin_apis": {"get_provider_definition": "返回 Microsoft OAuth2 服务商定义。"},
    },
}


def _load_raw_manifest(plugin_id: str) -> dict:
    """读取插件未经加载器处理的原始 YAML 清单。"""
    plugin_dir = _plugin_dir(plugin_id)
    return yaml.safe_load((plugin_dir / "plugin.yaml").read_text(encoding="utf-8")) or {}


def _effective_hook_manifest(plugin_id: str) -> tuple[dict, dict]:
    """返回插件类的 Hook 声明清单与合并后的生效清单。"""
    loader = PluginLoader()
    plugin_dir = _plugin_dir(plugin_id)
    manifest = loader.load_manifest(str(plugin_dir))
    plugin_class = loader._find_plugin_class(
        plugin_id,
        str(plugin_dir / "backend"),
        manifest,
        sandbox_disabled=False,
        permissions=get_manifest_permission_names(manifest),
    )
    hook_defs = getattr(plugin_class, "_hook_definitions", HookDefinitions())
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        effective = HookRegistry.merge_with_yaml(hook_defs, manifest, plugin_id)
    return HookRegistry.to_manifest_dict(hook_defs), effective


def _load_backend_as_standalone_test_module(plugin_id: str):
    """以独立模块方式加载插件 backend 包，验证可脱离宿主导入。"""
    backend_path = _plugin_dir(plugin_id) / "backend" / "__init__.py"
    module_name = f"{plugin_id.replace('-', '_')}_backend_for_f1_tests"
    sys.modules.pop(module_name, None)
    spec = importlib.util.spec_from_file_location(module_name, backend_path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("plugin_id,expectation", F1_SMALL_PLUGIN_EXPECTATIONS.items())
def test_f1_small_plugins_keep_migrated_sections_out_of_yaml(plugin_id, expectation):
    """已迁移段不残留于 YAML（api_version 2 的加载期声明除外）。"""
    raw = _load_raw_manifest(plugin_id)

    for key in expectation["migrated_keys"]:
        if key in YAML_DECLARED_BUSINESS_FIELDS and raw.get("api_version") == 2:
            assert raw.get(key), f"{plugin_id}:{key} must remain a load-time declaration"
            continue
        assert key not in raw


@pytest.mark.parametrize("plugin_id,expectation", F1_SMALL_PLUGIN_EXPECTATIONS.items())
def test_f1_small_plugins_expose_migrated_sections_through_hooks(plugin_id, expectation, monkeypatch):
    """迁移段经 Hook 注册表完整暴露：名称、描述与可调用 handler。"""
    monkeypatch.setenv("PLUGIN_SECRET_MASTER_KEY", "test-f1-plugin-cache-key")
    hook_manifest, effective = _effective_hook_manifest(plugin_id)

    for key in ("plugin_hooks", "plugin_apis"):
        expected = expectation.get(key)
        if expected is None:
            continue

        hook_items = hook_manifest.get(key) or []
        effective_items = effective.get(key) or []
        hook_by_name = {item["name"]: item for item in hook_items}
        effective_by_name = {item["name"]: item for item in effective_items}

        assert set(hook_by_name) == set(expected)
        assert set(effective_by_name) == set(expected)
        for name, description in expected.items():
            if description is not None:
                assert hook_by_name[name]["description"] == description
                assert effective_by_name[name]["description"] == description
            else:
                assert hook_by_name[name].get("description", "") == ""
                assert effective_by_name[name].get("description", "") == ""
            assert callable(effective_by_name[name]["handler"])

    expected_routes = expectation.get("api_routes")
    if expected_routes:
        hook_routes = {item["path"]: item for item in hook_manifest.get("api_routes") or []}
        effective_routes = {item["path"]: item for item in effective.get("api_routes") or []}
        assert set(hook_routes) == set(expected_routes)
        assert set(effective_routes) == set(expected_routes)
        for path, expected_route in expected_routes.items():
            route_def = effective_routes[path]
            assert route_def["methods"] == expected_route["methods"]
            assert route_def["required_permission"] == expected_route["required_permission"]
            assert callable(route_def["handler"])

    expected_models = expectation.get("database_models")
    if expected_models:
        hook_models = {item["name"]: item for item in hook_manifest.get("database_models") or []}
        effective_models = {item["name"]: item for item in effective.get("database_models") or []}
        assert set(effective_models) == set(expected_models)
        if _load_raw_manifest(plugin_id).get("api_version") == 2:
            assert hook_models == {}
        else:
            assert set(hook_models) == set(expected_models)
        for name, expected_model in expected_models.items():
            model_def = effective_models[name]
            assert model_def["table"] == expected_model["table"]
            assert set(model_def["fields"]) == expected_model["fields"]
            assert any(
                index.get("name") == expected_model["index"]
                for index in model_def.get("indexes") or []
            )


@pytest.mark.parametrize("plugin_id", F1_SMALL_PLUGIN_EXPECTATIONS)
def test_f1_small_plugins_still_support_standalone_backend_imports(plugin_id):
    """插件 backend 仍可作为独立模块导入。"""
    module = _load_backend_as_standalone_test_module(plugin_id)

    assert module is not None
