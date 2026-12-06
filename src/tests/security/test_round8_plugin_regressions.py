import base64
import hashlib
import hmac
import importlib.util
from pathlib import Path

from django.test import SimpleTestCase
import yaml


def _load_backend(plugin_id: str):
    """双根定位插件 backend 入口并加载：内置根（平铺 + 分组嵌套）优先，外置根兜底。"""
    repo_root = Path(__file__).resolve().parents[3]
    candidates = [
        repo_root / "src/plugins" / plugin_id / "backend" / "__init__.py",
        *sorted((repo_root / "src/plugins").glob(f"*/{plugin_id}/backend/__init__.py")),
        repo_root / "plugins" / plugin_id / "backend" / "__init__.py",
    ]
    backend_path = next((p for p in candidates if p.exists()), None)
    if backend_path is None:
        raise FileNotFoundError(f"插件 backend 不存在: {plugin_id}")
    spec = importlib.util.spec_from_file_location(
        f"tests_{plugin_id.replace('-', '_')}",
        backend_path.resolve(),
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Round8PluginRegressionTests(SimpleTestCase):
    def test_feishu_sign_uses_secret_as_hmac_key_with_empty_message(self):
        module = _load_backend("message-feishu")
        expected = base64.b64encode(
            hmac.new(b"1700000000\nsecret", b"", digestmod=hashlib.sha256).digest()
        ).decode("utf-8")

        self.assertEqual(
            module.FeishuMessageChannelPlugin._sign("1700000000", "secret"),
            expected,
        )

    def test_approval_ai_score_parser_ignores_model_version_numbers(self):
        from src.apps.core.approval.services.ai_assessor import _parse_response_content

        parsed = _parse_response_content(
            "model gpt-4.0 says risk_score: 0.8 because dangerous",
            "openai:gpt-4.0",
        )

        self.assertFalse(parsed.error)
        self.assertEqual(parsed.risk_score, 0.8)

    def test_message_wecom_mentions_mobile_list_is_password_config(self):
        manifest = yaml.safe_load(
            Path("src/plugins/message/message-wecom/plugin.yaml").read_text(encoding="utf-8")
        )
        settings_by_key = {item["key"]: item for item in manifest["settings"]}

        self.assertEqual(
            settings_by_key["mentioned_mobile_list"]["ui"]["component"],
            "password",
        )
