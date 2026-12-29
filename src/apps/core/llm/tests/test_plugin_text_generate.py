"""插件文本生成网关的最终用户模型授权测试。"""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest
from src.apps.core.llm import text_generate_service as service
from src.apps.core.llm.models import LLMModelGrant
from src.apps.core.llm.providers import LLMProviderCredentialService, LLMProviderRepository, validate_models
from src.apps.core.plugin_services.contracts import PluginInvocationIdentity
from src.apps.permission_manager.models import PermissionGroup
from src.apps.user_manager.models import User
from src.plugin_sdk.system.llm_generate import GenerateTextRequest
from src.tests.security.fixtures import grant_user_codes


def identity(source, user_id):
    """构造插件调用身份：固定客户端标识与提交标识，来源与用户可控。"""
    return PluginInvocationIdentity("sample-text-client", user_id, (), "commit-test", source)


@pytest.fixture
def model(monkeypatch):
    """伪造模型构建与 Agent：记录调用并断言工具参数不泄漏。"""
    calls = []
    def build(*args, **kwargs):
        """记录模型构建调用并返回占位模型对象。"""
        calls.append(("build", args, kwargs))
        return SimpleNamespace(model=object())
    class Agent:
        """伪造 pydantic_ai Agent：断言不携带工具并返回固定文本。"""

        def __init__(self, _model, **kwargs):
            """构造时校验 kwargs 中不含 tools。"""
            assert "tools" not in kwargs

        async def run(self, prompt, **kwargs):
            """记录运行调用并返回固定输出文本。"""
            calls.append(("run", prompt, kwargs))
            return SimpleNamespace(output="Accurate title")
    monkeypatch.setattr(service, "resolve_provider", lambda: SimpleNamespace(provider_key="example", model_name="default"))
    monkeypatch.setattr(service, "build_model", build)
    monkeypatch.setattr("pydantic_ai.Agent", Agent)
    return calls


@pytest.mark.django_db
def test_final_user_model_grant_exact_and_revoked(model):
    """最终用户模型授权须精确匹配模型名，改名或吊销后立即拒绝。"""
    allowed = User.objects.create(userName="allowed", password="x", passwordSalt="allowed")
    other = User.objects.create(userName="denied", password="x", passwordSalt="denied")
    grant_user_codes(allowed, "useAgent", group_key="editor_grant")
    grant_user_codes(other, "useAgent", group_key="other_grant")
    group = PermissionGroup.objects.get(key="editor_grant")
    grant = LLMModelGrant.objects.create(role=group, provider_key="example", model_name="default")
    request = GenerateTextRequest(prompt="synthetic diff", instructions="No tools", max_chars=120)
    assert not service._generate_text(identity("http", other.id), request).ok
    assert not model
    result = service._generate_text(identity("http", allowed.id), request)
    assert result.ok and result.text == "Accurate title"
    assert model[0] == ("build", ("example", "default"), {"purpose": "plugin_text_generate"})
    assert model[1][2] == {"model_settings": {"max_tokens": 128}}
    model.clear()
    grant.model_name = "different"
    grant.save(update_fields=["model_name"])
    assert not service._generate_text(identity("http", allowed.id), request).ok
    assert not model


@pytest.mark.django_db
def test_final_user_missing_or_disabled_is_denied(model):
    """用户缺失或已禁用时最终用户路径必须拒绝，不得回退系统默认。"""
    user = User.objects.create(userName="disabled", password="x", passwordSalt="disabled", disable=True)
    req = GenerateTextRequest(prompt="synthetic diff")
    assert not service._generate_text(identity("http", user.id), req).ok
    assert not service._generate_text(identity("http", None), req).ok
    assert not model


def test_worker_still_uses_system_default_without_final_user(model):
    """worker 来源（无最终用户）仍使用系统默认模型与凭证。"""
    req = GenerateTextRequest(prompt="synthetic task name")
    assert service._generate_text(identity("worker", None), req).ok
    assert model == [("build", (), {"purpose": "plugin_text_generate"}), ("run", req.prompt, {})]


@pytest.mark.django_db
def test_real_gateway_sends_one_bounded_no_tool_http_request():
    """用真实适配器/治理/LLM 客户端对本地协议夹具发起一次有界无工具 HTTP 请求。"""
    captured = []
    class Handler(BaseHTTPRequestHandler):
        """本地协议夹具：接收 chat/completions 请求并返回合成响应。"""

        def do_POST(self):
            """处理 POST 请求：记录请求内容，按提示词返回合成补全或协议错误。"""
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            captured.append({"path": self.path, "auth": self.headers.get("Authorization"), "body": body})
            if body["messages"][-1]["content"] == "simulate protocol error":
                response = {"error": {"message": "fixture unavailable", "type": "invalid_request_error"}}
                self.send_response(400)
            else:
                response = {
                    "id": "chatcmpl-test", "object": "chat.completion", "created": 1,
                    "model": "synthetic-model",
                    "choices": [{"index": 0, "finish_reason": "stop",
                                 "message": {"role": "assistant", "content": "Change output wording"}}],
                    "usage": {"prompt_tokens": 20, "completion_tokens": 4, "total_tokens": 24},
                }
                self.send_response(200)
            raw = json.dumps(response).encode()
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
        def log_message(self, *args):
            """静默请求日志，避免干扰测试输出。"""
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        actor = User.objects.create(userName="protocol_actor", password="x", passwordSalt="protocol_actor")
        key = "local-protocol-fixture"
        LLMProviderCredentialService.store(key, "fixture-only-key")
        LLMProviderRepository.create(
            provider_key=key, display_name="Local protocol fixture",
            connector_id="openai-compatible", base_url=f"http://127.0.0.1:{server.server_port}/v1",
            is_default=True, enabled=True,
            models=validate_models([{"id": "synthetic-model", "name": "synthetic-model",
                                    "display_name": "Fixture", "enabled": True}]),
            secret_key=key,
        )
        request = GenerateTextRequest(prompt="-hello\n+world", instructions="Summarize diff, no tools",
                                      max_chars=120, timeout_seconds=5)
        result = service._generate_text(identity("http", actor.id), request)
        assert result.ok and result.text == "Change output wording", result.error
        assert len(captured) == 1
        call = captured[0]
        assert call["path"] == "/v1/chat/completions" and call["auth"] == "Bearer fixture-only-key"
        body = call["body"]
        assert body["model"] == "synthetic-model"
        assert body.get("max_completion_tokens", body.get("max_tokens")) == 128
        assert not body.get("tools")
        assert any(message["content"] == request.prompt for message in body["messages"])
        failed = service._generate_text(
            identity("http", actor.id),
            GenerateTextRequest(prompt="simulate protocol error", timeout_seconds=5),
        )
        assert not failed.ok and not failed.text
        assert len(captured) == 2
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
