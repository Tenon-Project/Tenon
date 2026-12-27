"""大模型（LLM）供应商管理 API 的真实请求测试。

必须走真实 URL 与 `AuthMiddleware`，不能直接调 view 函数——绕过中间件
等于绕过身份校验本身，测不出越权。

覆盖：
- 管理员完整 CRUD（创建 → 列表 → 更新 → 删除）
- 凭据永不回显（只回 has_secret）
- 乐观锁冲突（版本不匹配 → 409）
- 协议/地址/模型目录的非法输入被拒（400）
- 普通用户读、写、删、测试全部 403
- 删除后凭据也被清掉（不留孤儿密文）
"""
from __future__ import annotations

import pytest
from rest_framework.test import APIClient

from src.apps.core.llm.models import LLMProvider, LLMProviderSecret
from src.apps.user_manager.models import User
from src.util.jwtUtils import generate_access_token


def _client_for(user: User) -> APIClient:
    """构造带 JWT 的 API 客户端。

    Parameters
    ----------
    user:
        当前用户。

    Returns
    -------
    APIClient
        已带 `Authorization: Bearer` 头的客户端。
    """
    token = generate_access_token(user.id, user.userName)
    client = APIClient()
    client.credentials(HTTP_AUTHORIZATION=f"Bearer {token}")
    return client


@pytest.fixture
def admin(db):
    """超级管理员（`check_permission` 对超管直接放行）。"""
    from src.tests.security.fixtures import make_user_super_admin

    user = User.objects.create(
        userName="agent_provider_admin", password="x", passwordSalt="salt-provider-admin",
    )
    make_user_super_admin(user)
    return user


@pytest.fixture
def ordinary(db):
    """普通用户：没有任何 Agent 管理权限。"""
    return User.objects.create(
        userName="agent_provider_user", password="x", passwordSalt="salt-provider-user",
    )


def _create_payload(**overrides) -> dict[str, object]:
    """构造一份最小可用的创建请求体。"""
    payload: dict[str, object] = {
        "provider_key": "test_provider",
        "display_name": "测试供应商",
        "endpoint_type": "openai",
        "base_url": "https://api.example.com/v1",
        "api_key": "sk-test-secret-value",
        "models": [{"name": "gpt-test", "context_window": 8192, "max_output_tokens": 1024}],
        "enabled": True,
        "idempotency_key": "provider-test-1",
    }
    payload.update(overrides)
    return payload


@pytest.mark.django_db
def test_admin_can_create_list_update_and_delete_provider(admin):
    """管理员走完 CRUD 全流程，且响应永不含明文密钥。"""
    client = _client_for(admin)

    created = client.post("/api/agent/providers", _create_payload(), format="json")
    assert created.status_code == 200, created.content
    record = created.json()["data"]
    assert record["provider_key"] == "test_provider"
    assert record["endpoint_type"] == "openai"
    assert record["has_secret"] is True
    assert record["version"] == 1
    # 凭据绝不能出现在任何响应字段里。
    assert "sk-test-secret-value" not in created.content.decode()
    assert "api_key" not in record

    listed = client.get("/api/agent/providers")
    assert listed.status_code == 200
    items = listed.json()["data"]["list"]
    assert [item["provider_key"] for item in items] == ["test_provider"]
    assert "sk-test-secret-value" not in listed.content.decode()

    provider_id = record["id"]
    updated = client.put(
        f"/api/agent/providers/{provider_id}",
        {"display_name": "改名后", "expected_version": 1},
        format="json",
    )
    assert updated.status_code == 200, updated.content
    assert updated.json()["data"]["display_name"] == "改名后"
    assert updated.json()["data"]["version"] == 2

    deleted = client.delete(
        f"/api/agent/providers/{provider_id}",
        {"expected_version": 2},
        format="json",
    )
    assert deleted.status_code == 200, deleted.content
    assert deleted.json()["data"]["deleted"] is True
    assert not LLMProvider.objects.filter(provider_key="test_provider").exists()
    # 凭据必须一起清掉，否则留下一条无法归属的密文。
    assert not LLMProviderSecret.objects.filter(provider_key="test_provider").exists()


@pytest.mark.django_db
def test_provider_test_endpoint_validates_local_configuration(admin, monkeypatch):
    """连通性测试做真实上游探测：缺凭据本地拒绝，探测失败透出原因。"""
    client = _client_for(admin)
    created = client.post("/api/agent/providers", _create_payload(), format="json")
    provider_id = created.json()["data"]["id"]

    # 探测成功（mock 上游，不发真实网络请求）
    monkeypatch.setattr(
        "src.apps.agent.api.providers._probe_models",
        lambda connector_id, base_url, api_key: (True, "探测成功", [{"name": "gpt-test"}]),
    )
    ok = client.post(f"/api/agent/providers/{provider_id}/test", {}, format="json")
    assert ok.status_code == 200, ok.content
    assert ok.json()["data"]["ok"] is True

    # 探测失败时透出上游错误信息。
    monkeypatch.setattr(
        "src.apps.agent.api.providers._probe_models",
        lambda connector_id, base_url, api_key: (False, "模型列表接口返回 401", []),
    )
    failed = client.post(f"/api/agent/providers/{provider_id}/test", {}, format="json")
    assert failed.status_code == 400
    assert "401" in failed.json()["message"]

    # 抹掉凭据后必须本地拒绝，而不是发起探测。
    LLMProviderSecret.objects.filter(provider_key="test_provider").delete()
    broken = client.post(f"/api/agent/providers/{provider_id}/test", {}, format="json")
    assert broken.status_code == 400
    assert "凭据" in broken.json()["message"]


@pytest.mark.django_db
def test_provider_test_config_endpoint_probes_and_returns_models(admin, monkeypatch):
    """配置测试端点 test-config：表单当前值真实探测，api_key 留空时回退已保存凭据。"""
    client = _client_for(admin)
    created = client.post("/api/agent/providers", _create_payload(), format="json")
    assert created.status_code == 200, created.content

    captured: dict[str, str] = {}

    def _fake_probe(connector_id: str, base_url: str, api_key: str):
        """记录探测参数并返回成功的探测结果与模型列表。"""
        captured["connector_id"] = connector_id
        captured["base_url"] = base_url
        captured["api_key"] = api_key
        return True, "探测成功", [{"name": "gpt-test"}, {"name": "gpt-mini"}]

    monkeypatch.setattr("src.apps.agent.api.providers._probe_models", _fake_probe)

    # api_key 留空：回退到已保存凭据
    ok = client.post("/api/agent/providers/test-config", {
        "base_url": "https://api.example.com/v1",
        "endpoint_type": "openai",
        "provider_key": "test_provider",
    }, format="json")
    assert ok.status_code == 200, ok.content
    payload = ok.json()["data"]
    assert payload["ok"] is True
    assert [item["name"] for item in payload["models"]] == ["gpt-test", "gpt-mini"]
    assert captured["api_key"] == "sk-test-secret-value"
    assert captured["base_url"] == "https://api.example.com/v1"
    assert captured["connector_id"] == "openai-compatible"

    # 表单里填了新密钥：优先用表单值（轮换前的探测）
    monkeypatch.setattr("src.apps.agent.api.providers._probe_models", _fake_probe)
    explicit = client.post("/api/agent/providers/test-config", {
        "base_url": "https://other.example.com/v1",
        "api_key": "sk-brand-new",
    }, format="json")
    assert explicit.status_code == 200, explicit.content
    assert captured["api_key"] == "sk-brand-new"

    # api_key 与 provider_key 都为空：明确要求先填密钥
    missing = client.post("/api/agent/providers/test-config", {
        "base_url": "https://api.example.com/v1",
    }, format="json")
    assert missing.status_code == 400
    assert "密钥" in missing.json()["message"]

    # 非法地址被本地拒绝
    bad_url = client.post("/api/agent/providers/test-config", {
        "base_url": "not-a-url",
        "api_key": "sk-x",
    }, format="json")
    assert bad_url.status_code == 400


@pytest.mark.django_db
def test_provider_test_config_rejects_ordinary_user(ordinary):
    """普通用户不能触发探测（避免拿系统当 SSRF 跳板）。"""
    client = _client_for(ordinary)
    denied = client.post("/api/agent/providers/test-config", {
        "base_url": "https://api.example.com/v1",
        "api_key": "sk-x",
    }, format="json")
    assert denied.status_code == 403


@pytest.mark.django_db
def test_provider_api_key_rotation_keeps_provider_row(admin):
    """更新时填了 api_key 表示轮换；不填表示沿用。"""
    client = _client_for(admin)
    created = client.post("/api/agent/providers", _create_payload(), format="json")
    provider_id = created.json()["data"]["id"]

    # 不带 api_key：沿用原凭据，行仍可用。
    renamed = client.put(
        f"/api/agent/providers/{provider_id}",
        {"display_name": "只改名", "expected_version": 1},
        format="json",
    )
    assert renamed.status_code == 200, renamed.content
    assert renamed.json()["data"]["has_secret"] is True

    # 带 api_key：轮换，仍是同一行。
    rotated = client.put(
        f"/api/agent/providers/{provider_id}",
        {"api_key": "sk-rotated-value", "expected_version": 2},
        format="json",
    )
    assert rotated.status_code == 200, rotated.content
    assert rotated.json()["data"]["has_secret"] is True
    assert "sk-rotated-value" not in rotated.content.decode()
    assert LLMProvider.objects.filter(provider_key="test_provider").count() == 1


@pytest.mark.django_db
def test_provider_rejects_unknown_protocol(admin):
    """未注册的协议类型必须 400，不能落到某个默认协议上。"""
    client = _client_for(admin)
    response = client.post(
        "/api/agent/providers", _create_payload(endpoint_type="gemini"), format="json",
    )
    assert response.status_code == 400
    assert not LLMProvider.objects.filter(provider_key="test_provider").exists()


@pytest.mark.django_db
def test_provider_model_reasoning_roundtrip(admin):
    """模型目录的思考能力声明：档位非空即支持（派生），非法档位被拒。"""
    client = _client_for(admin)

    created = client.post("/api/agent/providers", _create_payload(models=[
        # 只声明档位，不传 supports_reasoning：由档位派生为支持
        {"name": "gpt-test", "reasoning_levels": ["low", "high", "max"]},
        {"name": "plain-model"},
    ]), format="json")
    assert created.status_code == 200, created.content
    catalog = created.json()["data"]["models"]
    reasoning = next(item for item in catalog if item["name"] == "gpt-test")
    assert reasoning["supports_reasoning"] is True
    assert reasoning["reasoning_levels"] == ["low", "high", "max"]
    plain = next(item for item in catalog if item["name"] == "plain-model")
    # 没有档位 = 不支持思考
    assert plain["supports_reasoning"] is False
    assert plain["reasoning_levels"] == []

    bad_level = client.post("/api/agent/providers", _create_payload(
        provider_key="reasoning_bad_level",
        models=[{"name": "m", "reasoning_levels": ["ultra"]}],
    ), format="json")
    assert bad_level.status_code == 400
    assert not LLMProvider.objects.filter(provider_key="reasoning_bad_level").exists()


@pytest.mark.django_db
def test_provider_rejects_unknown_fields(admin):
    """未知字段直接拒绝（RejectUnknownFieldsMixin 契约）。"""
    client = _client_for(admin)
    response = client.post(
        "/api/agent/providers", _create_payload(surprise_field="x"), format="json",
    )
    assert response.status_code == 400
    assert not LLMProvider.objects.filter(provider_key="test_provider").exists()


@pytest.mark.django_db
def test_creating_default_provider_yields_default_slot(admin):
    """库里已有默认供应商时，新建默认必须成功并抢占默认位。

    真机实测缺陷：默认位是**部分唯一索引**（同一时刻只允许一个），而此前
    实现是"先 INSERT 再清理旧默认"——INSERT 直接撞约束返回 500，用户完全
    无法把默认切到新供应商上。
    """
    client = _client_for(admin)
    first = client.post(
        "/api/agent/providers",
        _create_payload(provider_key="first_provider", is_default=True),
        format="json",
    )
    assert first.status_code == 200, first.content
    assert LLMProvider.objects.filter(provider_key="first_provider", is_default=True).exists()

    second = client.post(
        "/api/agent/providers",
        _create_payload(
            provider_key="second_provider",
            is_default=True,
            idempotency_key="provider-test-2",
        ),
        format="json",
    )
    assert second.status_code == 200, second.content

    # 默认位已让给新的，旧的仍在且不再默认（不是被删掉）。
    assert LLMProvider.objects.filter(provider_key="second_provider", is_default=True).exists()
    assert LLMProvider.objects.filter(provider_key="first_provider", is_default=False).exists()
    # 不变量：任何时刻至多一个默认。
    assert LLMProvider.objects.filter(is_default=True).count() == 1


@pytest.mark.django_db
def test_updating_to_default_takes_over_slot(admin):
    """把已有供应商改为默认时同样抢占默认位，而不是撞唯一约束。

    更新路径与新建路径踩的是同一个坑（UPDATE 也会撞部分唯一索引）。
    """
    client = _client_for(admin)
    first = client.post(
        "/api/agent/providers",
        _create_payload(provider_key="keep_provider", is_default=True),
        format="json",
    )
    assert first.status_code == 200, first.content
    second = client.post(
        "/api/agent/providers",
        _create_payload(provider_key="promote_provider", idempotency_key="provider-test-3"),
        format="json",
    )
    assert second.status_code == 200, second.content
    provider_id = (second.json().get("data") or {}).get("id")
    version = (second.json().get("data") or {}).get("version", 1)

    promoted = client.patch(
        f"/api/agent/providers/{provider_id}",
        {"is_default": True, "expected_version": version},
        format="json",
    )

    assert promoted.status_code == 200, promoted.content
    assert LLMProvider.objects.filter(provider_key="promote_provider", is_default=True).exists()
    assert LLMProvider.objects.filter(provider_key="keep_provider", is_default=False).exists()
    assert LLMProvider.objects.filter(is_default=True).count() == 1


@pytest.mark.django_db
def test_failed_default_creation_does_not_strand_no_default(admin, monkeypatch):
    """新建默认失败时不影响既有默认位（不留"没有默认供应商"的状态）。

    让位与插入同事务：插入失败要整体回滚，否则用户会遇到"默认供应商
    没了、新的也没建起来"。
    """
    from src.apps.core.llm import providers as provider_module

    client = _client_for(admin)
    first = client.post(
        "/api/agent/providers",
        _create_payload(provider_key="stable_provider", is_default=True),
        format="json",
    )
    assert first.status_code == 200, first.content

    def _boom(*_args, **_kwargs):
        """模拟仓储写行失败。"""
        raise RuntimeError("模拟写行失败")

    monkeypatch.setattr(provider_module.LLMProviderRepository, "create", staticmethod(_boom))

    # DRF 把未捕获异常转成 500 响应，不会向测试传播异常。
    response = client.post(
        "/api/agent/providers",
        _create_payload(
            provider_key="doomed_provider", is_default=True,
            idempotency_key="provider-test-4",
        ),
        format="json",
    )
    assert response.status_code == 500

    # 原默认位已回滚（仍然默认），且没有半成品供应商。
    assert LLMProvider.objects.filter(provider_key="stable_provider", is_default=True).exists()
    assert not LLMProvider.objects.filter(provider_key="doomed_provider").exists()


@pytest.mark.django_db
def test_provider_rejects_duplicate_key(admin):
    """同一 provider_key 重复创建返回 409，不覆盖既有配置。"""
    client = _client_for(admin)
    assert client.post("/api/agent/providers", _create_payload(), format="json").status_code == 200

    duplicate = client.post(
        "/api/agent/providers",
        _create_payload(idempotency_key="provider-test-2"),
        format="json",
    )
    assert duplicate.status_code == 409
    assert LLMProvider.objects.filter(provider_key="test_provider").count() == 1


@pytest.mark.django_db
def test_provider_update_rejects_stale_version(admin):
    """版本不匹配时返回 409，不做无提示的覆盖写。"""
    client = _client_for(admin)
    created = client.post("/api/agent/providers", _create_payload(), format="json")
    provider_id = created.json()["data"]["id"]

    conflict = client.put(
        f"/api/agent/providers/{provider_id}",
        {"display_name": "并发写入", "expected_version": 99},
        format="json",
    )
    assert conflict.status_code == 409
    assert LLMProvider.objects.get(pk=provider_id).display_name == "测试供应商"


@pytest.mark.django_db
def test_provider_unknown_id_returns_404(admin):
    """不存在的 ID 返回 404；非法 ID 形态也走 404 而不是 500。"""
    client = _client_for(admin)
    assert client.get("/api/agent/providers/00000000-0000-0000-0000-000000000000").status_code == 404
    assert client.get("/api/agent/providers/not-a-uuid").status_code == 404


@pytest.mark.django_db
def test_ordinary_user_cannot_read_write_or_test_providers(admin, ordinary):
    """普通用户对供应商的所有方法都 403——供应商是全局共享凭据。"""
    admin_client = _client_for(admin)
    created = admin_client.post("/api/agent/providers", _create_payload(), format="json")
    provider_id = created.json()["data"]["id"]

    client = _client_for(ordinary)
    assert client.get("/api/agent/providers").status_code == 403
    assert client.get(f"/api/agent/providers/{provider_id}").status_code == 403
    assert client.post("/api/agent/providers", _create_payload(provider_key="other"), format="json").status_code == 403
    assert client.put(
        f"/api/agent/providers/{provider_id}",
        {"display_name": "越权", "expected_version": 1},
        format="json",
    ).status_code == 403
    assert client.delete(
        f"/api/agent/providers/{provider_id}",
        {"expected_version": 1},
        format="json",
    ).status_code == 403
    assert client.post(f"/api/agent/providers/{provider_id}/test", {}, format="json").status_code == 403

    # 越权尝试不得产生任何副作用。
    provider = LLMProvider.objects.get(pk=provider_id)
    assert provider.display_name == "测试供应商"
    assert LLMProvider.objects.filter(provider_key="other").count() == 0


@pytest.mark.django_db
def test_provider_endpoints_require_authentication():
    """未认证请求被挡住，不能匿名读到供应商配置。"""
    client = APIClient()
    assert client.get("/api/agent/providers").status_code in (401, 403)