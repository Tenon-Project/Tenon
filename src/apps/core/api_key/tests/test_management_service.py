"""API Key 管理面服务层测试（management）。

直接调 service 函数（不依赖 HTTP 栈），2FA 经主系统 2FA registry 打桩
（``two_factor_registry._trigger_core_hook`` / ``user_has_two_factor``）：
- 正向：创建（write / danger 档）、轮换、吊销（幂等）、IDOR 跨创建者拒绝、
  超管可见全部、列表搜索/状态过滤/分页、调用记录过滤。
- 反向：2FA 缺失/错误 403 不泄漏细节、danger 档 subject 未绑 TOTP 明拒、
  subject 无 useAgent 明拒、风险档/限流/回跳/过期窗口非法值拒绝、
  过期时间 >90 天拒绝、吊销后轮换 409、detail/calls 不存在 404。

审计落库不复测（core 审计管线已有回归）；DB 最终状态以本文件的行级断言
为准（status/版本/缓存失效面在 keys/mcp_tokens 测试覆盖）。
"""
from __future__ import annotations

from datetime import timedelta
from types import SimpleNamespace

import pytest
from django.utils import timezone

from src.apps.core.api_key.models import ApiKey
from src.apps.core.api_key.services import management
from src.apps.core.api_key.services import keys as key_service
from src.apps.core.api_key.tests.helpers import (
    assign_user_permission,
    assign_user_role,
    make_key,
    make_user,
)
from src.apps.permission_manager.models import (
    GroupPermissionNode,
    PermissionGroup,
)
from src.apps.user_manager.models import User

pytestmark = pytest.mark.django_db


def _use_agent_subject(user, *, disable: bool = False) -> User:
    """subject 需持有 useAgent（管理面创建前置；复用测试助手）。"""
    assign_user_permission(user, "agent.use")
    return user


def _fake_request(user_dict_attrs: dict | None = None) -> SimpleNamespace:
    """审计/2FA 所需的最小请求面。

    - ``user_id``：``management`` 服务直读 ``request.user_id``；
    - ``jwt_payload``：``get_user_id_from_request`` 第一优先级属性
      （后续 ``principal.user_id`` 无 guard，必须给假 payload 短路）；
    - ``META``：审计 ``_request_context`` / 2FA ``getClientIp`` 读 REMOTE_ADDR。
    """
    user_id = int((user_dict_attrs or {}).get("user_id", 0))
    return SimpleNamespace(
        user_id=user_id,
        jwt_payload=SimpleNamespace(user_id=user_id),
        principal=None,
        META={"HTTP_USER_AGENT": "test", "REMOTE_ADDR": "127.0.0.1"},
        path="/api/api_keys/",
        request_id="",
        data={},
        validated_data={},
    )


def _super_admin_group() -> PermissionGroup:
    """建出内置 super_admin 权限组并挂通配节点。"""
    group, _ = PermissionGroup.objects.get_or_create(
        key="super_admin",
        defaults={"name": "超级管理员", "builtin": True, "weight": 1000},
    )
    GroupPermissionNode.objects.get_or_create(
        group=group,
        node="*",
        context_hash="global",
        defaults={"value": True, "contexts": {}},
    )
    return group


class TestCreate:
    """API Key 创建流程测试：正常创建、2FA 校验、subject 权限与各字段拒绝路径。"""

    def test_create_write_key_happy_path(self, db_clean_cache, stub_2fa):
        """write 档正常创建：返回明文与 client_id，DB 不落明文且认证可用。"""
        subject = make_user("subj")
        _use_agent_subject(subject)
        stub_2fa.bind(subject)
        creator = make_user("creat")
        assign_user_permission(creator, "openapi.key.manage")
        stub_2fa.bind(creator)
        stub_2fa.allow_verify(creator, "123456")
        request = _fake_request({"user_id": int(creator.pk)})
        data = management.create(
            request,
            {
                "code": "123456",
                "name": "dev-svc",
                "subject_user_id": int(subject.pk),
                "risk_max": "write",
                "rate_limit": 30,
                "rate_window_seconds": 60,
                "max_concurrent": 2,
                "expires_at": "",
                "redirect_uri": "http://127.0.0.1:9999/cb",
            },
        )
        assert data["key"].startswith("sk_sm_")
        assert data["client_id"].startswith("mcpk_")
        row = ApiKey.objects.get(pk=data["id"])
        assert row.is_active and not row.is_expired
        assert row.risk_max == "write" and row.rate_limit == 30
        assert row.max_concurrent == 2
        assert row.redirect_uri == "http://127.0.0.1:9999/cb"
        # 明文只出现在返回里；DB 无明文。
        assert data["key"] not in (row.key_hash, row.key_prefix, row.client_id)
        # 轮换/吊销/认证行为与 keys 服务层一致（旧哈希无残留缓存）。
        cred = key_service.authenticate(data["key"])
        assert cred is not None and cred.client_id == data["client_id"]

    def test_create_danger_key_requires_bound_subject_totp(self, db_clean_cache, stub_2fa):
        """danger 档要求 subject 已绑定 TOTP：未绑定明拒，绑定后通过。"""
        subject = make_user("subj")  # 未绑定 TOTP
        _use_agent_subject(subject)
        creator = make_user("creat")
        assign_user_permission(creator, "openapi.key.manage")
        stub_2fa.bind(creator)
        stub_2fa.allow_verify(creator, "123456")
        request = _fake_request({"user_id": int(creator.pk)})
        with pytest.raises(management.ManagementError) as e:
            management.create(
                request,
                {
                    "code": "123456",
                    "name": "danger-key",
                    "subject_user_id": int(subject.pk),
                    "risk_max": "danger",
                    "redirect_uri": "http://127.0.0.1:9999/cb",
                },
            )
        assert e.value.code == "SUBJECT_TWO_FACTOR_REQUIRED"
        # 绑定后同一请求通过。
        stub_2fa.bind(subject)
        data = management.create(
            request,
            {
                "code": "123456",
                "name": "danger-key",
                "subject_user_id": int(subject.pk),
                "risk_max": "danger",
                "redirect_uri": "http://127.0.0.1:9999/cb",
            },
        )
        row = ApiKey.objects.get(pk=data["id"])
        assert row.risk_max == "danger"

    def test_create_requires_two_factor_code(self, db_clean_cache, stub_2fa):
        """创建者未绑定 2FA 时缺验证码被拒（403，不泄漏细节）。"""
        subject = make_user("subj")
        _use_agent_subject(subject)
        creator = make_user("creat")
        assign_user_permission(creator, "openapi.key.manage")
        request = _fake_request({"user_id": int(creator.pk)})
        with pytest.raises(management.ManagementError) as e:
            management.create(
                request,
                {
                    "code": "",
                    "name": "no-2fa",
                    "subject_user_id": int(subject.pk),
                    "risk_max": "write",
                    "redirect_uri": "http://127.0.0.1:9999/cb",
                },
            )
        assert e.value.code == "TWO_FACTOR_REQUIRED" and e.value.http_status == 403

    def test_create_invalid_code_rejected_without_detail_leak(self, db_clean_cache, stub_2fa):
        """2FA 码错误被拒且不泄漏细节，Key 未落库。"""
        subject = make_user("subj")
        _use_agent_subject(subject)
        creator = make_user("creat")
        assign_user_permission(creator, "openapi.key.manage")
        stub_2fa.bind(creator)  # 已绑定但码错误
        request = _fake_request({"user_id": int(creator.pk)})
        with pytest.raises(management.ManagementError) as e:
            management.create(
                request,
                {
                    "code": "000000",
                    "name": "bad-code",
                    "subject_user_id": int(subject.pk),
                    "risk_max": "write",
                    "redirect_uri": "http://127.0.0.1:9999/cb",
                },
            )
        assert e.value.code == "TWO_FACTOR_INVALID"
        assert ApiKey.objects.count() == 0

    def test_create_rejects_subject_without_use_agent(self, db_clean_cache, stub_2fa):
        """subject 无 useAgent 权限时创建被拒，避免静默陷阱。"""
        subject = make_user("subj")  # 无 useAgent
        creator = make_user("creat")
        assign_user_permission(creator, "openapi.key.manage")
        stub_2fa.bind(creator)
        stub_2fa.allow_verify(creator, "123456")
        request = _fake_request({"user_id": int(creator.pk)})
        with pytest.raises(management.ManagementError) as e:
            management.create(
                request,
                {
                    "code": "123456",
                    "name": "silent-trap",
                    "subject_user_id": int(subject.pk),
                    "risk_max": "write",
                    "redirect_uri": "http://127.0.0.1:9999/cb",
                },
            )
        assert e.value.code == "SUBJECT_USE_AGENT_REQUIRED"
        assert ApiKey.objects.count() == 0

    @pytest.mark.parametrize(
        "mutate",
        [
            lambda p: p.update(risk_max="bogus"),
            lambda p: p.update(rate_limit=0),
            lambda p: p.update(rate_limit=601),
            lambda p: p.update(rate_window_seconds=0),
            lambda p: p.update(max_concurrent=17),
            lambda p: p.update(name="x"),
            lambda p: p.update(subject_user_id=0),
            lambda p: p.update(redirect_uri="x"),
        ],
    )
    def test_create_invalid_fields_rejected(self, db_clean_cache, stub_2fa, mutate):
        """风险档、限流、回跳、名称与 subject 等非法值逐项拒绝。"""
        subject = make_user("subj")
        _use_agent_subject(subject)
        creator = make_user("creat")
        assign_user_permission(creator, "openapi.key.manage")
        stub_2fa.allow_verify(creator, "123456")
        request = _fake_request({"user_id": int(creator.pk)})
        payload = {
            "code": "123456",
            "name": "dev-svc",
            "subject_user_id": int(subject.pk),
            "risk_max": "write",
            "redirect_uri": "http://127.0.0.1:9999/cb",
        }
        mutate(payload)
        with pytest.raises(management.ManagementError):
            management.create(request, payload)

    def test_create_expired_window_beyond_90d_rejected(self, db_clean_cache, stub_2fa):
        """过期时间超过 90 天窗口被拒。"""
        subject = make_user("subj")
        _use_agent_subject(subject)
        creator = make_user("creat")
        assign_user_permission(creator, "openapi.key.manage")
        stub_2fa.bind(creator)
        stub_2fa.allow_verify(creator, "123456")
        request = _fake_request({"user_id": int(creator.pk)})
        far = (timezone.now() + timedelta(days=120)).isoformat()
        with pytest.raises(management.ManagementError) as e:
            management.create(
                request,
                {
                    "code": "123456",
                    "name": "long-exp",
                    "subject_user_id": int(subject.pk),
                    "risk_max": "write",
                    "redirect_uri": "http://127.0.0.1:9999/cb",
                    "expires_at": far,
                },
            )
        assert e.value.code == "INVALID_EXPIRES"

    def test_create_disabled_subject_rejected_404(self, db_clean_cache, stub_2fa):
        """subject 已禁用时创建被拒（404，不暴露存在性）。"""
        subject = make_user("subj")
        _use_agent_subject(subject)
        subject.disable = True
        subject.save(update_fields=["disable"])
        creator = make_user("creat")
        assign_user_permission(creator, "openapi.key.manage")
        stub_2fa.bind(creator)
        stub_2fa.allow_verify(creator, "123456")
        request = _fake_request({"user_id": int(creator.pk)})
        with pytest.raises(management.ManagementError) as e:
            management.create(
                request,
                {
                    "code": "123456",
                    "name": "disabled-subj",
                    "subject_user_id": int(subject.pk),
                    "risk_max": "write",
                    "redirect_uri": "http://127.0.0.1:9999/cb",
                },
            )
        assert e.value.code == "INVALID_SUBJECT" and e.value.http_status == 404


class TestListDetailIdor:
    """列表、详情与调用历史测试：创建者隔离、超管可见性与 IDOR 拒绝。"""

    def _two_creators(self, stub_2fa):
        """创建两个持有 openapi.key.manage 权限的创建者用户。"""
        creator_a = make_user("ca")
        creator_b = make_user("cb")
        assign_user_permission(creator_a, "openapi.key.manage")
        assign_user_permission(creator_b, "openapi.key.manage")
        return creator_a, creator_b

    def test_creator_only_sees_own_keys(self, db_clean_cache, stub_2fa):
        """普通创建者列表只见自己创建的 Key。"""
        creator_a, creator_b = self._two_creators(stub_2fa)
        subj_a, subj_b = make_user("sa"), make_user("sb")
        _use_agent_subject(subj_a)
        _use_agent_subject(subj_b)
        key_a, _ = make_key(subject=subj_a, creator=creator_a, name="key-a")
        key_b, _ = make_key(subject=subj_b, creator=creator_b, name="key-b")
        request_a = _fake_request({"user_id": int(creator_a.pk)})
        listing = management.list_keys(request_a)
        assert listing["total"] == 1
        got = {r["id"] for r in listing["items"]}
        assert got == {str(key_a.pk)}  # 看不到 creator_b 的 key

    def test_super_admin_sees_all_keys(self, db_clean_cache, stub_2fa):
        """超级管理员可见全部 Key 且归属字段完整。"""
        creator_a, creator_b = self._two_creators(stub_2fa)
        subj_a, subj_b = make_user("sa"), make_user("sb")
        _use_agent_subject(subj_a)
        _use_agent_subject(subj_b)
        make_key(subject=subj_a, creator=creator_a)
        make_key(subject=subj_b, creator=creator_b)
        admin = make_user("admin")
        assign_user_role(admin, _super_admin_group())
        listing = management.list_keys(_fake_request({"user_id": int(admin.pk)}))
        assert listing["total"] == 2
        # 超管可见他人创建者归属的凭据归属字段仍在。
        assert {r["creator_user_id"] for r in listing["items"]} == {
            int(creator_a.pk), int(creator_b.pk)
        }

    def test_list_search_and_status_filter(self, db_clean_cache, stub_2fa):
        """列表搜索、状态过滤、分页与公开行不含敏感字段。"""
        creator_a, _ = self._two_creators(stub_2fa)
        subj = make_user("subj")
        _use_agent_subject(subj)
        k1, _ = make_key(subject=subj, creator=creator_a, name="prod-edge")
        k2, _ = make_key(subject=subj, creator=creator_a, name="staging")
        k2.is_active = False
        k2.save(update_fields=["is_active", "updated_at"])
        request = _fake_request({"user_id": int(creator_a.pk)})
        assert management.list_keys(request, q="prod")["total"] == 1
        assert management.list_keys(request, status="revoked")["total"] == 1
        assert management.list_keys(request, status="active")["total"] == 1
        listing = management.list_keys(request, page=1, page_size=1)
        assert listing["total"] == 2 and len(listing["items"]) == 1
        # 行内永不出现 hash/明文。
        row = management.key_to_public(k1)
        assert "hash" not in row and "key" not in {c.lower() for c in row}
        assert row["status"] == "active"
        revoked_row = management.key_to_public(k2)
        assert revoked_row["status"] == "revoked"

    def test_detail_cross_creator_idor_rejected_403(self, db_clean_cache, stub_2fa):
        """跨创建者查看详情被拒（403）。"""
        creator_a, creator_b = self._two_creators(stub_2fa)
        subj = make_user("subj")
        _use_agent_subject(subj)
        key, _ = make_key(subject=subj, creator=creator_a)
        with pytest.raises(management.ManagementError) as e:
            management.detail(_fake_request({"user_id": int(creator_b.pk)}), str(key.pk))
        assert e.value.code == "FORBIDDEN" and e.value.http_status == 403

    def test_detail_not_found_404(self, db_clean_cache, stub_2fa):
        """详情查询不存在的 Key 返回 404。"""
        credential = make_user("none")
        with pytest.raises(management.ManagementError) as e:
            management.detail(_fake_request({"user_id": int(credential.pk)}), "0" * 32)
        assert e.value.code == "NOT_FOUND" and e.value.http_status == 404

    def test_call_history_idor_scoped_by_client_and_permission(self, db_clean_cache, stub_2fa):
        """调用历史按创建者与 client_id 双重隔离，跨创建者访问被拒。"""
        from src.apps.agent.models import AgentToolCall

        creator_a, creator_b = self._two_creators(stub_2fa)
        subj = make_user("subj")
        _use_agent_subject(subj)
        key_a, _ = make_key(subject=subj, creator=creator_a)
        key_b, _ = make_key(subject=subj, creator=creator_b)
        AgentToolCall.objects.create(
            tool_name="cluster_stop",
            operation_id="ops.stop",
            risk_level="danger",
            status="success",
            user=subj,
            metadata={"mcp_client_id": key_a.client_id, "mcp_task_id": "t-a"},
        )
        AgentToolCall.objects.create(
            tool_name="list_nodes",
            operation_id="node.list",
            risk_level="read",
            status="success",
            user=subj,
            metadata={"mcp_client_id": key_b.client_id, "mcp_task_id": "t-b"},
        )
        rows_a = management.call_history(_fake_request({"user_id": int(creator_a.pk)}), str(key_a.pk))
        assert len(rows_a) == 1 and rows_a[0]["tool_name"] == "cluster_stop"
        rows_b = management.call_history(_fake_request({"user_id": int(creator_b.pk)}), str(key_b.pk))
        assert len(rows_b) == 1 and rows_b[0]["tool_name"] == "list_nodes"
        with pytest.raises(management.ManagementError):
            management.call_history(
                _fake_request({"user_id": int(creator_b.pk)}), str(key_a.pk)
            )


class TestRotateRevoke:
    """轮换与吊销测试：2FA 校验、版本递增、缓存失效、幂等与 IDOR 拒绝。"""

    def test_rotate_happy_path_and_cache_invalidation(self, db_clean_cache, stub_2fa):
        """轮换成功：新明文可用、旧明文立即失效、版本号递增。"""
        creator_a, _ = make_user("ca"), None
        assign_user_permission(creator_a, "openapi.key.manage")
        subj = make_user("subj")
        _use_agent_subject(subj)
        key, plain_old = make_key(subject=subj, creator=creator_a)
        stub_2fa.bind(creator_a)
        stub_2fa.allow_verify(creator_a, "654321")
        request = _fake_request({"user_id": int(creator_a.pk)})
        data = management.rotate(request, str(key.pk), "654321")
        assert data["key"].startswith("sk_sm_") and data["key"] != plain_old
        key.refresh_from_db()
        assert key.is_active and key.version >= 1
        # 旧明文立即失效；新明文可用。
        assert key_service.authenticate(plain_old) is None
        assert key_service.authenticate(data["key"]) is not None

    def test_rotate_invalid_2fa_rejected_key_untouched(self, db_clean_cache, stub_2fa):
        """2FA 码错误时轮换被拒且 Key 版本号不变。"""
        creator_a = make_user("ca")
        assign_user_permission(creator_a, "openapi.key.manage")
        subj = make_user("subj")
        _use_agent_subject(subj)
        key, _ = make_key(subject=subj, creator=creator_a)
        version_before = key.version
        stub_2fa.bind(creator_a)
        request = _fake_request({"user_id": int(creator_a.pk)})
        with pytest.raises(management.ManagementError) as e:
            management.rotate(request, str(key.pk), "999999")
        assert e.value.code == "TWO_FACTOR_INVALID"
        key.refresh_from_db()
        assert key.version == version_before

    def test_rotate_revoked_key_rejected_409(self, db_clean_cache, stub_2fa):
        """已吊销的 Key 拒绝轮换（409）。"""
        creator_a = make_user("ca")
        assign_user_permission(creator_a, "openapi.key.manage")
        subj = make_user("subj")
        _use_agent_subject(subj)
        key, _ = make_key(subject=subj, creator=creator_a, active=False)
        stub_2fa.bind(creator_a)
        stub_2fa.allow_verify(creator_a, "111111")
        request = _fake_request({"user_id": int(creator_a.pk)})
        with pytest.raises(management.ManagementError) as e:
            management.rotate(request, str(key.pk), "111111")
        assert e.value.code == "KEY_REVOKED" and e.value.http_status == 409

    def test_rotate_cross_creator_idor_rejected(self, db_clean_cache, stub_2fa):
        """跨创建者轮换被拒（FORBIDDEN）。"""
        creator_a, creator_b = make_user("ca"), make_user("cb")
        assign_user_permission(creator_a, "openapi.key.manage")
        assign_user_permission(creator_b, "openapi.key.manage")
        subj = make_user("subj")
        _use_agent_subject(subj)
        key, _ = make_key(subject=subj, creator=creator_a)
        stub_2fa.bind(creator_b)
        stub_2fa.allow_verify(creator_b, "222222")
        with pytest.raises(management.ManagementError) as e:
            management.rotate(_fake_request({"user_id": int(creator_b.pk)}), str(key.pk), "222222")
        assert e.value.code == "FORBIDDEN"

    def test_revoke_invalidates_key_tokens_audit_writes(self, db_clean_cache, stub_2fa):
        """吊销后派生 token 立即失效，二次吊销幂等。"""
        from src.apps.core.api_key.services import mcp_tokens as tokens

        creator_a = make_user("ca")
        assign_user_permission(creator_a, "openapi.key.manage")
        subj = make_user("subj")
        _use_agent_subject(subj)
        key, _ = make_key(subject=subj, creator=creator_a)
        token = tokens.issue_token(
            client_id=key.client_id, subject_user_id=key.subject_user_id,
            username=subj.userName, scope_str="mcp:read mcp:write", ttl_minutes=60,
            key_version=int(key.version),
        )
        assert tokens.parse_token(token).client_id == key.client_id
        assert management.revoke(_fake_request({"user_id": int(creator_a.pk)}), str(key.pk)) is True
        key.refresh_from_db()
        assert not key.is_active
        # base token 立即失效；二次吊销幂等。
        with pytest.raises(tokens.McpTokenError):
            tokens.parse_token(token)
        assert management.revoke(_fake_request({"user_id": int(creator_a.pk)}), str(key.pk)) is True

    def test_revoke_cross_creator_idor_rejected(self, db_clean_cache, stub_2fa):
        """跨创建者吊销被拒（FORBIDDEN）且 Key 仍活跃。"""
        creator_a, creator_b = make_user("ca"), make_user("cb")
        assign_user_permission(creator_a, "openapi.key.manage")
        assign_user_permission(creator_b, "openapi.key.manage")
        subj = make_user("subj")
        _use_agent_subject(subj)
        key, _ = make_key(subject=subj, creator=creator_a)
        with pytest.raises(management.ManagementError) as e:
            management.revoke(_fake_request({"user_id": int(creator_b.pk)}), str(key.pk))
        assert e.value.code == "FORBIDDEN"
        key.refresh_from_db()
        assert key.is_active
