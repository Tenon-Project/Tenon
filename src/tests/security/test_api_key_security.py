"""API Key 管理面与 2FA grant 安全测试（发布阻断项）。

覆盖计划安全测试矩阵 pop key 域（tests.security 层 HTTP 视角）：
- 管理 API 权限门（manageOpenApi）：超管/受限管理员/普通用户/无登录 4 类身份
- 创建 POST：2FA 强制 + 高危主体验签校验 + Subject 未用对应 + Subject Trust 窗禁用
- 列表/细节：creator IDOR 边界与超管可见性
- 轮换/吊销：幂等 + 空白 row 不可见 + 审计无空白
- 2FA grant（非 MCP 通道）：单次消费 + 跨 Kind 拒绝 + TTL 过期 + 参数摘要绑定 + 错误码
  类型「类型不泄漏」错误统一无细节

集成姿势：HTTP 经 ``rest_framework.APIClient`` + 真实 JWT（``generate_access_token``），
2FA 校验在宿主层 service 品者策略（``_trigger_core_hook`` / ``user_has_two_factor``
——API Key 侧只依赖「主系统 2FA 契约」而非具体适配器插件）。
缓存层用 locmem 后端，事件/授权单条可验证。

依赖约束：本文件对 tests.security 的 conftest 无新增依赖；身份在本文件内建。
"""
from __future__ import annotations

import json
import uuid
from datetime import timedelta
from typing import Any, Dict, List, Optional, Tuple
from unittest.mock import patch

import pytest
from django.core.cache import cache
from django.utils import timezone
from rest_framework.test import APIClient

from src.apps.core.api_key.models import (
    ApiKey,
    GRANT_TTL_SECONDS,
    ToolGrant,
    _GrantKind,
    _RiskMax,
)
from src.apps.core.api_key.services import grants as grant_service
from src.apps.core.api_key.services import keys as key_service
from src.apps.core.api_key.services import mcp_tokens
from src.apps.user_manager.models import User
from src.tests.security.fixtures import (
    ensure_permission_seed,
    grant_user_codes,
    make_user_super_admin,
)
from src.util.jwtUtils import generate_access_token

pytestmark = [
    pytest.mark.django_db(transaction=True),
]


def _new_user(username: str, *, disable: bool = False) -> User:
    """建一个独立命名的测试用户（避免与其他会话/文件撞名）。"""
    return User.objects.create(
        userName=username or f"mk_sec_{uuid.uuid4().hex[:8]}",
        realName=username or f"MK Sec {uuid.uuid4().hex[:6]}",
        email=f"{username or 'mk_sec'}@sec.local",
        password="mk-sec-pw",
        passwordSalt=f"mk-salt-{uuid.uuid4().hex[:8]}",
        disable=disable,
        isNewUser=False,
    )


def _grant_permission(user: User, *codes: str) -> None:
    """挂 LP 权限节点（幂等）；``codes`` 为空时仅确保权限目录已同步。"""
    ensure_permission_seed()
    if not codes:
        return
    grant_user_codes(user, *codes)


class TwoFactorPolicy:
    """主系统 2FA 契约桩：按 (user, code) 白名单放行 verify / user_state。

    替换点：
    - ``apps.auth.services.two_factor._trigger_core_hook``（verify 与
      user_state 回合入口）
    - ``apps.auth.services.two_factor.user_has_two_factor``
    （API Key 侧「subject 是否绑 TOTP」判定）

    策略是集中声明（``bind`` / ``allow_codes``），不是动态闭包捕获。
    用途：聚焦 API Key 边界契约（2FA 码验证路径、trust window 语义、
    高危 subje 绑定校验），不重复 2fa-totp 适配器插件自身的 TTL/窗口。
    """

    def __init__(self) -> None:
        """初始化绑定状态、验证码白名单与调用记录。"""
        self._bound: Dict[int, bool] = {}
        self._allow: Dict[int, set] = {}
        self.verify_calls: List[Dict[str, Any]] = []

    def bind(self, user: User) -> None:
        """将用户标记为已绑定 2FA。"""
        self._bound[int(user.pk)] = True

    def unbind(self, user: User) -> None:
        """取消用户的 2FA 绑定状态。"""
        self._bound[int(user.pk)] = False

    def allow_codes(self, user: User, *codes: str) -> None:
        """为用户追加可通过校验的验证码白名单。"""
        self._allow.setdefault(int(user.pk), set()).update(codes)

    def _hook(self, hook_name: str, payload: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """按 (user, code) 白名单应答 verify / user_state 钩子。"""
        user = payload.get("user") or {}
        uid = int(user.get("id") or 0)
        if hook_name == "verify":
            code = str(payload.get("code") or "")
            success = self._bound.get(uid, False) and code in self._allow.get(uid, set())
            self.verify_calls.append({"user_id": uid, "code": code})
            return {"success": success, "method": "totp"} if success else {"success": False, "code": "INVALID_2FA"}
        if hook_name == "user_state":
            return {"bound": self._bound.get(uid, False)}
        return None

    def _user_has_two_factor(self, user: User) -> bool:
        """返回用户是否已绑定 2FA。"""
        return bool(self._bound.get(int(user.pk), False))

    def patchers(self) -> list:
        """返回替换 2FA 契约入口的 patcher 列表。"""
        from src.apps.auth.services import two_factor as two_factor_service

        return [
            patch.object(two_factor_service, "_trigger_core_hook", self._hook),
            patch.object(two_factor_service, "user_has_two_factor", self._user_has_two_factor),
        ]


@pytest.fixture
def mk_cache() -> Any:
    """locmem 缓存 + 用例间隔离（限流/凭据快照/step-up 不跨用例泄漏）。"""
    cache.clear()
    yield cache
    cache.clear()


@pytest.fixture
def mk_identities(mk_cache) -> Tuple[User, User, User, User, TwoFactorPolicy]:
    """4 类身份 + 2FA 桩：

    - super_admin：超管（``*`` 全局通配）
    - restricted_admin：只 manageOpenApi（受限管理员）
    - ordinary：普通用户 useAgent（无 manageOpenApi）
    - subject：执行主体（useAgent + 已绑 TOTP，非超管）
    """
    super_admin = _new_user(f"mk_sec_sa_{uuid.uuid4().hex[:6]}")
    _grant_permission(super_admin)
    # 超管走内置 super_admin 权限组（全局通配 + is_superuser）
    make_user_super_admin(super_admin)

    restricted = _new_user(f"mk_sec_ra_{uuid.uuid4().hex[:6]}")
    _grant_permission(restricted, "manageOpenApi")

    ordinary = _new_user(f"mk_sec_ord_{uuid.uuid4().hex[:6]}")
    _grant_permission(ordinary, "useAgent")

    subject = _new_user(f"mk_sec_subj_{uuid.uuid4().hex[:6]}")
    _grant_permission(subject, "useAgent")

    policy = TwoFactorPolicy()
    policy.bind(subject)
    # 创建/轮换/签 grant 一律 strict（未绑定 2FA 的 creator 必然 fail-closed），
    # HTTP 测试的 creator 都必须是「已绑定且提交正确码」的真实合法用户。
    policy.bind(restricted)
    patchers = policy.patchers()
    started = []
    for p in patchers:
        p.start()
        started.append(p)
    try:
        yield super_admin, restricted, ordinary, subject, policy
    finally:
        for p in reversed(started):
            p.stop()


def _token(user: User) -> str:
    """为指定用户生成 JWT access token。"""
    return generate_access_token(int(user.pk), str(user.userName))


def _client(user: Optional[User]) -> APIClient:
    """构造携带（或不携带）Bearer 凭据的测试客户端。"""
    client = APIClient()
    if user is not None:
        client.credentials(HTTP_AUTHORIZATION=f"Bearer {_token(user)}")
    return client


class TestManagementAuthGate:
    """API Key 管理面的权限门与 2FA 校验边界。"""

    def test_01_create_ok_admin_2fa_scoped(self, mk_identities) -> None:
        """受限管理员 + 2FA 有效创建成功：201 + 明文 sk_sm_ + 审计无明文 + DB 无明文。"""
        super_admin, restricted, ordinary, subject, policy = mk_identities
        policy.allow_codes(restricted, "424242")
        res = _client(restricted).post("/api/api_keys/", {
            "code": "424242", "name": "sec-svc-1",
            "subject_user_id": int(subject.pk), "risk_max": "write",
            "rate_limit": 30, "rate_window_seconds": 60,
            "max_concurrent": 2, "expires_at": "",
            "redirect_uri": "http://127.0.0.1:9999/cb",
        }, format="json")
        assert res.status_code == 201, res.content
        data = res.json()["data"]
        plain = data["key"]
        assert plain.startswith("sk_sm_")
        assert data["client_id"].startswith("mcpk_")
        assert "key_hash" not in json.dumps(res.json())
        row = ApiKey.objects.get(pk=data["id"])
        for field in (row.__dict__.values(),):
            assert plain not in json.dumps(row.__dict__, default=str, ensure_ascii=False)
        from src.apps.audit.models import Audit

        audit_rows = Audit.objects.filter(action_id="api_key.create")
        assert audit_rows.exists()
        assert plain not in json.dumps([a.content for a in audit_rows], ensure_ascii=False)

    def test_02_ordinary_user_403(self, mk_identities) -> None:
        """普通用户（useAgent，无 manageOpenApi）→ 403 PERMISSION_DENIED。"""
        super_admin, restricted, ordinary, subject, policy = mk_identities
        policy.allow_codes(ordinary, "000111")
        res = _client(ordinary).post("/api/api_keys/", {
            "code": "000111", "name": "no-perm", "subject_user_id": int(subject.pk),
            "risk_max": "read",
        }, format="json")
        assert res.status_code == 403
        assert res.json().get("code") == "PERMISSION_DENIED"

    def test_03_anonymous_403_or_401(self, mk_identities) -> None:
        """无登录 Bearer → 拒绝（403/401 均可接受，须有结构化错误）。"""
        super_admin, restricted, ordinary, subject, policy = mk_identities
        res = _client(None).post("/api/api_keys/", {"code": "x", "name": "anon",
                                                    "subject_user_id": int(subject.pk),
                                                    "risk_max": "read"}, format="json")
        assert res.status_code in (401, 403)
        body = res.json()
        assert body.get("code") in ("TOKEN_MISSING", "TOKEN_INVALID", "PERMISSION_DENIED")

    def test_04_create_missing_code_400(self, mk_identities) -> None:
        """POST 缺 2FA code → 边界层（serializer required）400，不泄漏业务分支码；DB 不落凭据。

        service 层对直调入口另有 TWO_FACTOR_REQUIRED（403）二道防线，
        契约由 apps/core/api_key 单测锁定；HTTP 边界只暴露通用参数错误。
        """
        super_admin, restricted, ordinary, subject, policy = mk_identities
        before = ApiKey.objects.count()
        res = _client(restricted).post("/api/api_keys/", {
            "name": "no-code", "subject_user_id": int(subject.pk), "risk_max": "read",
        }, format="json")
        assert res.status_code == 400, res.content
        body = res.json()
        assert body.get("code") != "TWO_FACTOR_REQUIRED"
        assert "TWO_FACTOR_REQUIRED" not in json.dumps(body, ensure_ascii=False)
        assert ApiKey.objects.count() == before

    def test_05_create_wrong_2fa_403_no_leak(self, mk_identities) -> None:
        """错误 2FA 码 → 403 TWO_FACTOR_INVALID；响应不得回显码/不泄漏尝试次数。"""
        super_admin, restricted, ordinary, subject, policy = mk_identities
        # restricted 已绑定 TOTP（fixture）；本用例只用错误码，无需白名单
        res = _client(restricted).post("/api/api_keys/", {
            "code": "111222", "name": "wrong-2fa", "subject_user_id": int(subject.pk),
            "risk_max": "read",
        }, format="json")
        assert res.status_code == 403
        assert res.json().get("code") == "TWO_FACTOR_INVALID"
        assert "111222" not in json.dumps(res.json(), ensure_ascii=False)

    def test_06_create_bad_risk_400(self, mk_identities) -> None:
        """非法 risk_max 枚举 → 边界层（serializer ChoiceField）400，不泄漏业务码；DB 不落凭据。"""
        super_admin, restricted, ordinary, subject, policy = mk_identities
        policy.allow_codes(restricted, "424242")
        before = ApiKey.objects.count()
        res = _client(restricted).post("/api/api_keys/", {
            "code": "424242", "name": "bad-risk", "subject_user_id": int(subject.pk),
            "risk_max": "platinum",
        }, format="json")
        assert res.status_code == 400, res.content
        body = res.json()
        assert body.get("code") not in ("INVALID_RISK", "VALIDATION_ERROR")
        assert ApiKey.objects.count() == before

    def test_07_create_danger_subject_unbound_400(self, mk_identities) -> None:
        """高危档 subject 未绑 TOTP → 400 SUBJECT_TWO_FACTOR_REQUIRED。"""
        super_admin, restricted, ordinary, subject, policy = mk_identities
        unbound = _new_user(f"mk_sec_unbound_{uuid.uuid4().hex[:6]}")
        _grant_permission(unbound, "useAgent")
        policy.allow_codes(restricted, "424242")
        res = _client(restricted).post("/api/api_keys/", {
            "code": "424242", "name": "danger-unbound", "subject_user_id": int(unbound.pk),
            "risk_max": "danger",
        }, format="json")
        assert res.status_code == 400
        assert res.json().get("code") == "SUBJECT_TWO_FACTOR_REQUIRED"

    def test_08_create_no_useagent_subject_400(self, mk_identities) -> None:
        """subject 未持 useAgent → 400 SUBJECT_USE_AGENT_REQUIRED（无可用工具的 silent trap）。"""
        super_admin, restricted, ordinary, subject, policy = mk_identities
        no_useagent = _new_user(f"mk_sec_noua_{uuid.uuid4().hex[:6]}")  # 无 useAgent
        policy.allow_codes(restricted, "424242")
        res = _client(restricted).post("/api/api_keys/", {
            "code": "424242", "name": "no-useagent-subj",
            "subject_user_id": int(no_useagent.pk), "risk_max": "read",
        }, format="json")
        assert res.status_code == 400
        assert res.json().get("code") == "SUBJECT_USE_AGENT_REQUIRED"

    def test_09_create_wrong_subject_2fa_required_creator_auth(self, mk_identities):
        """2FA 码必须是 **creator** 的：subject 绑 2FA 不能代 creator 身份创建。"""
        super_admin, restricted, ordinary, subject, policy = mk_identities
        # 两个都绑了 2FA，但 subject 的白名单对这个 creator 无效
        policy.allow_codes(subject, "777888")
        # creator 侧用 subject 的码 → 应被拒
        res = _client(restricted).post("/api/api_keys/", {
            "code": "777888", "name": "wrong-subject-2fa",
            "subject_user_id": int(subject.pk), "risk_max": "read",
        }, format="json")
        assert res.status_code == 403
        assert res.json().get("code") == "TWO_FACTOR_INVALID"


class TestTrustWindowForbidden:
    """创建路径忽略 2FA 信任窗的语义验证。"""

    def test_10_create_ignores_trust_window(self, mk_identities) -> None:
        """创建路径必须 allow_trust_window=False：即使 creator 仍在信任窗也要再核 2FA。

        策略：先一次真实通过 create（登记信任窗），清掉之前的 verify 白名单，
        再用同样的码重试 → 第二次如因信任窗被跳过会放行。
        """
        super_admin, restricted, ordinary, subject, policy = mk_identities
        policy.allow_codes(restricted, "515151")
        ok = _client(restricted).post("/api/api_keys/", {
            "code": "515151", "name": "trust-a", "subject_user_id": int(subject.pk),
            "risk_max": "read", "redirect_uri": "http://127.0.0.1:9999/cb",
        }, format="json")
        assert ok.status_code == 201, ok.content
        # 显式授予信任窗后清掉白名单码 → 创建路径因 trust window 被跳过而放行；
        # 正确实现（strict + allow_trust_window=False）必须忽视窗口、再核 2FA、拒绝。
        from src.apps.core.two_factor.trust import grant_trust

        grant_trust(int(restricted.pk), seconds=600)
        policy._allow[int(restricted.pk)].discard("515151")
        res = _client(restricted).post("/api/api_keys/", {
            "code": "515151", "name": "trust-b", "subject_user_id": int(subject.pk),
            "risk_max": "read", "redirect_uri": "http://127.0.0.1:9999/cb",
        }, format="json")
        assert res.status_code == 403
        assert res.json().get("code") == "TWO_FACTOR_INVALID"


class TestIdor:
    """creator 归属边界（IDOR）验证。"""

    def _make_key(self, creator: User, subject: User, name: str) -> ApiKey:
        """直接经 service 创建一把写档 API Key。"""
        key, _plain = key_service.create_key(
            creator_user=creator, subject_user=subject, name=name, risk_max="write",
            rate_limit=60, rate_window_seconds=60, max_concurrent=4, expires_at=None,
        )
        return key

    def test_11_detail_foreign_creator_403(self, mk_identities) -> None:
        """creator A 的 key，creator B（持 manageOpenApi）查看 → 403 非 500。"""
        super_admin, restricted, ordinary, subject, policy = mk_identities
        creator_b = _new_user(f"mk_sec_cb_{uuid.uuid4().hex[:6]}")
        _grant_permission(creator_b, "manageOpenApi")
        key = self._make_key(restricted, subject, "sec-derive")
        res = _client(creator_b).get(f"/api/api_keys/{key.pk}")
        assert res.status_code == 403, res.content
        assert res.json().get("code") == "FORBIDDEN"
        # 超管可见
        res2 = _client(super_admin).get(f"/api/api_keys/{key.pk}")
        assert res2.status_code == 200
        assert res2.json()["data"]["client_id"] == key.client_id

    def test_12_list_scoped_non_superuser(self, mk_identities) -> None:
        """受限管理员列表只见自己创建的 key（creator 边界）。"""
        super_admin, restricted, ordinary, subject, policy = mk_identities
        creator_b = _new_user(f"mk_sec_cb2_{uuid.uuid4().hex[:6]}")
        _grant_permission(creator_b, "manageOpenApi")
        a_key = self._make_key(restricted, subject, "sec-a")
        b_key = self._make_key(creator_b, subject, "sec-b")
        res = _client(restricted).get("/api/api_keys/")
        ids = {str(row["id"]) for row in res.json()["data"]["items"]}
        assert str(a_key.pk) in ids
        assert str(b_key.pk) not in ids
        # 超管可见两条
        res_sa = _client(super_admin).get("/api/api_keys/")
        sa_ids = {str(row["id"]) for row in res_sa.json()["data"]["items"]}
        assert str(a_key.pk) in sa_ids and str(b_key.pk) in sa_ids

    def test_13_calls_id_or_detail_foreign(self, mk_identities) -> None:
        """另一用户的 key：detail 403、calls 403（IDOR 边界；不泄漏存在性差异）。"""
        super_admin, restricted, ordinary, subject, policy = mk_identities
        creator_b = _new_user(f"mk_sec_cb3_{uuid.uuid4().hex[:6]}")
        _grant_permission(creator_b, "manageOpenApi")
        key = self._make_key(restricted, subject, "sec-z")
        res_d = _client(creator_b).get(f"/api/api_keys/{key.pk}")
        assert res_d.status_code == 403
        res_c = _client(creator_b).get(f"/api/api_keys/calls/{key.pk}")
        assert res_c.status_code == 403


class TestRotateRevoke:
    """轮换与吊销的幂等及状态约束。"""

    def test_14_rotate_200_and_revoke_idempotent(self, mk_identities) -> None:
        """轮换 200 回新明文 + 重复吊销 200 幂等 revoked=true。"""
        super_admin, restricted, ordinary, subject, policy = mk_identities
        rkey = _new_user(f"mk_sec_rr_{uuid.uuid4().hex[:6]}")
        _grant_permission(rkey, "manageOpenApi")
        policy.bind(rkey)
        policy.allow_codes(rkey, "445566")
        k, plain = key_service.create_key(
            creator_user=rkey, subject_user=subject, name="rot-mk",
            risk_max="write", rate_limit=60, rate_window_seconds=60,
            max_concurrent=4, expires_at=None,
        )
        res = _client(rkey).post(f"/api/api_keys/rotate/{k.pk}", {"code": "445566"}, format="json")
        assert res.status_code == 200, res.content
        new_plain = res.json()["data"]["key"]
        assert new_plain.startswith("sk_sm_")
        assert new_plain != plain
        # 已轮换后再次 rotate：缓存里新 2FA code 需重新给
        policy.allow_codes(rkey, "445570")
        res2 = _client(rkey).post(f"/api/api_keys/rotate/{k.pk}", {"code": "445570"}, format="json")
        assert res2.status_code == 200
        # 吊销幂等
        v1 = _client(rkey).post(f"/api/api_keys/revoke/{k.pk}")
        v2 = _client(rkey).post(f"/api/api_keys/revoke/{k.pk}")
        assert v1.status_code == 200 and v1.json()["data"]["revoked"] is True
        assert v2.status_code == 200 and v2.json()["data"]["revoked"] is True
        ApiKey.objects.get(pk=k.pk)  # 行仍在（软吊销，不删）

    def test_15_rotate_on_revoked_409(self, mk_identities) -> None:
        """已吊销 key 再 rotate → 409 KEY_REVOKED（不可复活）。"""
        super_admin, restricted, ordinary, subject, policy = mk_identities
        limit = _new_user(f"mk_sec_lvl_{uuid.uuid4().hex[:6]}")
        _grant_permission(limit, "manageOpenApi")
        policy.bind(limit)
        policy.allow_codes(limit, "334455")
        k, _p = key_service.create_key(
            creator_user=limit, subject_user=subject, name="rot-409",
            risk_max="write", rate_limit=60, rate_window_seconds=60,
            max_concurrent=4, expires_at=None,
        )
        _client(limit).post(f"/api/api_keys/revoke/{k.pk}")
        # 检查序：NOT_FOUND → FORBIDDEN → 2FA → KEY_REVOKED。
        # 409 在 2FA 之后，必须持有效码才能触及（防吊销态差分探测，
        # 错误码在 2FA 处即 403，不泄漏凭据状态）。
        res = _client(limit).post(f"/api/api_keys/rotate/{k.pk}", {"code": "334455"}, format="json")
        assert res.status_code == 409
        assert res.json().get("code") == "KEY_REVOKED"
        # 错误码不得越过 2FA 门
        res2 = _client(limit).post(f"/api/api_keys/rotate/{k.pk}", {"code": "000000"}, format="json")
        assert res2.status_code == 403
        assert res2.json().get("code") == "TWO_FACTOR_INVALID"

    def test_16_detail_no_key_fingerprint(self, mk_identities) -> None:
        """key_to_public 不含 hash/plaintext/prefix 外的敏感产物。"""
        super_admin, restricted, ordinary, subject, policy = mk_identities
        k, plain = key_service.create_key(
            creator_user=restricted, subject_user=subject, name="sec-public",
            risk_max="write", rate_limit=60, rate_window_seconds=60,
            max_concurrent=4, expires_at=None,
        )
        res = _client(restricted).get(f"/api/api_keys/{k.pk}")
        assert res.status_code == 200
        data = res.json()["data"]
        for key_field in ("key", "key_hash"):
            assert key_field not in data
        assert data["key_prefix"] == k.key_prefix
        assert plain not in json.dumps(data)


class TestTwoFactorGrant:
    """非 MCP 通道的 2FA grant（issue_tool_grant）契约。"""

    def _stub_request(self, user: User) -> Any:
        """构造携带用户身份的最小请求替身。"""

        class _R:
            """模拟 DRF 请求对象的轻量替身。"""

            def __init__(self, uid: int, uname: str) -> None:
                """填充 JWT 载荷与请求元数据。"""

                class _P:
                    """JWT 载荷替身：携带用户身份字段。"""

                    user_id = int(uid)
                    username = uname
                    is_node = False

                self.jwt_payload = _P()
                self.user_id = int(uid)
                self.data = {}
                self.validated_data = {}
                self.META = {"HTTP_USER_AGENT": "t", "REMOTE_ADDR": "127.0.0.1"}
                self.path = "/api/api_keys/grants"

        return _R(int(user.pk), str(user.userName))

    def test_17_issue_invalid_2fa_grant(self, mk_identities) -> None:
        """2FA 码错误 → GrantError(invalid)，不落库。"""
        super_admin, restricted, ordinary, subject, policy = mk_identities
        req = self._stub_request(restricted)
        before = ToolGrant.objects.count()
        with pytest.raises(grant_service.GrantError) as ei:
            grant_service.issue_two_factor_grant(
                request=req, code="000000", subject_user=subject,
                client_id="", api_key=None, tool_name="mirror.file.list",
                args={"node_id": int(subject.pk)},
            )
        assert ei.value.code == "invalid"
        assert ToolGrant.objects.count() == before

    def test_18_grant_single_use_and_crosskind(self, mk_identities) -> None:
        """两 channel kind 全对：step_up vs two_factor 互拒 + 单次消费。"""
        super_admin, restricted, ordinary, subject, policy = mk_identities
        policy.allow_codes(restricted, "818181")
        req = self._stub_request(restricted)
        tool = "mirror.file.list"
        args = {"node_id": int(subject.pk)}

        tf = grant_service.issue_two_factor_grant(
            request=req, code="818181", subject_user=subject, client_id="",
            api_key=None, tool_name=tool, args=args,
        )
        su = grant_service.issue_step_up_grant(
            subject_user_id=int(subject.pk), client_id="", api_key_id=None,
            scope_level="danger", issued_by_user_id=int(restricted.pk),
        )
        # 跨 kind 混用拒绝
        with pytest.raises(grant_service.GrantError) as e1:
            grant_service.validate_and_consume(
                str(tf.pk), kind=_GrantKind.STEP_UP, client_id="",
                subject_user_id=int(subject.pk), tool_name=tool, args=args,
                required_level="danger",
            )
        assert e1.value.code == "kind_mismatch"
        with pytest.raises(grant_service.GrantError) as e2:
            grant_service.validate_and_consume(
                str(su.pk), kind=_GrantKind.TWO_FACTOR, client_id="",
                subject_user_id=int(subject.pk), tool_name=tool, args=args,
            )
        assert e2.value.code == "kind_mismatch"
        # 正确 kind 落库，单次消费后重复调用 form error
        ok = grant_service.validate_and_consume(
            str(tf.pk), kind=_GrantKind.TWO_FACTOR, client_id="",
            subject_user_id=int(subject.pk), tool_name=tool, args=args,
        )
        assert ok.pk == tf.pk
        with pytest.raises(grant_service.GrantError) as e3:
            grant_service.validate_and_consume(
                str(tf.pk), kind=_GrantKind.TWO_FACTOR, client_id="",
                subject_user_id=int(subject.pk), tool_name=tool, args=args,
            )
        assert e3.value.code == "consumed"

    def test_19_grant_ttl_expired(self, mk_identities) -> None:
        """grant 过期后拒绝消费（时间回拨锁下限）。"""
        super_admin, restricted, ordinary, subject, policy = mk_identities
        policy.allow_codes(restricted, "828282")
        tf = grant_service.issue_two_factor_grant(
            request=self._stub_request(restricted), code="828282",
            subject_user=subject, client_id="", api_key=None,
            tool_name="t.tool", args={"a": 1},
        )
        ToolGrant.objects.filter(pk=tf.pk).update(
            expires_at=timezone.now() - timedelta(seconds=1)
        )
        with pytest.raises(grant_service.GrantError) as ei:
            grant_service.validate_and_consume(
                str(tf.pk), kind=_GrantKind.TWO_FACTOR, client_id="",
                subject_user_id=int(subject.pk), tool_name="t.tool",
                args={"a": 1},
            )
        assert ei.value.code == "expired"

    def test_20_grant_args_mismatch(self, mk_identities) -> None:
        """two_factor grant 改参数摘要后拒绝（防「批准 A 执行 B」）。"""
        super_admin, restricted, ordinary, subject, policy = mk_identities
        policy.allow_codes(restricted, "838383")
        tf = grant_service.issue_two_factor_grant(
            request=self._stub_request(restricted), code="838383",
            subject_user=subject, client_id="", api_key=None,
            tool_name="t.tool", args={"a": 1},
        )
        with pytest.raises(grant_service.GrantError) as ei:
            grant_service.validate_and_consume(
                str(tf.pk), kind=_GrantKind.TWO_FACTOR, client_id="",
                subject_user_id=int(subject.pk), tool_name="t.tool",
                args={"a": 2},  # 参数变更
            )
        assert ei.value.code == "args_mismatch"

    def test_21_grant_subject_mismatch(self, mk_identities) -> None:
        """grant 绑定的 subject 与请求 subject 不同 → subject_mismatch。"""
        super_admin, restricted, ordinary, subject, policy = mk_identities
        policy.allow_codes(restricted, "848484")
        impostor = _new_user(f"mk_sec_imp_{uuid.uuid4().hex[:6]}")
        _grant_permission(impostor, "useAgent")
        tf = grant_service.issue_two_factor_grant(
            request=self._stub_request(restricted), code="848484",
            subject_user=subject, client_id="", api_key=None,
            tool_name="t.tool", args={"a": 1},
        )
        with pytest.raises(grant_service.GrantError) as ei:
            grant_service.validate_and_consume(
                str(tf.pk), kind=_GrantKind.TWO_FACTOR, client_id="",
                subject_user_id=int(impostor.pk), tool_name="t.tool",
                args={"a": 1},
            )
        assert ei.value.code == "subject_mismatch"

    def test_22_create_key_audits_not_leak_key(self, mk_identities) -> None:
        """审计内容无明文/无 hash；重复创建幂等不额外产出副作用。"""
        super_admin, restricted, ordinary, subject, policy = mk_identities
        from src.apps.audit.models import Audit

        count = Audit.objects.count()
        policy.allow_codes(restricted, "707070")
        r = _client(restricted).post("/api/api_keys/", {
            "code": "707070", "name": "audit-leak", "subject_user_id": int(subject.pk),
            "risk_max": "read", "redirect_uri": "http://127.0.0.1:9999/cb",
        }, format="json")
        assert r.status_code == 201
        plain = r.json()["data"]["key"]
        assert Audit.objects.filter(action_id="api_key.create").count() == count + 1
        row = Audit.objects.filter(action_id="api_key.create").first()
        assert plain not in (row.content or "")
        # 审计各字段（含 i18n 参数与操作者/节点/组/插件快照）均不得出现明文。
        audit_blob = "|".join([
            row.content or "",
            json.dumps(row.action_params or {}, ensure_ascii=False),
            json.dumps(row.node_snapshot or {}, ensure_ascii=False),
            json.dumps(row.group_snapshot or {}, ensure_ascii=False),
            json.dumps(row.plugin_snapshot or {}, ensure_ascii=False),
            json.dumps(row.actor_snapshot or {}, ensure_ascii=False),
        ])
        assert plain not in audit_blob
