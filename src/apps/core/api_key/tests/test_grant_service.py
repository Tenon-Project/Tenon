"""非 MCP 通道 2FA grant 窄端点（``POST /api/api_keys/grants/``）安全测试。

服务层直调 ``management.issue_grant``（与 ``ApiKeyGrantAPIView`` 视图的一比一
转发边界一致，视图仅做登录 + 序列化；本文件锁服务侧安全语义）：

- 自授权：请求者 = 执行主体，无法代第三方向其签 grant（无 subject_user 入参，
  主体恒取 ``request.user_id``——越权代授的入口从 API 形状上不存在）；
- 工具可用权前置：``tool_name`` 必须在请求者当前 ``available_tools`` 目录内，
  否则 ``TOOL_FORBIDDEN``（403，不泄漏工具名存在性）；
- TOTP 严格模式：``verify_otp_for_request(strict=True, allow_trust_window=False)``，
  未绑定 2FA 一律 fail-closed（403 不区分"未绑定/码错"）；
- 产物：``ToolGrant(kind=two_factor)``, ``args_hash`` 绑参数、10min TTL、单次用途。
"""
from __future__ import annotations

import pytest

from src.apps.core.api_key.models import _GrantKind, ToolGrant
from src.apps.core.api_key.services import management
from src.apps.core.api_key.tests.helpers import (
    assign_user_permission,
    make_key,
    make_user,
)

pytestmark = pytest.mark.django_db


def _subject_request(user_id: int):
    """issue_grant/metadata 助手需读 ``request.user_id`` 的最小请求面。"""
    from types import SimpleNamespace

    return SimpleNamespace(
        user_id=user_id,
        jwt_payload=SimpleNamespace(user_id=user_id),
        principal=None,
        META={"HTTP_USER_AGENT": "test", "REMOTE_ADDR": "127.0.0.1"},
        path="/api/api_keys/grants/",
        request_id="",
        data={},
        validated_data={},
    )


def _read_tool_name() -> str:
    """取一个无额外权限码门槛、目录恒在的只读工具名（供 subject 签 grant）。"""
    from src.apps.agent.services.tool_catalog import live_tools

    for spec in live_tools("full_access"):
        if spec.required_permission in ("", None) and spec.owner_user_id is None and not spec.superuser_only:
            return spec.name
    raise AssertionError("无可用只读工具（测试运行环境缺少宿主内置工具）")


class TestIssueGrant:
    """2FA grant 签发：自授权、fail-closed、目录门槛与产物形状。"""

    def test_self_authorize_happy_path_and_grant_shape(self, db_clean_cache, stub_2fa):
        """验证自授权正向流程与 grant 产物形状（kind/args_hash/TTL）。"""
        subject = make_user("g-subj")
        assign_user_permission(subject, "agent.use")
        stub_2fa.bind(subject)
        stub_2fa.allow_verify(subject, "999900")
        tool = _read_tool_name()
        data = management.issue_grant(
            _subject_request(int(subject.pk)),
            code="999900", tool_name=tool, args={"node": "n1"},
        )
        assert data["tool_name"] == tool
        assert data["subject_user_id"] == int(subject.pk)
        grant = ToolGrant.objects.get(jti=data["jti"])
        assert grant.kind == _GrantKind.TWO_FACTOR
        assert grant.subject_user_id == int(subject.pk)
        assert grant.consumed_at is None
        assert data["ttl_seconds"] == 600
        # args_hash 绑参数：含工具名与参数指纹（参数变 → 指纹变）。
        assert grant.args_hash

    def test_unbound_subject_fail_closed_403(self, db_clean_cache, stub_2fa):
        """验证未绑定 2FA 的主体 fail-closed 返回 403。"""
        subject = make_user("g-nobind")
        assign_user_permission(subject, "agent.use")
        # **不**绑 2FA：strict=True 下必须拒绝，且错误码与"码错"不可区分。
        with pytest.raises(management.ManagementError) as e:
            management.issue_grant(
                _subject_request(int(subject.pk)),
                code="123456", tool_name=_read_tool_name(), args={},
            )
        assert e.value.code == "TWO_FACTOR_INVALID"
        assert e.value.http_status == 403

    def test_wrong_code_403_not_leaking_distinction(self, db_clean_cache, stub_2fa):
        """验证错误 OTP 返回 403 且不产生 grant、不与未绑定场景区分。"""
        subject = make_user("g-wrong")
        assign_user_permission(subject, "agent.use")
        stub_2fa.bind(subject)
        stub_2fa.allow_verify(subject, "999900")  # 只允许 999900
        with pytest.raises(management.ManagementError) as e:
            management.issue_grant(
                _subject_request(int(subject.pk)),
                code="000000", tool_name=_read_tool_name(), args={},
            )
        assert e.value.code == "TWO_FACTOR_INVALID"
        assert e.value.http_status == 403
        assert not ToolGrant.objects.filter(subject_user_id=int(subject.pk)).exists()

    def test_tool_not_in_catalog_forbidden_not_leak(self, db_clean_cache, stub_2fa):
        """目录外/不存在的工具：``TOOL_FORBIDDEN`` 403（对"无此工具"与"无权"同文案，
        不泄漏工具名存在性差异——与 MCP 侧防枚举口径一致）。"""
        subject = make_user("g-fb")
        assign_user_permission(subject, "agent.use")
        stub_2fa.bind(subject)
        stub_2fa.allow_verify(subject, "999900")
        with pytest.raises(management.ManagementError) as e:
            management.issue_grant(
                _subject_request(int(subject.pk)),
                code="999900", tool_name="definitely_not_a_tool_xyz", args={},
            )
        assert e.value.code == "TOOL_FORBIDDEN"
        assert e.value.http_status == 403

    def test_subject_without_use_agent_rejected(self, db_clean_cache, stub_2fa):
        """验证无 agent.use 权限的主体被拒为 TOOL_UNAVAILABLE。"""
        subject = make_user("g-noua")
        stub_2fa.bind(subject)
        stub_2fa.allow_verify(subject, "999900")
        # 无 useAgent → available_tools 抛 PermissionError → 服务映射 TOOL_UNAVAILABLE
        # （不是 401/500；目录不可用 fail-closed 不泄漏工具名）。
        with pytest.raises(management.ManagementError) as e:
            management.issue_grant(
                _subject_request(int(subject.pk)),
                code="999900", tool_name=_read_tool_name(), args={},
            )
        assert e.value.code == "TOOL_UNAVAILABLE"

    def test_anonymous_unauthenticated(self, db_clean_cache, stub_2fa):
        """验证匿名（无登录主体）请求返回 UNAUTHENTICATED 401。"""
        with pytest.raises(management.ManagementError) as e:
            management.issue_grant(
                _subject_request(-1),
                code="999900", tool_name=_read_tool_name(), args={},
            )
        assert e.value.code == "UNAUTHENTICATED"
        assert e.value.http_status == 401
