"""四档会话策略的真实 HTTP 权限、事务与并发版本测试。"""
from __future__ import annotations

from unittest.mock import patch

import pytest
from rest_framework.test import APIClient

from src.apps.agent import repositories as repo
from src.apps.agent.models import AgentSession
from src.apps.agent.services.session_policy import change_permission_mode
from src.apps.agent.tools.base import RiskLevel, ToolSpec
from src.apps.agent.tools.modes import PermissionMode, decide_for_mode, session_permission_mode
from src.apps.core.authz.cache import invalidate_user_permissions
from src.apps.permission_manager.models import UserGroupMembership
from src.apps.user_manager.models import User
from src.tests.security.fixtures import grant_user_codes, make_user_super_admin
from src.util.jwtUtils import generate_access_token


def client_for(user: User) -> APIClient:
    """通过真实 JWT 与中间件调用接口。"""
    invalidate_user_permissions(user.id)
    client=APIClient()
    client.credentials(HTTP_AUTHORIZATION=f"Bearer {generate_access_token(user.id,user.userName)}")
    return client


@pytest.fixture
def actors(db) -> dict[str, User]:
    """包含管理员、获授权普通用户和无权限用户。"""
    users={key:User.objects.create(userName="policy_"+key,password="x",passwordSalt="policy_"+key) for key in ("admin","member","denied")}
    make_user_super_admin(users["admin"])
    grant_user_codes(users["member"],"useAgent",group_key="policy_member",group_name="策略测试普通用户")
    return users


@pytest.mark.django_db
@pytest.mark.parametrize("actor",["admin","member"])
@pytest.mark.parametrize("mode",sorted(PermissionMode.ALL))
def test_policy_api_owned_roundtrip(actors:dict[str,User],actor:str,mode:str,django_capture_on_commit_callbacks) -> None:
    """所有四档都持久化并正确回显，且不改变角色权限。"""
    user=actors[actor]
    session=repo.create_session(user)
    before=UserGroupMembership.objects.filter(user=user).count()
    client=client_for(user)
    with patch("src.apps.agent.services.session_policy._publish") as publish:
        with django_capture_on_commit_callbacks(execute=True):
            response=client.patch(f"/api/agent/sessions/{session.pk}",{"permission_mode":mode,"expected_version":session.version},format="json")
    assert response.status_code == 200,response.content
    assert response.json()["status"] == 1
    data=response.json()["data"]
    assert data["permission_mode"] == mode
    session.refresh_from_db()
    assert session_permission_mode(session.mode,session.metadata) == mode
    assert UserGroupMembership.objects.filter(user=user).count() == before
    read=client.get(f"/api/agent/sessions/{session.pk}")
    assert read.json()["data"]["permission_mode"] == mode
    changed=mode != PermissionMode.ACCEPT_EDITS
    # 模式切换不再单独落事件行：它由会话 metadata + 广播表达。广播必须
    # 发出（否则其它标签页看不到策略变更），且仅在真的发生切换时发出。
    assert publish.call_count == int(changed)


@pytest.mark.django_db
def test_policy_api_permission_scope_and_validation(actors:dict[str,User]) -> None:
    """无权限、跨用户、未知档位、未知字段和缺少版本都拒绝。"""
    member=actors["member"]
    session=repo.create_session(member)
    denied_session=repo.create_session(actors["denied"])
    assert client_for(actors["denied"]).patch(f"/api/agent/sessions/{denied_session.pk}",{"permission_mode":"full_access","expected_version":1},format="json").status_code == 403
    assert client_for(actors["admin"]).patch(f"/api/agent/sessions/{session.pk}",{"permission_mode":"full_access","expected_version":1},format="json").status_code == 404
    client=client_for(member)
    for payload in ({"permission_mode":"unknown","expected_version":1},{"permission_mode":"full_access"},{"permission_mode":"full_access","expected_version":"invalid"},{"permission_mode":"full_access","expected_version":1,"user_id":member.id},{"permission_mode":"full_access","expected_version":1,"title":"mixed"}):
        assert client.patch(f"/api/agent/sessions/{session.pk}",payload,format="json").status_code == 400
    session.refresh_from_db()
    assert session.version == 1
    assert session.metadata == {}


@pytest.mark.django_db
def test_policy_version_busy_and_rollback(actors:dict[str,User],django_capture_on_commit_callbacks) -> None:
    """重复策略无副作用，旧版本和运行中拒绝；广播失败回滚策略。"""
    user=actors["member"]
    session=repo.create_session(user)
    with patch("src.apps.agent.services.session_policy._publish"):
        with django_capture_on_commit_callbacks(execute=True):
            first=change_permission_mode(user,str(session.pk),permission_mode="full_access",expected_version=1)
    assert first.version == 2
    repeated=change_permission_mode(user,str(session.pk),permission_mode="full_access",expected_version=2)
    assert repeated.version == 2
    with pytest.raises(repo.VersionConflict):
        change_permission_mode(user,str(session.pk),permission_mode="read_only",expected_version=1)
    # 版本推进过程中读取水位失败要整体回滚：策略不能被"半更新"。
    with patch("src.apps.agent.repositories.latest_message_seq",side_effect=RuntimeError("event failed")):
        with pytest.raises(RuntimeError):
            change_permission_mode(user,str(session.pk),permission_mode="read_only",expected_version=2)
    session.refresh_from_db()
    assert session.version == 2
    assert session.metadata["permission_mode"] == "full_access"
    repo.create_run(session.pk,user_message="running")
    with pytest.raises(repo.VersionConflict):
        change_permission_mode(user,str(session.pk),permission_mode="read_only",expected_version=2)


def test_full_access_keeps_system_approval_and_two_factor() -> None:
    """完全访问不能绕过系统级操作审批和二次验证。"""
    spec=ToolSpec(name="test_system",description="test",parameters_schema={},risk_level=RiskLevel.SYSTEM)
    decision=decide_for_mode(spec,mode=PermissionMode.FULL_ACCESS,has_two_factor=True)
    assert decision.requires_approval and decision.requires_two_factor
    with pytest.raises(PermissionError):
        decide_for_mode(spec,mode=PermissionMode.FULL_ACCESS,has_two_factor=False)
