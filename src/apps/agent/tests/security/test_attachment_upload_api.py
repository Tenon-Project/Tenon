"""附件上传链路的真实 API、归属与完成校验回归。"""
from __future__ import annotations

from dataclasses import dataclass
from unittest.mock import patch

import pytest
from rest_framework.test import APIClient

from src.apps.agent import repositories as repo
from src.apps.agent.models import AgentArtifact
from src.apps.core.authz.cache import invalidate_user_permissions
from src.apps.user_manager.models import User
from src.tests.security.fixtures import grant_user_codes, make_user_super_admin
from src.util.jwtUtils import generate_access_token


@dataclass(frozen=True)
class ObjectInfo:
    """对象存储校验所需的有限元数据。"""

    size: int


@pytest.fixture
def actors(db) -> dict[str, User]:
    """提供管理员、获授权用户和无权限用户。"""
    users = {key: User.objects.create(userName="attachment_" + key, password="x", passwordSalt="attachment_" + key) for key in ("admin", "member", "denied")}
    make_user_super_admin(users["admin"])
    grant_user_codes(users["member"], "useAgent", group_key="attachment_member", group_name="附件测试成员")
    return users


def client_for(user: User) -> APIClient:
    """通过真实 JWT 和中间件调用接口。"""
    invalidate_user_permissions(user.id)
    client = APIClient()
    client.credentials(HTTP_AUTHORIZATION=f"Bearer {generate_access_token(user.id, user.userName)}")
    return client


@pytest.mark.django_db
@pytest.mark.parametrize("actor", ["admin", "member"])
def test_attachment_upload_complete_and_repeat(actors: dict[str, User], actor: str) -> None:
    """管理员与普通成员仅向本人会话上传，校验完成及重复完成均正确。"""
    user = actors[actor]
    session = repo.create_session(user)
    client = client_for(user)
    with patch("src.util.s3Utils.get_presigned_put_url", return_value="https://storage.test/upload"):
        response = client.post("/api/agent/artifacts", {"session_id": str(session.pk), "file_name": "image.png", "content_type": "image/png", "size_bytes": 5, "idempotency_key": "upload-" + actor}, format="json")
    assert response.status_code == 200, response.content
    assert response.json()["status"] == 1
    artifact = response.json()["data"]["artifact"]
    record = AgentArtifact.objects.get(artifact_uuid=artifact["artifact_id"])
    assert record.session_id == session.pk
    assert record.user_id == user.pk
    assert record.status == "pending"
    with patch("src.util.s3Utils.get_s3_object_info", return_value=ObjectInfo(5)), patch("src.util.s3Utils.calculate_s3_object_sha256", return_value="a" * 64):
        for _ in range(2):
            complete = client.post(f"/api/agent/artifacts/{record.artifact_uuid}/complete", {"expected_version": artifact["version"]}, format="json")
            assert complete.status_code == 200, complete.content
            assert complete.json()["data"]["status"] == "ready"
    record.refresh_from_db()
    assert record.sha256 == "a" * 64
    assert AgentArtifact.objects.filter(session=session).count() == 1


@pytest.mark.django_db
def test_attachment_denied_and_cross_owner(actors: dict[str, User]) -> None:
    """无权限及跨用户的创建、完成和读取均被拒绝。"""
    owner = actors["member"]
    session = repo.create_session(owner)
    record = repo.create_artifact(owner, file_name="a.txt", content_type="text/plain", size_bytes=5, session_id=session.pk)
    denied = client_for(actors["denied"])
    assert denied.post("/api/agent/artifacts", {"file_name": "denied.txt", "content_type": "text/plain", "size_bytes": 5, "idempotency_key": "denied"}, format="json").status_code == 403
    other = client_for(actors["admin"])
    assert other.get(f"/api/agent/artifacts/{record.artifact_uuid}").status_code == 404
    assert other.post(f"/api/agent/artifacts/{record.artifact_uuid}/complete", {"expected_version": record.version}, format="json").status_code == 404
    attempt = other.post("/api/agent/artifacts", {"session_id": str(session.pk), "file_name": "a.txt", "content_type": "text/plain", "size_bytes": 5, "idempotency_key": "cross-owner"}, format="json")
    assert attempt.status_code == 400
    assert AgentArtifact.objects.count() == 1


@pytest.mark.django_db
def test_attachment_storage_failure_does_not_become_ready(actors: dict[str, User]) -> None:
    """对象不存在或大小不一致时不能将客户端声明当作上传成功。"""
    owner = actors["member"]
    session = repo.create_session(owner)
    record = repo.create_artifact(owner, file_name="a.txt", content_type="text/plain", size_bytes=5, session_id=session.pk)
    client = client_for(owner)
    with patch("src.util.s3Utils.get_s3_object_info", return_value=None):
        response = client.post(f"/api/agent/artifacts/{record.artifact_uuid}/complete", {"expected_version": record.version}, format="json")
    assert response.status_code == 400
    record.refresh_from_db()
    assert record.status == "pending"
    with patch("src.util.s3Utils.get_s3_object_info", return_value=ObjectInfo(8)), patch("src.util.s3Utils.delete_file_from_s3", return_value=True):
        response = client.post(f"/api/agent/artifacts/{record.artifact_uuid}/complete", {"expected_version": record.version}, format="json")
    assert response.status_code == 400
    record.refresh_from_db()
    assert record.status == "failed"
