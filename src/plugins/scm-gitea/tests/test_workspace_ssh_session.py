"""宿主专用 SSH 公钥签发、权限与故障清理回归测试。"""

from __future__ import annotations

import base64
import struct
from uuid import uuid4

import pytest

from backend.serializers import stable_project_organization
from backend.services.workspace_ssh_session import WorkspaceSshSessionService


def public_key(value: int) -> str:
    data = struct.pack(">I", 11) + b"ssh-ed25519" + struct.pack(">I", 32) + bytes([value]) * 32
    return "ssh-ed25519 " + base64.b64encode(data).decode("ascii")


class FakeStore:
    def __init__(self):
        self.project, self.repository = str(uuid4()), str(uuid4())
        self.organization = stable_project_organization(self.project)

    def get_user_mapping(self, user_id):
        return {"username": f"sm-u-{user_id}", "state": "active", "gitea_user_id": 123}

    def get_repository_binding(self, repository_id):
        if repository_id == self.repository:
            return {"owner_plugin_id": "training-workspace", "project_id": self.project, "state": "active",
                    "organization_name": self.organization, "repository_name": "repo"}
        return None


class FakeClient:
    def __init__(self):
        self.permission = "write"
        self.keys = [{"id": 1, "title": "personal key", "key": public_key(1)}]
        self.post_count = 0
        self.next_id = 2

    def request(self, method, endpoint, *, json=None, params=None):
        if method == "GET" and endpoint.endswith("/permission"):
            return {"permission": self.permission, "user": {"login": "sm-u-17", "id": 123}}
        if method == "GET" and endpoint == "/users/sm-u-17/keys":
            return list(self.keys)
        if method == "POST" and endpoint == "/admin/users/sm-u-17/keys":
            row = {"id": self.next_id, **json}
            self.next_id += 1
            self.keys.append(row)
            self.post_count += 1
            return row
        if method == "DELETE" and endpoint.startswith("/admin/users/sm-u-17/keys/"):
            key_id = int(endpoint.rsplit("/", 1)[-1])
            self.keys[:] = [key for key in self.keys if key["id"] != key_id]
            return None
        raise AssertionError((method, endpoint))


def fixture():
    client, store, now = FakeClient(), FakeStore(), [2000]
    service = WorkspaceSshSessionService(client=client, store=store,
                                         cleanup_secret="s" * 64, now=lambda: now[0])
    options = {"caller": "training-workspace", "user_id": 17, "project_id": store.project,
               "repository_id": store.repository, "request_id": str(uuid4()), "public_key": public_key(2),
               "expires_at": 2120, "operation": "write"}
    return service, client, now, options


def test_native_user_key_issue_replay_and_revoke():
    service, client, _, options = fixture()
    result = service.issue(**options)
    assert result["key_id"] == 2
    assert service.issue(**options) == result
    assert client.post_count == 1
    service.revoke(caller="training-workspace", user_id=17, key_id=2, title=result["title"])
    service.revoke(caller="training-workspace", user_id=17, key_id=2, title=result["title"])
    assert [key["id"] for key in client.keys] == [1]


def test_repo_permission_read_only_and_cross_project_denied():
    service, client, _, options = fixture()
    client.permission = "read"
    with pytest.raises(PermissionError):
        service.issue(**options)
    assert service.issue(**{**options, "operation": "read"})["key_id"] == 2
    with pytest.raises(PermissionError):
        service.issue(**{**options, "operation": "read", "project_id": str(uuid4())})
    with pytest.raises(PermissionError):
        service.issue(**{**options, "caller": "other-plugin"})
    assert client.post_count == 1


def test_expiry_cleanup_preserves_other_user_keys_and_fake_title():
    service, client, now, options = fixture()
    issued = service.issue(**options)
    client.keys.append({"id": 3, "title": issued["title"], "key": public_key(3)})
    assert service.cleanup_user(17) == 0
    with pytest.raises(PermissionError):
        service.revoke(caller="training-workspace", user_id=17, key_id=3, title=issued["title"])
    now[0] = 2120
    assert service.cleanup_user(17) == 1
    assert [key["id"] for key in client.keys] == [1, 3]
    with pytest.raises(ValueError):
        service.issue(**options)
