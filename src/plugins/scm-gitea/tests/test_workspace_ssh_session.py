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

    def get_team_mapping(self, project_id, role):
        return None

    def get_repository_binding(self, repository_id):
        if repository_id == self.repository:
            return {"owner_plugin_id": "training-workspace", "project_id": self.project, "state": "active",
                    "organization_name": self.organization, "repository_name": "repo"}
        return None


class FakeClient:
    def __init__(self):
        self.permission = "write"
        self.keys = [{"id": 1, "title": "personal key", "key": public_key(1)}]
        self.foreign_keys = []
        self.post_count = 0
        self.next_id = 2

    def request(self, method, endpoint, *, json=None, params=None):
        if method == "GET" and endpoint.endswith("/permission"):
            return {"permission": self.permission, "user": {"login": "sm-u-17", "id": 123}}
        if method == "GET" and endpoint == "/users/sm-u-17/keys":
            return list(self.keys)
        if method == "GET" and endpoint == "/users/sm-u-18/keys":
            return list(self.foreign_keys)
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


def test_unit_scoped_team_requires_actual_membership_code_permission_and_repo_assignment():
    from backend.client import GiteaApiError
    from backend.services.workspace_ssh_session import authorize_workspace_repository

    service, client, _, options = fixture()
    store = service._store
    original = store.get_repository_binding
    store.get_repository_binding = lambda repository_id: {**original(repository_id), 'gitea_repository_id': 900}
    store.get_team_mapping = lambda project_id, role: ({'project_id': store.project, 'role': 'write', 'team_name': 'sm-write',
        'team_id': 9, 'permission': 'write'} if role == 'write' else None)
    client.permission = 'none'
    inherited = client.request
    actual = {'member': True, 'unit': 'write', 'repo': True}
    def request(method, endpoint, **kwargs):
        if endpoint == f'/orgs/{store.organization}/teams':
            return [{'id': 9, 'name': 'sm-write', 'permission': 'none', 'units_map': {'repo.code': actual['unit']}}]
        if endpoint == '/teams/9/members/sm-u-17':
            if actual['member']:
                return {'id': 123, 'login': 'sm-u-17', 'active': True}
            raise GiteaApiError('not a member', status_code=404)
        if endpoint == f'/teams/9/repos/{store.organization}/repo':
            if actual['repo']:
                return {'id': 900, 'full_name': f'{store.organization}/repo'}
            raise GiteaApiError('repository not assigned', status_code=404)
        return inherited(method, endpoint, **kwargs)
    client.request = request
    args = {k: options[k] for k in ('caller','user_id','project_id','repository_id','operation')}
    assert authorize_workspace_repository(client, store, **args) == 'sm-u-17'
    for field, denied in [('member', False), ('unit', 'read'), ('repo', False)]:
        former=actual[field]
        actual[field]=denied
        with pytest.raises(PermissionError):
            authorize_workspace_repository(client, store, **args)
        actual[field]=former
    assert client.post_count==0


def test_editor_and_workspace_session_keys_have_separate_signed_revocation_scope():
    service, client, _, options = fixture()
    workspace = service.issue(**options)
    editor = service.issue(**{**options, "caller": "training-core", "request_id": str(uuid4()), "public_key": public_key(4)})
    assert workspace["title"].startswith("tenon-ws-v1-")
    assert editor["title"].startswith("tenon-editor-v1-")
    with pytest.raises(PermissionError):
        service.revoke(caller="training-workspace", user_id=17, key_id=editor["key_id"], title=editor["title"])
    with pytest.raises(PermissionError):
        service.revoke(caller="training-core", user_id=17, key_id=workspace["key_id"], title=workspace["title"])
    # Ordinary absence is idempotent. A forged copy of the other user's
    # signed title in the wrong account must also fail signature verification.
    service.revoke(caller="training-core", user_id=18, key_id=editor["key_id"], title=editor["title"])
    client.foreign_keys = [dict(key) for key in client.keys if key["id"] == editor["key_id"]]
    with pytest.raises(PermissionError):
        service.revoke(caller="training-core", user_id=18, key_id=editor["key_id"], title=editor["title"])
    service.revoke(caller="training-core", user_id=17, key_id=editor["key_id"], title=editor["title"])
    assert {key["id"] for key in client.keys} == {1, workspace["key_id"]}
