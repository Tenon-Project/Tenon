"""scm-gitea 插件供给服务测试：身份、团队、仓库、凭据与 Webhook。"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest


class FakeClient:
    """测试替身：按预置结果模拟 Gitea API 调用。"""

    def __init__(self, optional=None, request_results=None):
        """初始化可选查询与常规请求的预置结果表及调用记录。"""
        self.optional = dict(optional or {})
        self.request_results = dict(request_results or {})
        self.calls = []

    def get_optional(self, path):
        """返回预置的可选查询结果，未预置时为 None。"""
        self.calls.append(("GET_OPTIONAL", path, None))
        return self.optional.get(path)

    def request(self, method, path, *, json=None, params=None):
        """记录调用并返回预置结果；结果为可调用对象时以请求体求值。"""
        self.calls.append((method, path, json))
        key = (method, path)
        result = self.request_results.get(key)
        if callable(result):
            return result(json)
        return result


class FakeStore:
    """测试替身：内存态保存映射、授权与仓库绑定。"""

    def __init__(self):
        """初始化各映射与绑定存储表。"""
        self.users = {}
        self.objects = {}
        self.teams = {}
        self.grants = {}
        self.repositories = {}

    def get_user_mapping(self, user_id):
        """按用户 ID 返回用户映射。"""
        return self.users.get(int(user_id))

    def save_user_mapping(self, record):
        """保存用户映射并返回副本。"""
        self.users[int(record["user_id"])] = dict(record)
        return dict(record)

    def get_object_mapping(self, object_type, local_object_id):
        """按对象类型与本地 ID 返回对象映射。"""
        return self.objects.get((object_type, str(local_object_id)))

    def save_object_mapping(self, record):
        """保存对象映射并返回副本。"""
        self.objects[(record["object_type"], str(record["local_object_id"]))] = dict(record)
        return dict(record)

    def save_team_mapping(self, record):
        """按项目与角色保存团队映射并返回副本。"""
        self.teams[(str(record["project_id"]), record["role"])] = dict(record)
        return dict(record)

    def get_team_mapping(self, project_id, role):
        """按项目与角色返回团队映射。"""
        return self.teams.get((str(project_id), role))

    def mark_grant_revoked(self, grant_id, **changes):
        """记录授权撤销变更并返回合并结果。"""
        self.grants[str(grant_id)] = dict(changes)
        return {"id": str(grant_id), **changes}

    def get_repository_binding(self, code_repository_id):
        """按代码仓库 ID 返回绑定记录。"""
        return self.repositories.get(str(code_repository_id))

    def get_repository_binding_by_gitea_id(self, gitea_repository_id):
        """按 Gitea 仓库 ID 查找绑定记录，未找到时返回 None。"""
        return next(
            (
                item for item in self.repositories.values()
                if int(item["gitea_repository_id"]) == int(gitea_repository_id)
            ),
            None,
        )

    def save_repository_binding(self, record):
        """保存仓库绑定并返回副本。"""
        self.repositories[str(record["code_repository_id"])] = dict(record)
        return dict(record)

    def apply_webhook_delivery(self, verified):
        """应用一次已校验的 Webhook 投递，push 事件更新最近提交。"""
        binding = self.get_repository_binding_by_gitea_id(verified.repository_id)
        if binding is None:
            raise LookupError("repository binding is unavailable")
        if verified.event == "push":
            binding["last_commit"] = verified.payload.get("after") or ""
        return {"created": True, "binding": dict(binding)}


def test_client_get_optional_returns_none_only_for_404():
    """验证可选查询仅将 404 视为不存在，其余错误向上传播。"""
    from backend.client import GiteaApiError, GiteaClient

    class Response:
        """测试替身：模拟带状态码的 HTTP 响应。"""

        def __init__(self, status):
            """初始化状态码与空响应体。"""
            self.status_code = status
            self.text = "{}"

        def json(self):
            """返回空 JSON 对象。"""
            return {}

    statuses = iter([404, 403])
    client = GiteaClient(
        request=lambda *args, **kwargs: Response(next(statuses)),
        token_provider=lambda: "token",
    )

    assert client.get_optional("/users/sm-u-1") is None
    try:
        client.get_optional("/users/sm-u-2")
    except GiteaApiError as exc:
        assert exc.status_code == 403
    else:
        raise AssertionError("403 must not be treated as missing")


def test_identity_service_creates_stable_user_without_persisting_bootstrap_password():
    """验证身份服务创建稳定用户且不持久化引导密码。"""
    from backend.services.identity import IdentityService

    client = FakeClient(
        request_results={
            ("POST", "/admin/users"): {
                "id": 101,
                "login": "sm-u-42",
                "full_name": "Alice",
                "email": "alice@example.test",
            }
        }
    )
    store = FakeStore()
    service = IdentityService(
        client=client,
        store=store,
        password_factory=lambda: "one-time-random-password",
    )

    result = service.ensure_user(
        user_id=42,
        email="alice@example.test",
        display_name="Alice",
    )

    assert result["username"] == "sm-u-42"
    assert result["gitea_user_id"] == 101
    payload = client.calls[-1][2]
    assert payload["password"] == "one-time-random-password"
    assert payload["restricted"] is True
    assert payload["must_change_password"] is False
    assert "password" not in store.users[42]


def test_identity_service_allows_panel_user_without_email_using_stable_placeholder():
    """验证无邮箱的面板用户可使用稳定占位邮箱。"""
    from backend.services.identity import IdentityService

    client = FakeClient(
        request_results={
            ("POST", "/admin/users"): {
                "id": 102,
                "login": "sm-u-43",
                "email": "sm-u-43@users.invalid",
            }
        }
    )
    store = FakeStore()

    result = IdentityService(
        client=client,
        store=store,
        password_factory=lambda: "one-time-random-password",
    ).ensure_user(user_id=43, email=None, display_name="No Mail")

    assert result["email"] == "sm-u-43@users.invalid"
    assert client.calls[-1][2]["email"] == "sm-u-43@users.invalid"


def test_identity_service_reuses_remote_user_and_creates_uuid_hex_organization():
    """验证身份服务复用远端用户并创建 UUID hex 组织。"""
    from backend.services.identity import IdentityService

    project_id = "123e4567-e89b-12d3-a456-426614174000"
    organization = "sm-p-123e4567e89b12d3a456426614174000"
    client = FakeClient(
        optional={
            "/users/sm-u-7": {"id": 7, "login": "sm-u-7", "email": "u7@example.test"},
        },
        request_results={
            ("POST", "/orgs"): {"id": 700, "name": organization},
        },
    )
    store = FakeStore()
    service = IdentityService(client=client, store=store, password_factory=lambda: "unused")

    user = service.ensure_user(user_id=7, email="u7@example.test", display_name="U7")
    org = service.ensure_organization(project_id=project_id, display_name="Project A")

    assert user["gitea_user_id"] == 7
    assert org["gitea_owner"] == organization
    assert ("POST", "/admin/users", None) not in client.calls
    assert client.calls[-1] == (
        "POST",
        "/orgs",
        {
            "username": organization,
            "full_name": "Project A",
            "visibility": "private",
            "repo_admin_change_team_access": False,
        },
    )


def test_team_service_resolves_and_persists_numeric_team_ids():
    """验证团队服务解析并持久化数字团队 ID。"""
    from backend.services.membership import TeamService

    project_id = "123e4567-e89b-12d3-a456-426614174000"
    org = "sm-p-123e4567e89b12d3a456426614174000"
    client = FakeClient(
        request_results={
            ("GET", f"/orgs/{org}/teams"): [
                {
                    "id": 11,
                    "name": "sm-read",
                    "permission": "none",
                    "units_map": {
                        unit: "read"
                        for unit in (
                            "repo.actions",
                            "repo.code",
                            "repo.issues",
                            "repo.packages",
                            "repo.projects",
                            "repo.pulls",
                            "repo.releases",
                            "repo.wiki",
                        )
                    },
                },
            ],
            ("POST", f"/orgs/{org}/teams"): lambda payload: {
                "id": {"sm-write": 12, "sm-admin": 13}[payload["name"]],
                "name": payload["name"],
                "permission": (
                    payload["permission"]
                    if payload["permission"] == "admin"
                    else "none"
                ),
                "units_map": payload.get("units_map", {}),
            },
        }
    )
    store = FakeStore()

    result = TeamService(client=client, store=store).ensure_project_teams(
        project_id=project_id,
        organization_name=org,
        organization_id=700,
    )

    assert {role: item["team_id"] for role, item in result.items()} == {
        "read": 11,
        "write": 12,
        "admin": 13,
    }
    assert all(isinstance(item["team_id"], int) for item in result.values())
    create_payloads = {
        payload["name"]: payload
        for method, path, payload in client.calls
        if method == "POST" and path == f"/orgs/{org}/teams"
    }
    expected_units = {
        "repo.actions",
        "repo.code",
        "repo.issues",
        "repo.packages",
        "repo.projects",
        "repo.pulls",
        "repo.releases",
        "repo.wiki",
    }
    assert set(create_payloads["sm-write"]["units_map"]) == expected_units
    assert set(create_payloads["sm-write"]["units_map"].values()) == {"write"}
    assert "units_map" not in create_payloads["sm-admin"]


def test_repository_service_creates_private_repo_and_uses_external_clone_urls():
    """验证仓库服务创建私有仓库并使用对外克隆地址。"""
    from backend.services.repository import RepositoryService

    project_id = "123e4567-e89b-12d3-a456-426614174000"
    code_repository_id = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
    org = "sm-p-123e4567e89b12d3a456426614174000"
    client = FakeClient(
        request_results={
            ("POST", f"/orgs/{org}/repos"): {
                "id": 900,
                "name": "demo",
                "owner": {"login": org},
                "clone_url": "http://gitea:3000/internal/leak.git",
                "ssh_url": "ssh://git@gitea/internal/leak.git",
                "default_branch": "main",
            }
        }
    )
    store = FakeStore()
    result = RepositoryService(
        client=client,
        store=store,
        public_url="https://git.panel.example.com/",
        ssh_domain="git.panel.example.com",
        ssh_port=2222,
    ).ensure_repository(
        project_id=project_id,
        code_repository_id=code_repository_id,
        organization_name=org,
        repository_name="demo",
        description="Demo repository",
        default_branch="main",
    )

    assert client.calls[-1] == (
        "POST",
        f"/orgs/{org}/repos",
        {
            "name": "demo",
            "description": "Demo repository",
            "private": True,
            "auto_init": True,
            "default_branch": "main",
        },
    )
    assert result["https_clone_url"] == (
            "https://git.panel.example.com/plugins/gitea/"
        f"{project_id}/gitea/{org}/demo.git"
    )
    assert result["ssh_clone_url"] == f"ssh://git@git.panel.example.com:2222/{org}/demo.git"
    assert "gitea:3000" not in str(result)


def test_reconcile_clone_urls_heals_stale_snapshot_after_gateway_host_change():
    """ssh_domain 变更后读取重算克隆地址并自愈绑定行（run17 回归）。"""
    from backend.services.repository import RepositoryService

    project_id = "123e4567-e89b-12d3-a456-426614174000"
    code_repository_id = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
    org = "sm-p-123e4567e89b12d3a456426614174000"
    store = FakeStore()
    store.repositories[code_repository_id] = {
        "code_repository_id": code_repository_id,
        "project_id": project_id,
        "organization_name": org,
        "repository_name": "demo",
        "https_clone_url": (
            "https://git.panel.example.com/plugins/gitea/"
            f"{project_id}/gitea/{org}/demo.git"
        ),
        # 变更前的旧快照：单标签网关别名
        "ssh_clone_url": f"ssh://git@gitea-ssh:443/{org}/demo.git",
        "state": "active",
        "webhook_id": 77,
        "webhook_secret_ref": "plugin-secret://scm-gitea/repository-webhooks/repo-900",
        "last_commit": "b" * 40,
    }
    service = RepositoryService(
        client=FakeClient(),
        store=store,
        public_url="https://git.panel.example.com/",
        ssh_domain="gitea-ssh.localhost",
        ssh_port=443,
    )

    healed = service.reconcile_clone_urls(store.repositories[code_repository_id])

    assert healed["ssh_clone_url"] == f"ssh://git@gitea-ssh.localhost:443/{org}/demo.git"
    persisted = store.repositories[code_repository_id]
    assert persisted["ssh_clone_url"] == healed["ssh_clone_url"]
    # 非地址字段原样保留
    assert persisted["webhook_id"] == 77
    assert persisted["last_commit"] == "b" * 40
    assert persisted["state"] == "active"


def test_reconcile_clone_urls_is_write_free_when_urls_current():
    """地址与当前设置一致时重算为无差异，不触发落库写入。"""
    from backend.services.repository import RepositoryService

    project_id = "123e4567-e89b-12d3-a456-426614174000"
    code_repository_id = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
    org = "sm-p-123e4567e89b12d3a456426614174000"
    store = FakeStore()
    saves = []
    store.save_repository_binding = lambda record: saves.append(dict(record))
    binding = {
        "code_repository_id": code_repository_id,
        "project_id": project_id,
        "organization_name": org,
        "repository_name": "demo",
        "https_clone_url": (
            "https://git.panel.example.com/plugins/gitea/"
            f"{project_id}/gitea/{org}/demo.git"
        ),
        "ssh_clone_url": f"ssh://git@gitea-ssh.localhost:443/{org}/demo.git",
        "state": "active",
    }
    service = RepositoryService(
        client=FakeClient(),
        store=store,
        public_url="https://git.panel.example.com/",
        ssh_domain="gitea-ssh.localhost",
        ssh_port=443,
    )

    result = service.reconcile_clone_urls(binding)

    assert result["ssh_clone_url"] == binding["ssh_clone_url"]
    assert saves == []


def test_reconcile_clone_urls_rejects_malformed_identity_without_writing():
    """身份字段非法时报错拒绝，不静默改写绑定行。"""
    from backend.services.repository import RepositoryService

    store = FakeStore()
    saves = []
    store.save_repository_binding = lambda record: saves.append(dict(record))
    service = RepositoryService(
        client=FakeClient(),
        store=store,
        public_url="https://git.panel.example.com/",
        ssh_domain="gitea-ssh.localhost",
        ssh_port=443,
    )
    malformed = {
        "code_repository_id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
        "project_id": "123e4567-e89b-12d3-a456-426614174000",
        "organization_name": "bad organization",
        "repository_name": "demo",
        "https_clone_url": "https://git.panel.example.com/plugins/gitea/x.git",
        "ssh_clone_url": "ssh://git@gitea-ssh:443/bad/demo.git",
        "state": "active",
    }

    with pytest.raises(ValueError, match="organization_name is invalid"):
        service.reconcile_clone_urls(malformed)

    assert saves == []


def test_repository_service_accepts_loopback_http_clone_origin_and_rejects_remote_http():
    """验证公共 URL 接受回环 HTTP 来源并拒绝远程 HTTP。"""
    from backend.services.repository import _public_url

    assert _public_url("http://localhost/") == "http://localhost/"
    assert _public_url("http://[::1]/") == "http://[::1]/"
    assert (
        _public_url("http://workspace-0123456789ab.localhost/")
        == "http://workspace-0123456789ab.localhost/"
    )
    assert _public_url("http://localhost:13000/") == "http://localhost:13000/"
    with pytest.raises(ValueError, match="localhost/loopback"):
        _public_url("http://git.panel.example.com/")
    with pytest.raises(ValueError, match="localhost/loopback"):
        _public_url("http://workspace-0123456789ab.localhost.evil.test/")


def test_repository_archive_uses_binding_not_caller_supplied_owner_path():
    """验证归档使用绑定记录中的归属路径而非调用方传入路径。"""
    from backend.services.repository import RepositoryService

    store = FakeStore()
    code_repository_id = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
    store.save_repository_binding({
        "code_repository_id": code_repository_id,
        "project_id": "123e4567-e89b-12d3-a456-426614174000",
        "gitea_repository_id": 900,
        "organization_name": "sm-p-123e4567e89b12d3a456426614174000",
        "repository_name": "demo",
        "state": "active",
    })
    client = FakeClient(
        request_results={
            (
                "PATCH",
                "/repos/sm-p-123e4567e89b12d3a456426614174000/demo",
            ): {"id": 900, "archived": True},
        }
    )
    service = RepositoryService(
        client=client,
        store=store,
        public_url="https://git.panel.example.com/",
        ssh_domain="git.panel.example.com",
        ssh_port=2222,
    )

    result = service.archive_repository(code_repository_id=code_repository_id)

    assert result["state"] == "archived"
    assert client.calls == [
        (
            "PATCH",
            "/repos/sm-p-123e4567e89b12d3a456426614174000/demo",
            {"archived": True},
        )
    ]


def test_membership_service_uses_numeric_team_endpoint_and_never_org_team_name_path():
    """验证成员服务使用数字团队端点，绝不使用组织团队名路径。"""
    from backend.services.membership import MembershipService

    project_id = "123e4567-e89b-12d3-a456-426614174000"
    store = FakeStore()
    store.save_team_mapping({
        "project_id": project_id,
        "organization_id": 700,
        "role": "write",
        "team_id": 12,
        "team_name": "sm-write",
        "permission": "write",
    })
    store.teams[(project_id, "write")]["id"] = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
    client = FakeClient(
        request_results={
            ("PUT", "/teams/12/members/sm-u-42"): None,
            ("DELETE", "/teams/12/members/sm-u-42"): None,
        }
    )
    service = MembershipService(client=client, store=store)

    service.add_member(project_id=project_id, role="write", username="sm-u-42")
    service.remove_member(project_id=project_id, role="write", username="sm-u-42")

    paths = [path for _, path, _ in client.calls]
    assert paths == ["/teams/12/members/sm-u-42", "/teams/12/members/sm-u-42"]
    assert not any("/orgs/" in path for path in paths)


def test_membership_remove_is_idempotent_when_gitea_reports_404():
    """验证 Gitea 报告 404 时成员移除保持幂等。"""
    from backend.client import GiteaApiError
    from backend.services.membership import MembershipService

    project_id = "123e4567-e89b-12d3-a456-426614174000"
    store = FakeStore()
    store.save_team_mapping({
        "project_id": project_id,
        "organization_id": 700,
        "role": "read",
        "team_id": 11,
        "team_name": "sm-read",
        "permission": "read",
    })

    class MissingClient:
        """测试替身：所有请求都返回 404。"""

        @staticmethod
        def request(method, path, **kwargs):
            """抛出 404 API 错误。"""
            raise GiteaApiError("not found", status_code=404)

    result = MembershipService(client=MissingClient(), store=store).remove_member(
        project_id=project_id,
        role="read",
        username="sm-u-42",
    )
    assert result is None


def test_credential_revoke_shared_client_records_residual_ttl_without_fake_revoke_api():
    """验证共享客户端撤销记录残留 TTL，不调用不存在的撤销 API。"""
    from backend.services.credential import CredentialService

    now = datetime(2026, 7, 12, 12, 0, tzinfo=timezone.utc)
    store = FakeStore()
    client = FakeClient()
    result = CredentialService(client=client, store=store).revoke(
        grant_id="11111111-1111-1111-1111-111111111111",
        grant_kind="oauth_shared",
        expires_at=now + timedelta(seconds=450),
        now=now,
        reason="workspace_stopped",
    )

    assert result["residual_until"] == now + timedelta(seconds=450)
    assert result["revoked_at"] == now
    assert client.calls == []


def test_credential_revoke_shared_client_residual_boundary_when_already_expired():
    """R34：shared grant 已过期时 residual_until 取 now（max(expires_at, now) 边界）。"""
    from backend.services.credential import CredentialService

    now = datetime(2026, 7, 12, 12, 0, tzinfo=timezone.utc)
    store = FakeStore()
    client = FakeClient()
    result = CredentialService(client=client, store=store).revoke(
        grant_id="33333333-3333-3333-3333-333333333333",
        grant_kind="oauth_shared",
        expires_at=now - timedelta(seconds=60),
        now=now,
        reason="workspace_stopped",
    )

    assert result["residual_until"] == now
    assert result["revoked_at"] == now
    assert client.calls == []


def test_credential_revoke_isolated_oauth_application_deletes_public_api_resource():
    """验证隔离 OAuth 应用撤销时删除公共 API 资源。"""
    from backend.services.credential import CredentialService

    now = datetime(2026, 7, 12, 12, 0, tzinfo=timezone.utc)
    store = FakeStore()
    client = FakeClient(
        request_results={("DELETE", "/user/applications/oauth2/99"): None}
    )
    result = CredentialService(client=client, store=store).revoke(
        grant_id="22222222-2222-2222-2222-222222222222",
        grant_kind="oauth_isolated",
        oauth_application_id=99,
        expires_at=now + timedelta(seconds=600),
        now=now,
        reason="permission_revoked",
    )

    assert result["residual_until"] == now
    assert client.calls == [("DELETE", "/user/applications/oauth2/99", None)]


def test_repository_webhook_service_creates_gitea_hook_with_host_managed_secret():
    """验证 Webhook 服务以宿主托管密钥创建 Gitea hook。"""
    from backend.services.webhook import RepositoryWebhookService

    binding = {
        "project_id": "123e4567-e89b-12d3-a456-426614174000",
        "code_repository_id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
        "gitea_repository_id": 900,
        "organization_name": "sm-p-123e4567e89b12d3a456426614174000",
        "repository_name": "demo",
        "webhook_id": None,
        "webhook_secret_ref": "",
        "state": "active",
    }
    store = FakeStore()
    store.save_repository_binding(binding)
    client = FakeClient(request_results={
        (
            "POST",
            "/repos/sm-p-123e4567e89b12d3a456426614174000/demo/hooks",
        ): {"id": 77, "type": "gitea", "active": True},
    })
    secret_calls = []

    class SecretRef:
        """测试替身：模拟密钥封存结果并返回引用。"""

        secret_ref = "plugin-secret://scm-gitea/repository-webhooks/repo-900"

    service = RepositoryWebhookService(
        client=client,
        store=store,
        store_secret=lambda namespace, key, value, **kwargs: (
            secret_calls.append((namespace, key, value, kwargs)) or SecretRef()
        ),
        delete_secret=lambda namespace, key: True,
        callback_url="https://panel.example.test/api/plugins/scm-gitea/webhooks/repository",
        secret_factory=lambda: "repository-hook-secret-0123456789abcdef0123456789",
    )

    result = service.ensure_webhook(binding)

    assert result["webhook_id"] == 77
    assert result["webhook_secret_ref"] == SecretRef.secret_ref
    assert secret_calls[0][0:3] == (
        "repository-webhooks",
        "repo-900",
        "repository-hook-secret-0123456789abcdef0123456789",
    )
    payload = client.calls[-1][2]
    assert payload == {
        "type": "gitea",
        "config": {
            "url": "https://panel.example.test/api/plugins/scm-gitea/webhooks/repository",
            "content_type": "json",
            "secret": "repository-hook-secret-0123456789abcdef0123456789",
        },
        "events": ["push", "create", "delete", "repository"],
        "branch_filter": "*",
        "active": True,
        "name": "Tenon SCM metadata sync",
    }
    assert "repository-hook-secret" not in repr(result)


def test_repository_webhook_service_accepts_loopback_http_callback():
    """验证 Webhook 回调 URL 接受回环 HTTP。"""
    from backend.services.webhook import _callback_url

    assert _callback_url(
        "http://127.0.0.1:18080/api/plugins/scm-gitea/webhooks/repository"
    ).startswith("http://127.0.0.1:18080/")
    with pytest.raises(ValueError, match="localhost/loopback"):
        _callback_url("http://panel.example.com/api/plugins/scm-gitea/webhooks/repository")


def test_repository_webhook_service_accepts_host_secret_reference_payload():
    """验证 Webhook 服务接受宿主密钥引用载荷。"""
    from backend.services.webhook import RepositoryWebhookService

    binding = {
        "code_repository_id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
        "gitea_repository_id": 900,
        "organization_name": "sm-p-123e4567e89b12d3a456426614174000",
        "repository_name": "demo",
        "webhook_id": None,
        "webhook_secret_ref": "",
    }
    service = RepositoryWebhookService(
        client=FakeClient(request_results={
            (
                "POST",
                "/repos/sm-p-123e4567e89b12d3a456426614174000/demo/hooks",
            ): {"id": 77, "type": "gitea", "active": True},
        }),
        store=FakeStore(),
        store_secret=lambda *args, **kwargs: {
            "secret_ref": "plugin-secret://scm-gitea/repository-webhooks/repo-900",
        },
        delete_secret=lambda namespace, key: True,
        callback_url="https://panel.example.test/api/plugins/scm-gitea/webhooks/repository",
        secret_factory=lambda: "repository-hook-secret-0123456789abcdef0123456789",
    )

    result = service.ensure_webhook(binding)

    assert result["webhook_id"] == 77
    assert result["webhook_secret_ref"] == (
        "plugin-secret://scm-gitea/repository-webhooks/repo-900"
    )


def test_repository_webhook_service_deletes_secret_when_gitea_creation_fails():
    """验证 Gitea hook 创建失败时删除已封存的密钥。"""
    from backend.services.webhook import RepositoryWebhookService

    binding = {
        "code_repository_id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
        "gitea_repository_id": 900,
        "organization_name": "sm-p-123e4567e89b12d3a456426614174000",
        "repository_name": "demo",
        "webhook_id": None,
        "webhook_secret_ref": "",
    }

    class SecretRef:
        """测试替身：模拟密钥封存结果并返回引用。"""

        secret_ref = "plugin-secret://scm-gitea/repository-webhooks/repo-900"

    deleted = []
    service = RepositoryWebhookService(
        client=FakeClient(request_results={}),
        store=FakeStore(),
        store_secret=lambda *args, **kwargs: SecretRef(),
        delete_secret=lambda namespace, key: deleted.append((namespace, key)) or True,
        callback_url="https://panel.example.test/api/plugins/scm-gitea/webhooks/repository",
        secret_factory=lambda: "repository-hook-secret-0123456789abcdef0123456789",
    )

    with pytest.raises(ValueError, match="response"):
        service.ensure_webhook(binding)

    assert deleted == [("repository-webhooks", "repo-900")]


def test_native_git_identity_uses_actual_email_and_never_guesses_mapping_email():
    """验证原生 Git 身份使用实际邮箱，绝不猜测映射邮箱。"""
    from backend.services.identity import IdentityService
    store = FakeStore()
    store.users[7] = {"user_id": 7, "gitea_user_id": 42, "username": "sm-u-7",
                      "state": "active", "email": "stale@example.test"}
    remote = {"id": 42, "login": "sm-u-7", "active": True, "email": "actual@example.test"}
    client = FakeClient(request_results={("GET", "/users/sm-u-7"): remote})
    service = IdentityService(client=client, store=store)
    assert service.git_author_identity(7) == {"name": "sm-u-7", "email": "actual@example.test"}
    assert store.users[7]["email"] == "stale@example.test"
    for invalid in ({"id": 99}, {"login": "sm-u-8"}, {"active": False}, {"email": ""}, {"email": "malformed"}, {"is_admin": True}):
        client.request_results[("GET", "/users/sm-u-7")] = {**remote, **invalid}
        with pytest.raises(PermissionError):
            service.git_author_identity(7)


def test_adopt_existing_native_user_persists_actual_readback_email_only():
    """验证收养既有原生用户时仅持久化实际回读的邮箱。"""
    from backend.services.identity import IdentityService
    store = FakeStore()
    client = FakeClient(optional={"/users/sm-u-7": {"id": 42, "login": "sm-u-7", "email": "actual@example.test"},
                                  "/users/sm-u-8": {"id": 43, "login": "sm-u-8"}})
    service = IdentityService(client=client, store=store)
    assert service.ensure_user(user_id=7, email="stale@example.test", display_name="User")["email"] == "actual@example.test"
    assert service.ensure_user(user_id=8, email="expected@example.test", display_name="User")["email"] == ""
    assert not any(method == "POST" for method, _, _ in client.calls)


def test_git_author_identity_provider_only_allows_final_actor(monkeypatch):
    """验证 Git 作者身份 provider 仅允许最终操作者。"""
    from types import SimpleNamespace
    from backend import ScmGiteaPlugin
    import src.plugin_sdk.runtime as runtime

    store = FakeStore()
    store.users[7] = {"user_id": 7, "gitea_user_id": 42, "username": "sm-u-7", "state": "active"}
    client = FakeClient(request_results={("GET", "/users/sm-u-7"): {
        "login": "sm-u-7", "id": 42, "active": True, "email": "actual@example.test",
    }})
    fake = SimpleNamespace(build_client=lambda: client, _data_repository=lambda: store,
                           host_get_user_account_status=lambda uid: {"user_id": uid, "is_active": True})
    monkeypatch.setattr(runtime, "get_actor_user_id", lambda default=None: 7)
    method = ScmGiteaPlugin.plugin_git_author_identity
    assert method(fake, {"actor": {"user_id": 7}}, caller_plugin_id="training-core") == {"name": "sm-u-7", "email": "actual@example.test"}
    for payload, caller in [
        ({"actor": {"user_id": 8}}, "training-core"),
        ({"actor": {"user_id": 7}}, "training-workspace"),
        ({"actor": {"user_id": 7}, "target_user_id": 8}, "training-core"),
    ]:
        with pytest.raises(PermissionError):
            method(fake, payload, caller_plugin_id=caller)
    assert len(client.calls) == 1


def test_editor_identity_uses_verified_native_email_before_issuing_key(monkeypatch):
    """验证编辑器身份在签发密钥前使用已验证的原生邮箱。"""
    from types import SimpleNamespace
    from backend import ScmGiteaPlugin
    import src.plugin_sdk.runtime as runtime
    from backend.services import deploy_key_control_plane

    store = FakeStore()
    store.users[7] = {"user_id": 7, "gitea_user_id": 42, "username": "sm-u-7", "state": "active", "email": "stale@example.test"}
    client = FakeClient(request_results={("GET", "/users/sm-u-7"): {
        "login": "sm-u-7", "id": 42, "active": True, "email": "actual@example.test",
    }})
    issued = []
    session = SimpleNamespace(issue=lambda **kw: issued.append(kw) or {"key_id": 100})
    fake = SimpleNamespace(
        build_client=lambda: client, _data_repository=lambda: SimpleNamespace(
            get_user_mapping=store.get_user_mapping,
            get_repository_binding=lambda rid: {"ssh_clone_url": "ssh://git@example.test/repo.git"},
        ), host_get_user_account_status=lambda uid: {"user_id": uid, "is_active": True},
        get_setting=lambda *a: "fixture_hosts", _workspace_ssh_session_service=lambda **kw: session,
        write_audit=lambda *a: None,
    )
    monkeypatch.setattr(runtime, "get_actor_user_id", lambda default=None: 7)
    monkeypatch.setattr(runtime, "get_invocation_project_ids", lambda: [])
    monkeypatch.setattr(deploy_key_control_plane, "_known_hosts", lambda value: value)
    payload = {"actor": {"user_id": 7}, "project_id": "project", "repository_id": "repo",
               "request_id": "req", "public_key": "fixture", "expires_at": 123}
    result = ScmGiteaPlugin.plugin_editor_ssh_issue(fake, payload, caller_plugin_id="training-core")
    assert result["author"] == "sm-u-7" and result["email"] == "actual@example.test"
    assert len(issued) == 1
    client.request_results[("GET", "/users/sm-u-7")]["email"] = ""
    with pytest.raises(PermissionError):
        ScmGiteaPlugin.plugin_editor_ssh_issue(fake, payload, caller_plugin_id="training-core")
    assert len(issued) == 1
