"""scm-gitea 插件仓库控制面测试：创建、查询、归档与训练快照。"""

from __future__ import annotations

import pytest


PROJECT_ID = "123e4567-e89b-12d3-a456-426614174000"
REPOSITORY_ID = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"


class FakeStore:
    """测试替身：内存态保存仓库绑定。"""

    def __init__(self):
        """初始化绑定存储表。"""
        self.repositories = {}

    def get_repository_binding(self, code_repository_id):
        """按代码仓库 ID 返回绑定记录。"""
        return self.repositories.get(str(code_repository_id))

    def list_repository_bindings(self, *, owner_plugin_id, project_id):
        """按归属插件与项目过滤绑定记录。"""
        return [
            dict(item)
            for item in self.repositories.values()
            if item["owner_plugin_id"] == owner_plugin_id
            and item["project_id"] == project_id
        ]


class FakeIdentity:
    """测试替身：记录身份供给调用并返回预置结果。"""

    def __init__(self):
        """初始化调用记录。"""
        self.calls = []

    def ensure_user(self, **kwargs):
        """记录调用并返回预置用户身份。"""
        self.calls.append(kwargs)
        return {
            "gitea_user_id": 42,
            "username": "sm-u-42",
        }

    def ensure_organization(self, **kwargs):
        """记录调用并返回预置组织身份。"""
        self.calls.append(kwargs)
        return {
            "gitea_object_id": 700,
            "gitea_owner": "sm-p-123e4567e89b12d3a456426614174000",
            "owner_plugin_id": kwargs["owner_plugin_id"],
        }


class FakeTeams:
    """测试替身：记录团队供给调用并返回预置结果。"""

    def __init__(self):
        """初始化调用记录。"""
        self.calls = []

    def ensure_project_teams(self, **kwargs):
        """记录调用并返回预置的团队映射。"""
        self.calls.append(kwargs)
        return {"write": {"team_id": 12}}


class FakeRepository:
    """测试替身：模拟仓库建仓、重算与归档。"""

    def __init__(self, store):
        """初始化绑定存储、归档记录与重算计数。"""
        self.store = store
        self.archived = []
        self.reconcile_calls = 0

    def ensure_repository(self, **kwargs):
        """构造并保存仓库绑定，返回副本。"""
        binding = {
            **kwargs,
            "gitea_repository_id": 900,
            "https_clone_url": "https://git.panel.example.test/org/demo.git",
            "ssh_clone_url": "ssh://git@git.panel.example.test:2222/org/demo.git",
            "webhook_id": None,
            "webhook_secret_ref": "",
            "state": "active",
            "last_commit": "",
        }
        self.store.repositories[str(kwargs["code_repository_id"])] = binding
        return dict(binding)

    def reconcile_clone_urls(self, binding):
        """累计重算次数并返回绑定副本。"""
        self.reconcile_calls += 1
        return dict(binding)

    def archive_repository(self, *, code_repository_id):
        """将绑定标记为已归档并记录归档调用。"""
        binding = self.store.repositories[str(code_repository_id)]
        binding["state"] = "archived"
        self.archived.append(str(code_repository_id))
        return dict(binding)


class FakeWebhook:
    """测试替身：模拟 Webhook 确保并回填 ID 与密钥引用。"""

    def ensure_webhook(self, binding):
        """返回带 Webhook ID 与密钥引用的绑定副本。"""
        updated = dict(binding)
        updated["webhook_id"] = 77
        updated["webhook_secret_ref"] = "plugin-secret://scm-gitea/repository-webhooks/repo-900"
        return updated


def _payload(**overrides):
    """构造默认的仓库创建请求载荷，可用 overrides 覆盖字段。"""
    payload = {
        "actor": {"user_id": 42, "caller_plugin_id": "workspace-provider"},
        "project_id": PROJECT_ID,
        "project_display_name": "Project A",
        "code_repository_id": REPOSITORY_ID,
        "repository_name": "demo",
        "description": "Project code",
        "default_branch": "main",
    }
    payload.update(overrides)
    return payload


def _control_plane(caller="workspace-provider", *, training_managed=False):
    """构造带测试替身的仓库控制面实例，返回服务与各记录。"""
    from backend.services.repository_control_plane import RepositoryControlPlane

    store = FakeStore()
    repository = FakeRepository(store)
    identity = FakeIdentity()
    teams = FakeTeams()
    audits = []
    service = RepositoryControlPlane(
        caller_plugin_id=caller,
        training_managed=training_managed,
        store=store,
        identity_service=identity,
        team_service=teams,
        repository_service=repository,
        webhook_service=FakeWebhook(),
        audit=lambda user_id, action, content: audits.append((user_id, action, content)),
    )
    return service, store, repository, audits, identity, teams


@pytest.mark.parametrize("status", [400, 500, 501, 429, 502, 503, 504])
def test_repository_creation_classifies_provider_errors(monkeypatch, status):
    """验证仓库创建对上游错误分类且不泄漏诊断信息。"""
    from backend import ScmGiteaPlugin
    from backend.client import GiteaApiError
    from src.plugin_sdk.errors import PluginUnavailableError, PluginValidationError

    plugin = ScmGiteaPlugin()
    service, *_ = _control_plane()

    def fail(payload):
        """模拟上游返回指定状态码的错误。"""
        raise GiteaApiError("provider diagnostics", status_code=status)

    monkeypatch.setattr(service, "create", fail)
    monkeypatch.setattr(plugin, "_repository_control_plane", lambda caller: service)
    expected = PluginUnavailableError if status in {429, 502, 503, 504} else PluginValidationError
    with pytest.raises(expected) as error:
        plugin.plugin_repository_create(_payload(), caller_plugin_id="training-core")
    assert "provider diagnostics" not in str(error.value)


def test_repository_create_provisions_org_repo_without_guessing_actor_membership():
    """验证创建供给组织与仓库，不猜测 actor 成员关系。"""
    service, store, _, audits, identity, teams = _control_plane()

    result = service.create(_payload())

    assert set(result) == {
        "owner_plugin_id",
        "project_id",
        "code_repository_id",
        "organization_name",
        "repository_name",
        "default_branch",
        "https_clone_url",
        "ssh_clone_url",
        "state",
        "last_commit",
        "webhook_ready",
    }
    assert result["owner_plugin_id"] == "workspace-provider"
    assert result["webhook_ready"] is True
    assert "webhook_secret_ref" not in result
    assert store.repositories[REPOSITORY_ID]["owner_plugin_id"] == "workspace-provider"
    assert identity.calls[0] == {
        "user_id": 42,
        "email": "",
        "display_name": "user-42",
    }
    assert teams.calls == [{
        "project_id": PROJECT_ID,
        "organization_name": "sm-p-123e4567e89b12d3a456426614174000",
        "organization_id": 700,
    }]
    assert audits == [(42, "scm.gitea.repository.provision", f"project_id={PROJECT_ID} code_repository_id={REPOSITORY_ID}")]


def test_repository_create_recovers_webhook_after_interrupted_secret_write(monkeypatch) -> None:
    """仓库已保存但凭据写入中断时，重放完成 Webhook 且不重复建仓。"""
    from src.plugin_sdk.errors import PluginConflictError

    service, store, _, audits, identity, teams = _control_plane()
    calls = []

    def ensure(binding: dict[str, object]) -> dict[str, object]:
        """首次模拟外部凭据冲突，恢复后持久化 Webhook 完成状态。"""
        calls.append(dict(binding))
        if len(calls) == 1:
            raise PluginConflictError()
        result = FakeWebhook().ensure_webhook(binding)
        store.repositories[REPOSITORY_ID] = result
        return result

    monkeypatch.setattr(service._webhooks, 'ensure_webhook', ensure)
    with pytest.raises(PluginConflictError):
        service.create(_payload())
    assert store.repositories[REPOSITORY_ID]['webhook_id'] is None
    assert not audits
    result = service.create(_payload())
    assert result['webhook_ready'] is True
    assert store.repositories[REPOSITORY_ID]['webhook_id'] == 77
    assert len(identity.calls) == 2 and len(teams.calls) == 1
    assert len(store.repositories) == 1
    assert len(audits) == 1
    assert service.create(_payload()) == result
    assert len(audits) == 1


@pytest.mark.parametrize('actor', [{'user_id': '42'}, {'user_id': True}, {'user_id': 42, 'is_superuser': True}])
def test_repository_create_rejects_untyped_or_privileged_actor_fields(actor):
    """验证未定型或带特权字段的 actor 被拒绝。"""
    service, store, _, _, identity, _ = _control_plane()
    with pytest.raises(ValueError):
        service.create(_payload(actor=actor))
    assert not store.repositories and not identity.calls


def test_repository_create_binds_trusted_actor_and_project_scope(monkeypatch):
    """验证创建绑定可信 actor 与项目作用域。"""
    service, store, _, _, identity, _ = _control_plane()
    monkeypatch.setattr('backend.services.repository_control_plane.get_actor_user_id', lambda default=None: 7)
    with pytest.raises(PermissionError, match='actor'):
        service.create(_payload())
    monkeypatch.setattr('backend.services.repository_control_plane.get_actor_user_id', lambda default=None: 42)
    monkeypatch.setattr('backend.services.repository_control_plane.get_invocation_project_ids', lambda: ('22222222-2222-4222-8222-222222222222',))
    with pytest.raises(PermissionError, match='scope'):
        service.create(_payload())
    assert not store.repositories and not identity.calls


@pytest.mark.parametrize('changed', [{'repository_name': 'other'}, {'default_branch': 'other'}])
def test_repository_create_replay_cannot_change_immutable_intent(changed):
    """验证创建重放不能改变不可变意图。"""
    service, store, _, _, _, _ = _control_plane()
    first = service.create(_payload())
    with pytest.raises(ValueError, match='intent conflicts'):
        service.create(_payload(**changed))
    assert store.repositories[REPOSITORY_ID]['repository_name'] == first['repository_name']


def test_repository_get_list_archive_enforce_trusted_caller_and_project_scope():
    """验证查询、列表与归档强制可信调用方与项目作用域。"""
    owner, store, _, _, _, _ = _control_plane()
    owner.create(_payload())
    other, _, _, _, _, _ = _control_plane(caller="other-plugin")
    other._store = store

    with pytest.raises(PermissionError, match="caller"):
        other.get({
            "actor": {"user_id": 7, "caller_plugin_id": "other-plugin"},
            "project_id": PROJECT_ID,
            "code_repository_id": REPOSITORY_ID,
        })
    with pytest.raises(PermissionError, match="project"):
        owner.get({
            "actor": {"user_id": 42, "caller_plugin_id": "workspace-provider"},
            "project_id": "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
            "code_repository_id": REPOSITORY_ID,
        })

    listed = owner.list({
        "actor": {"user_id": 42, "caller_plugin_id": "workspace-provider"},
        "project_id": PROJECT_ID,
    })
    assert [item["code_repository_id"] for item in listed] == [REPOSITORY_ID]

    archived = owner.archive({
        "actor": {"user_id": 42, "caller_plugin_id": "workspace-provider"},
        "project_id": PROJECT_ID,
        "code_repository_id": REPOSITORY_ID,
    })
    assert archived["state"] == "archived"


def test_repository_control_plane_rejects_unknown_fields_and_forged_caller():
    """验证未知字段与伪造调用方被拒绝。"""
    service, _, _, _, _, _ = _control_plane()

    with pytest.raises(ValueError, match="unknown"):
        service.create(_payload(admin=True))
    with pytest.raises(PermissionError, match="caller"):
        service.create(_payload(actor={"user_id": 42, "caller_plugin_id": "other-plugin"}))


def test_repository_plugin_api_hooks_are_declared():
    """验证仓库 plugin API hook 已声明。"""
    from backend import hooks
    from src.plugin_sdk.hook_registry import HookRegistry

    manifest = HookRegistry.to_manifest_dict(HookRegistry.collect(hooks))
    names = {item["name"] for item in manifest["plugin_apis"]}

    assert {
        "scm.repository.create",
        "scm.repository.get",
        "scm.repository.list",
        "scm.repository.archive",
    } <= names


def test_repository_create_rejects_removed_deploy_key_compatibility_fields():
    """Deploy key 必须通过独立 credential.deploy_key 接口管理。"""
    service, *_ = _control_plane()

    with pytest.raises(ValueError, match="unknown"):
        service.create(_payload(
            deploy_key_public_key="ssh-ed25519 AAAA",
            deploy_key_title="workspace-key",
        ))


def test_repository_read_views_reconcile_clone_urls_and_persist_healing():
    """get/list/archive 视图前按当前设置重算克隆地址，自愈结果回写绑定行。"""
    service, store, repository, *_ = _control_plane()
    service.create(_payload())
    current_ssh = store.repositories[REPOSITORY_ID]["ssh_clone_url"]
    # 模拟部署设置变更后的遗留快照：存储行回退到旧的单标签网关 host
    store.repositories[REPOSITORY_ID]["ssh_clone_url"] = current_ssh.replace(
        "git.panel.example.test:2222", "gitea-ssh:443", 1,
    )

    def heal(binding):
        """模拟自愈：把克隆地址改回当前设置并落库。"""
        data = dict(binding)
        data["ssh_clone_url"] = current_ssh
        store.repositories[str(data["code_repository_id"])] = dict(data)
        return data

    repository.reconcile_clone_urls = heal

    got = service.get({
        "actor": {"user_id": 42, "caller_plugin_id": "workspace-provider"},
        "project_id": PROJECT_ID,
        "code_repository_id": REPOSITORY_ID,
    })
    assert got["ssh_clone_url"] == current_ssh
    assert store.repositories[REPOSITORY_ID]["ssh_clone_url"] == current_ssh

    listed = service.list({
        "actor": {"user_id": 42, "caller_plugin_id": "workspace-provider"},
        "project_id": PROJECT_ID,
    })
    assert [item["ssh_clone_url"] for item in listed] == [current_ssh]

    archived = service.archive({
        "actor": {"user_id": 42, "caller_plugin_id": "workspace-provider"},
        "project_id": PROJECT_ID,
        "code_repository_id": REPOSITORY_ID,
    })
    assert archived["ssh_clone_url"] == current_ssh
    assert archived["state"] == "archived"


def test_training_core_explicit_scope_preserves_legacy_repository_binding():
    """验证 training-core 显式作用域保留遗留仓库绑定归属。"""
    with pytest.raises(PermissionError):
        _control_plane("other-plugin", training_managed=True)
    service, store, *_ = _control_plane("training-core", training_managed=True)
    result = service.create(_payload(actor={"user_id": 42}))
    assert result["owner_plugin_id"] == "training-workspace"
    assert store.repositories[REPOSITORY_ID]["owner_plugin_id"] == "training-workspace"
    with pytest.raises(PermissionError):
        service.create(_payload(actor={"user_id": 42}, project_id="223e4567-e89b-12d3-a456-426614174000"))


def test_training_snapshot_uses_owned_exact_binding_without_reconciling_remote():
    """验证训练快照使用自有的精确绑定，不远程重算。"""
    service, store, repo, *_ = _control_plane("training-core", training_managed=True)
    service.create(_payload(actor={"user_id": 42}))
    payload = {"actor": {"user_id": 42}, "project_id": PROJECT_ID, "code_repository_id": REPOSITORY_ID}
    before = repo.reconcile_calls
    result = service.get_training_snapshot(payload)
    assert result["owner_plugin_id"] == "training-workspace"
    assert result["project_id"] == PROJECT_ID and result["code_repository_id"] == REPOSITORY_ID
    assert result["https_clone_url"] == store.repositories[REPOSITORY_ID]["https_clone_url"]
    assert repo.reconcile_calls == before
    with pytest.raises(PermissionError):
        service.get_training_snapshot({**payload, "project_id": "223e4567-e89b-12d3-a456-426614174000"})
    with pytest.raises(LookupError):
        service.get_training_snapshot({**payload, "code_repository_id": "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"})
    store.repositories[REPOSITORY_ID]["state"] = "deleting"
    with pytest.raises(PermissionError):
        service.get_training_snapshot(payload)
    unrelated, *_ = _control_plane("workspace-provider")
    with pytest.raises(PermissionError):
        unrelated.get_training_snapshot(payload)
