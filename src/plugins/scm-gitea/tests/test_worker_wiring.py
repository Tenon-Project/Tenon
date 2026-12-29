"""scm-gitea 插件 Worker 接线与调度器任务的单元测试。"""
from __future__ import annotations

from pathlib import Path

import yaml


PLUGIN_ROOT = Path(__file__).resolve().parents[1]


def test_manifest_declares_membership_worker_and_scheduler_permissions():
    """清单声明成员 Worker 与调度器权限。"""
    manifest = yaml.safe_load((PLUGIN_ROOT / "plugin.yaml").read_text(encoding="utf-8"))
    permissions = {item["permission"] for item in manifest["permissions"]}
    assert {
        "worker.enqueue",
        "worker.handler",
        "plugin.scheduler.register",
        "plugin.scheduler.manage",
        "scm.provider.register",
    } <= permissions


def test_plugin_load_registers_membership_sso_bootstrap_and_storage_workers(monkeypatch):
    """插件加载时注册成员、SSO、引导与存储 Worker。"""
    import backend

    registered = []
    providers = []
    plugin = backend.ScmGiteaPlugin()
    monkeypatch.setattr(
        plugin,
        "host_register_worker_handler",
        lambda task_type, handler: registered.append((task_type, handler)),
    )
    monkeypatch.setattr(
        plugin,
        "host_register_scm_provider",
        lambda operations: providers.append(dict(operations)),
    )

    plugin.on_load()

    handlers = dict(registered)
    assert handlers == {
        "scm_gitea.membership_sync": backend._membership_sync_worker,
        "scm_gitea.credential_revocation": backend._credential_revocation_worker,
        "scm_gitea.deploy_key": backend._deploy_key_worker,
        "scm_gitea.workspace_ssh_cleanup": backend._workspace_ssh_cleanup_worker,
        "scm_gitea.pat_revocation": backend._pat_revocation_worker,
        "scm_gitea.sso_cleanup": backend._sso_cleanup_worker,
        "scm_gitea.provider_bootstrap": backend._provider_bootstrap_worker,
    }
    assert set(providers[0]) == {
        'training.repository.create',
        'training.repository.get',
        'training.repository.git_access',
        'training.credential.git_identity',
        'training.credential.user_ssh.ensure',
        'training.credential.user_ssh.status',
        'training.credential.user_ssh.revoke',
        'training.membership.directory',
        'training.membership.progress',
        'training.membership.change',
        'training.snapshot.key.policy',
        'training.snapshot.key.ensure',
        'training.snapshot.key.status',
        'training.snapshot.key.revoke',
        'credential.editor_ssh.issue',
        'credential.editor_ssh.revoke',
        "project.web_entry",
        "repository.create",
        "repository.get",
        "repository.list",
        "repository.archive",
        "repository.branches",
        "repository.commits",
        "repository.tree",
        "repository.file",
        'repository.capabilities',
        'membership.change',
        'membership.directory',
        'membership.progress',
        'project.directory',
        'credential.deploy_key.policy',
        "credential.deploy_key.ensure",
        "credential.deploy_key.status",
        "credential.deploy_key.revoke",
        "credential.workspace_ssh.issue",
        "credential.workspace_ssh.revoke",
        "repository.workspace_user_access",
        "repository.workspace_lfs_metadata",
        "credential.issue",
        "credential.revoke",
    }


def test_plugin_disable_unregisters_neutral_scm_provider(monkeypatch):
    """插件禁用时注销中性 SCM 提供者。"""
    import backend

    plugin = backend.ScmGiteaPlugin()
    unregistered = []
    monkeypatch.setattr(plugin, "host_unregister_scm_provider", lambda: unregistered.append(True))

    plugin.on_disable()

    assert unregistered == [True]


def test_effective_manifest_has_single_instance_reconcile_jobs():
    """有效清单包含单实例调和调度任务。"""
    import django

    django.setup()
    from src.apps.plugin.core.loader import PluginLoader
    from src.plugin_sdk.hook_registry import HookRegistry

    loader = PluginLoader()
    raw = loader.load_manifest(str(PLUGIN_ROOT))
    plugin_class = loader._find_plugin_class(
        "scm-gitea",
        str(PLUGIN_ROOT / "backend"),
        raw,
        sandbox_disabled=False,
        permissions=None,
    )
    definitions = plugin_class._hook_definitions
    effective = HookRegistry.merge_with_yaml(definitions, raw, "scm-gitea")
    jobs = effective.get("scheduler_jobs") or []

    assert jobs == [{
        "id": "membership-reconcile",
        "schedule": {"interval_seconds": 30},
        "task_type": "scm_gitea.membership_sync",
        "payload": {"batch_size": 20},
        "single_instance": True,
    }, {
        "id": "sso-cleanup",
        "schedule": {"interval_seconds": 3600},
        "task_type": "scm_gitea.sso_cleanup",
        "payload": {"limit": 1000},
        "single_instance": True,
    }, {
        "id": "provider-bootstrap-reconcile",
        "schedule": {"interval_seconds": 60},
        "task_type": "scm_gitea.provider_bootstrap",
        "payload": {},
        "single_instance": True,
    }, {
        "id": "credential-revocation-reconcile",
        "schedule": {"interval_seconds": 15},
        "task_type": "scm_gitea.credential_revocation",
        "payload": {"batch_size": 20},
        "single_instance": True,
    }, {
        "id": "deploy-key-reconcile",
        "schedule": {"interval_seconds": 30},
        "task_type": "scm_gitea.deploy_key",
        "payload": {"batch_size": 20},
        "single_instance": True,
    }, {
        "id": "workspace-ssh-key-cleanup",
        "schedule": {"interval_seconds": 60},
        "task_type": "scm_gitea.workspace_ssh_cleanup",
        "payload": {"page": 1},
        "single_instance": True,
    }, {
        "id": "pat-revocation-reconcile",
        "schedule": {"interval_seconds": 30},
        "task_type": "scm_gitea.pat_revocation",
        "payload": {"batch_size": 20},
        "single_instance": True,
    }]
