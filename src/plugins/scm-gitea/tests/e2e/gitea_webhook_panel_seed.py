from __future__ import annotations
from src.tests.plugin_modules import resolve_plugin_dir

import os
import uuid
from pathlib import Path

import django


os.environ.setdefault("DJANGO_SETTINGS_MODULE", "gitea_webhook_panel_settings")
django.setup()


def _required(name: str) -> str:
    value = str(os.environ.get(name) or "").strip()
    if not value:
        raise RuntimeError(f"missing {name}")
    return value


def _secret_ref(value: object) -> str:
    if isinstance(value, dict):
        return str(value.get("secret_ref") or "")
    return str(value.secret_ref or "")


def main() -> None:
    from src.apps.plugin.core.manager import plugin_manager
    from src.apps.plugin.permissions import get_manifest_approval_ids

    repository_id = int(_required("SM_GITEA_WEBHOOK_REPOSITORY_ID"))
    if repository_id < 1:
        raise RuntimeError("SM_GITEA_WEBHOOK_REPOSITORY_ID must be positive")
    project_id = str(uuid.UUID(_required("SM_GITEA_WEBHOOK_PROJECT_ID")))
    code_repository_id = str(uuid.UUID(_required("SM_GITEA_WEBHOOK_CODE_REPOSITORY_ID")))
    owner = _required("SM_GITEA_WEBHOOK_OWNER")
    repository_name = _required("SM_GITEA_WEBHOOK_REPOSITORY")
    secret = _required("SM_GITEA_WEBHOOK_SECRET")

    plugin_dir = resolve_plugin_dir("scm-gitea")
    manifest = plugin_manager._loader.load_manifest(str(plugin_dir))
    record = plugin_manager._sync_manifest_to_db(
        manifest,
        plugin_dir.name,
        sandbox_disabled=False,
    )
    record.approved_permissions = get_manifest_approval_ids(manifest)
    record.status = "enabled"
    record.sandbox_confirmed = True
    record.save(
        update_fields=[
            "approved_permissions",
            "status",
            "sandbox_confirmed",
            "updated_at",
        ]
    )
    adapter = plugin_manager.load_plugin("scm-gitea")
    service = adapter.sdk_service
    stored = service.host_store_secret(
        "repository-webhooks",
        f"repo-{repository_id}",
        secret,
        metadata={"gitea_repository_id": repository_id, "purpose": "gitea_webhook_e2e"},
    )
    secret_ref = _secret_ref(stored)
    expected_secret_ref = (
        f"plugin-secret://scm-gitea/repository-webhooks/repo-{repository_id}"
    )
    if secret_ref != expected_secret_ref:
        raise RuntimeError("scm-gitea webhook SecretRef is invalid")

    binding = service._data_repository().create_repository_binding(
        {
            "owner_plugin_id": "scm-gitea-webhook-e2e",
            "project_id": project_id,
            "code_repository_id": code_repository_id,
            "gitea_repository_id": repository_id,
            "organization_name": owner,
            "repository_name": repository_name,
            "default_branch": "main",
            "https_clone_url": f"http://gitea:3000/{owner}/{repository_name}.git",
            "ssh_clone_url": f"ssh://git@gitea:2222/{owner}/{repository_name}.git",
            "webhook_id": None,
            "webhook_secret_ref": secret_ref,
            "state": "active",
            "last_commit": "",
        }
    )
    if int(binding["gitea_repository_id"]) != repository_id:
        raise RuntimeError("scm-gitea webhook binding was not created")


if __name__ == "__main__":
    main()
