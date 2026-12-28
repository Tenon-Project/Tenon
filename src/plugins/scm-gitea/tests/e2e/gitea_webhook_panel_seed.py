"""为 Webhook 投递 E2E 播种 scm-gitea 插件与仓库绑定。

加载并启用 scm-gitea 插件，存储 Webhook 共享密钥引用，并创建
仓库绑定记录，供后续 Webhook 投递校验流程使用。
"""
from __future__ import annotations
from src.tests.plugin_modules import resolve_plugin_dir

import os
import uuid
from pathlib import Path

import django


os.environ.setdefault("DJANGO_SETTINGS_MODULE", "gitea_webhook_panel_settings")
django.setup()


def _required(name: str) -> str:
    """读取必需的环境变量，缺失时报错。

    Args:
        name: 环境变量名称。

    Returns:
        去除首尾空白后的非空环境变量值。

    Raises:
        RuntimeError: 环境变量缺失或为空时抛出。
    """
    value = str(os.environ.get(name) or "").strip()
    if not value:
        raise RuntimeError(f"missing {name}")
    return value


def _secret_ref(value: object) -> str:
    """从密钥存储结果中提取密钥引用字符串。

    Args:
        value: 密钥存储返回的映射或对象。

    Returns:
        密钥引用字符串；无法提取时返回空串。
    """
    if isinstance(value, dict):
        return str(value.get("secret_ref") or "")
    return str(value.secret_ref or "")


def main() -> None:
    """启用插件、存储 Webhook 密钥并创建仓库绑定。

    Raises:
        RuntimeError: 必需环境变量缺失、仓库 ID 非正、密钥引用非法
            或仓库绑定未创建时抛出。
    """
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
