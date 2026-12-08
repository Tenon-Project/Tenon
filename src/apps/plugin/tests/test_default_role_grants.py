import os

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "Tenon.settings")

import django
import pytest

django.setup()

from src.apps.plugin.core.default_role_grants import (
    apply_default_role_grants,
    normalize_default_role_grants,
)


def test_normalize_rejects_nodes_outside_plugin_namespace():
    with pytest.raises(ValueError, match="自身命名空间"):
        normalize_default_role_grants(
            "sample-plugin",
            {"user": ["plugin.other-plugin.job.read"]},
        )


def test_normalize_rejects_invalid_role_key():
    with pytest.raises(ValueError, match="角色 key"):
        normalize_default_role_grants("sample-plugin", {"User": []})


def test_normalize_dedupes_nodes_and_drops_empty_entries():
    grants = normalize_default_role_grants(
        "sample-plugin",
        {"user": ["plugin.sample-plugin.job.read", " ", "plugin.sample-plugin.job.read"]},
    )

    assert grants == {"user": ("plugin.sample-plugin.job.read",)}


@pytest.mark.django_db
def test_apply_default_role_grants_only_writes_builtin_groups():
    from src.apps.permission_manager.models import GroupPermissionNode, PermissionGroup

    builtin = PermissionGroup.objects.create(key="user", name="普通用户", builtin=True)
    custom = PermissionGroup.objects.create(key="custom", name="自定义组", builtin=False)

    created = apply_default_role_grants(
        "sample-plugin",
        {
            "user": ["plugin.sample-plugin.job.read", "plugin.sample-plugin.project.read"],
            "custom": ["plugin.sample-plugin.job.read"],
            "missing": ["plugin.sample-plugin.job.read"],
        },
    )

    assert created == 2
    assert set(
        GroupPermissionNode.objects.filter(group=builtin).values_list("node", flat=True)
    ) == {
        "plugin.sample-plugin.job.read",
        "plugin.sample-plugin.project.read",
    }
    assert GroupPermissionNode.objects.filter(group=custom).count() == 0
    builtin.refresh_from_db()
    assert builtin.revision >= 1


@pytest.mark.django_db
def test_manifest_sync_applies_default_role_grants_for_enabled_plugin():
    from src.apps.permission_manager.models import GroupPermissionNode, PermissionGroup
    from src.apps.plugin.core.definitions import sync_manifest_definitions
    from src.apps.plugin.models import Plugin

    Plugin.objects.create(
        name="sample-plugin",
        version="0.1.0",
        directory_name="sample-plugin",
        manifest={},
        status="enabled",
    )
    PermissionGroup.objects.create(key="user", name="普通用户", builtin=True)

    sync_manifest_definitions(
        "sample-plugin",
        {
            "id": "sample-plugin",
            "default_role_grants": {"user": ["plugin.sample-plugin.job.read"]},
        },
        deactivate_missing=False,
    )

    assert GroupPermissionNode.objects.filter(
        group__key="user",
        node="plugin.sample-plugin.job.read",
    ).exists()


@pytest.mark.django_db
def test_apply_default_role_grants_is_idempotent():
    from src.apps.permission_manager.models import PermissionGroup

    PermissionGroup.objects.create(key="user", name="普通用户", builtin=True)
    raw = {"user": ["plugin.sample-plugin.job.read"]}

    assert apply_default_role_grants("sample-plugin", raw) == 1
    assert apply_default_role_grants("sample-plugin", raw) == 0
