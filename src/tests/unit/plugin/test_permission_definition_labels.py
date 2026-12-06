"""插件权限译名全局唯一性测试。"""

from pathlib import Path

import yaml


def test_plugin_permission_labels_are_unique_across_manifests() -> None:
    """不同插件权限码不得复用同一个全局展示译名。"""
    seen_labels: dict[str, tuple[str, Path]] = {}
    collisions: list[str] = []

    for manifest_path in sorted(Path("plugins").glob("*/plugin.yaml")):
        manifest = yaml.safe_load(manifest_path.read_text(encoding="utf-8")) or {}
        plugin_id = str(manifest.get("id") or manifest_path.parent.name)
        for item in manifest.get("permission_items") or []:
            permission = str(item.get("permission") or "").strip()
            label = str(item.get("translate") or "").strip()
            if not permission or not label:
                continue
            full_permission = (
                permission
                if permission.startswith("plugin.")
                else f"plugin.{plugin_id}.{permission}"
            )
            existing = seen_labels.get(label)
            if existing is not None and existing[0] != full_permission:
                collisions.append(
                    f"{label}: {existing[0]} ({existing[1]}) / "
                    f"{full_permission} ({manifest_path})"
                )
                continue
            seen_labels[label] = (full_permission, manifest_path)

    assert not collisions, "插件权限译名冲突:\n" + "\n".join(collisions)
