import zipfile

import yaml

from src.plugin_sdk.tools.manifest import validate_plugin_directory
from src.plugin_sdk.tools.migrator import migrate_plugin_dir
from src.plugin_sdk.tools.packager import package_plugin
from src.plugin_sdk.tools.scaffold import scaffold_plugin


def test_scaffold_plugin_creates_valid_sdk_plugin(tmp_path):
    result = scaffold_plugin(
        "sample_plugin",
        tmp_path,
        name="示例插件",
        author="Tester",
        description="SDK scaffold test",
    )

    report = validate_plugin_directory(result.plugin_dir)

    assert report.valid, [issue.to_dict() for issue in report.issues]
    assert (tmp_path / "sample_plugin" / "plugin.yaml").is_file()
    assert (tmp_path / "sample_plugin" / "backend" / "__init__.py").is_file()
    assert (tmp_path / "sample_plugin" / "tests" / "test_manifest.py").is_file()
    manifest = yaml.safe_load((tmp_path / "sample_plugin" / "plugin.yaml").read_text(encoding="utf-8"))
    assert manifest["api_version"] == 2
    assert manifest["sdk_version"] == "^3.0"
    assert "database_access" not in manifest
    readme = (tmp_path / "sample_plugin" / "README.md").read_text(encoding="utf-8")
    assert "parse_json_object" in readme
    assert "parse_json_list" in readme
    assert "ctx.temp_storage.tempdir" in readme
    assert "ctx.object_storage.download_to_tempfile" in readme


def test_validate_plugin_directory_rejects_host_internal_import(tmp_path):
    result = scaffold_plugin("bad_plugin", tmp_path)
    backend = tmp_path / "bad_plugin" / "backend" / "__init__.py"
    backend.write_text(
        backend.read_text(encoding="utf-8") + "\nfrom apps.plugin.base import BasePlugin\n",
        encoding="utf-8",
    )

    report = validate_plugin_directory(result.plugin_dir)

    assert not report.valid
    assert any(issue.code == "legacy_base_plugin_import" for issue in report.issues)


def test_validate_plugin_directory_rejects_removed_sdk_import(tmp_path):
    result = scaffold_plugin("old_sdk_plugin", tmp_path)
    backend = tmp_path / "old_sdk_plugin" / "backend" / "__init__.py"
    backend.write_text(
        backend.read_text(encoding="utf-8") + "\nfrom pluginsdk.response import api_success\n",
        encoding="utf-8",
    )

    report = validate_plugin_directory(result.plugin_dir)

    assert not report.valid
    assert any(issue.code == "removed_sdk_import" for issue in report.issues)


def test_validate_plugin_directory_rejects_api_v2_legacy_data_calls_and_imports(tmp_path):
    result = scaffold_plugin("v2_legacy_data", tmp_path)
    backend = tmp_path / "v2_legacy_data" / "backend" / "__init__.py"
    backend.write_text(
        backend.read_text(encoding="utf-8")
        + "\n"
        + "ctx.db_model('Record')\n"
        + "plugin.get_database()\n"
        + "ctx.cache_add('unbounded-key', '1', 60)\n"
        + "from src.plugin_sdk.database import transaction\n",
        encoding="utf-8",
    )

    report = validate_plugin_directory(result.plugin_dir)

    issue_codes = {issue.code for issue in report.issues}
    assert "api_v2_legacy_data_call" in issue_codes
    assert "api_v2_legacy_data_import" in issue_codes


def test_validate_plugin_directory_rejects_ctx_events_subscribe_once_without_permission(tmp_path):
    result = scaffold_plugin("event_once_plugin", tmp_path)
    plugin_dir = tmp_path / "event_once_plugin"
    manifest_path = plugin_dir / "plugin.yaml"
    manifest = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
    manifest["permissions"] = [
        item for item in manifest.get("permissions", [])
        if not (isinstance(item, dict) and item.get("permission") == "event.subscribe")
    ]
    manifest_path.write_text(yaml.safe_dump(manifest, allow_unicode=True, sort_keys=False), encoding="utf-8")

    backend = plugin_dir / "backend" / "__init__.py"
    backend.write_text(
        backend.read_text(encoding="utf-8")
        + "\n\nasync def attach(ctx):\n    ctx.events.subscribe_once('sample.task.finished')\n",
        encoding="utf-8",
    )

    report = validate_plugin_directory(result.plugin_dir)

    assert not report.valid
    assert any(issue.code == "event_permission_missing" for issue in report.issues)


def test_package_plugin_excludes_runtime_directories(tmp_path):
    result = scaffold_plugin("packaged_plugin", tmp_path)
    plugin_dir = tmp_path / "packaged_plugin"
    (plugin_dir / "data").mkdir()
    (plugin_dir / "data" / "secret.txt").write_text("secret", encoding="utf-8")
    (plugin_dir / "__pycache__").mkdir()
    (plugin_dir / "__pycache__" / "ignored.pyc").write_bytes(b"pyc")

    package = package_plugin(plugin_dir, output_dir=tmp_path / "dist")

    with zipfile.ZipFile(package.archive_path) as zf:
        names = set(zf.namelist())

    assert "packaged_plugin/plugin.yaml" in names
    assert "packaged_plugin/backend/__init__.py" in names
    assert "packaged_plugin/data/secret.txt" not in names
    assert "packaged_plugin/__pycache__/ignored.pyc" not in names


def test_migrator_reports_removed_data_and_cache_surfaces_with_locations(tmp_path):
    result = scaffold_plugin("legacy_data", tmp_path)
    plugin_dir = tmp_path / "legacy_data"
    (plugin_dir / "plugin.yaml").write_text(
        (plugin_dir / "plugin.yaml").read_text(encoding="utf-8") + "\ndatabase_access: []\ncache_keys: []\n",
        encoding="utf-8",
    )
    backend = plugin_dir / "backend" / "__init__.py"
    backend.write_text(
        backend.read_text(encoding="utf-8") + "\nctx.db_model('app.User')\nfrom django.db import transaction\n",
        encoding="utf-8",
    )

    report = migrate_plugin_dir(plugin_dir, dry_run=True)

    notes = "\n".join(note for item in report.files for note in item.notes)
    assert "ctx.data.repository" in notes
    assert "database_access" in notes
