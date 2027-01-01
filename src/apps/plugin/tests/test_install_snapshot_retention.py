from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from pathlib import Path
from threading import Barrier
from unittest.mock import MagicMock
import os

import pytest
from django.db import close_old_connections, connection
from django.utils import timezone

from src.apps.plugin.core.hot_reload import PluginHotReloadMonitor
from src.apps.plugin.models import Plugin, PluginInstallSnapshot, PluginInstallSnapshotIdentity
from src.apps.plugin.services.install_snapshots import (
    create_install_snapshot,
    legacy_runtime_marker_candidates,
    prune_install_snapshots,
    prune_legacy_runtime_markers,
)


@pytest.fixture
def plugin():
    return Plugin.objects.create(name="snapshot-plugin", directory_name="snapshot-plugin", version="1.0")


def fields(**overrides):
    return {
        "version": "1.0", "manifest": {"name": "sample", "version": "1.0"},
        "permissions": ["a"], "frontend_assets": {"page": {"sha256": "abc", "size": 1}},
        "package_hash": "same-hash", "schema_version": 1, "rollback_path": "",
        **overrides,
    }


@pytest.mark.django_db
def test_full_snapshot_identity_and_real_path_are_not_conflated(plugin):
    first = create_install_snapshot(plugin_id=plugin.pk, **fields())
    same = create_install_snapshot(plugin_id=plugin.pk, **fields(manifest={"version": "1.0", "name": "sample"}))
    assert same.pk == first.pk
    assert PluginInstallSnapshotIdentity.objects.count() == 1
    for changes in (
        {"manifest": {"name": "changed"}},
        {"permissions": ["b"]},
        {"frontend_assets": {"another": {}}},
        {"schema_version": 2},
        {"rollback_path": "/real/previous"},
        {"rollback_path": "/real/other"},
        {"version": "1.1"},
    ):
        assert create_install_snapshot(plugin_id=plugin.pk, **fields(**changes)).pk != first.pk
    assert PluginInstallSnapshot.objects.count() == 8
    assert PluginInstallSnapshotIdentity.objects.count() == 8


@pytest.mark.django_db(transaction=True)
def test_concurrent_identical_snapshot_single_row(plugin):
    if connection.vendor == "sqlite" and "memory" in str(connection.settings_dict["NAME"]):
        pytest.skip("Concurrency test requires a file-backed database or PostgreSQL")
    gate = Barrier(3)

    def write():
        close_old_connections()
        try:
            gate.wait(timeout=10)
            return create_install_snapshot(plugin_id=plugin.pk, **fields()).pk
        finally:
            close_old_connections()

    with ThreadPoolExecutor(max_workers=3) as executor:
        results = list(executor.map(lambda _: write(), range(3)))
    assert len(set(results)) == 1
    assert PluginInstallSnapshot.objects.count() == PluginInstallSnapshotIdentity.objects.count() == 1


@pytest.mark.django_db
def test_new_retention_preserves_real_paths_legacy_and_recent_window(plugin):
    cutoff = timezone.now() - timedelta(days=30)
    managed = [create_install_snapshot(plugin_id=plugin.pk, **fields(package_hash=str(i))) for i in range(24)]
    PluginInstallSnapshot.objects.filter(pk__in=[x.pk for x in managed]).update(created_at=cutoff)
    PluginInstallSnapshotIdentity.objects.filter(snapshot_id__in=[x.pk for x in managed]).update(created_at=cutoff)
    real = create_install_snapshot(plugin_id=plugin.pk, **fields(rollback_path="/real/rollback"))
    PluginInstallSnapshot.objects.filter(pk=real.pk).update(created_at=cutoff)
    old_unmanaged = PluginInstallSnapshot.objects.create(plugin=plugin, **fields(rollback_path=""))
    PluginInstallSnapshot.objects.filter(pk=old_unmanaged.pk).update(created_at=cutoff)
    recent = create_install_snapshot(plugin_id=plugin.pk, **fields(package_hash="new"))
    assert prune_install_snapshots(limit=2) == 2
    assert prune_install_snapshots(limit=2) == 2
    assert prune_install_snapshots(limit=2) == 1
    assert prune_install_snapshots(limit=2) == 0
    assert PluginInstallSnapshot.objects.filter(pk__in=[real.pk, old_unmanaged.pk, recent.pk]).count() == 3
    assert PluginInstallSnapshotIdentity.objects.count() == 21
    assert PluginInstallSnapshot.objects.count() == 22


@pytest.mark.django_db
def test_legacy_marker_cleanup_is_bounded_and_retains_last(plugin):
    old = [PluginInstallSnapshot.objects.create(plugin=plugin, **fields(
        rollback_path=f"runtime-snapshot:{plugin.name}")) for _ in range(5)]
    real = PluginInstallSnapshot.objects.create(plugin=plugin, **fields(rollback_path="/real/rollback"))
    assert len(legacy_runtime_marker_candidates(limit=2)) == 2
    assert PluginInstallSnapshot.objects.count() == 6  # dry run
    assert prune_legacy_runtime_markers(limit=2) == 2
    assert prune_legacy_runtime_markers(limit=2) == 2
    assert prune_legacy_runtime_markers(limit=2) == 0
    assert PluginInstallSnapshot.objects.filter(pk__in=[old[-1].pk, real.pk]).count() == 2


def test_hot_reload_ignores_touch_and_reads_only_changed_file(tmp_path: Path, monkeypatch):
    manager = MagicMock()
    manager.reconcile_runtime_state.return_value = {"loaded": [], "unloaded": []}
    monitor = PluginHotReloadMonitor(manager)
    monitor._enabled_plugin_rows = lambda: [("p1", str(tmp_path))]
    monitor._can_reload = lambda _: True
    a, b = tmp_path / "a.py", tmp_path / "b.py"
    a.write_text("a = 1")
    b.write_text("b = 2")
    import hashlib
    original_digest = hashlib.file_digest
    reads = []

    def tracked(source, name):
        reads.append(Path(source.name).name)
        return original_digest(source, name)

    monkeypatch.setattr(hashlib, "file_digest", tracked)
    assert monitor.scan_once() == []
    assert reads == ["a.py", "b.py"]
    reads.clear()
    assert monitor.scan_once() == []
    assert reads == []
    os.utime(a, ns=(a.stat().st_atime_ns, a.stat().st_mtime_ns + 1000000))
    assert monitor.scan_once() == []
    assert reads == ["a.py"]
    reads.clear()
    # Same-size replacement preserves mtime but inode/ctime still change.
    old = a.stat()
    replacement = tmp_path / "replace"
    replacement.write_text("a = 3")
    os.utime(replacement, ns=(old.st_atime_ns, old.st_mtime_ns))
    replacement.replace(a)
    assert monitor.scan_once() == ["p1"]
    assert reads == ["a.py"]
    manager.reload_plugin.assert_called_once_with("p1", confirm_sandbox_disable=True, operation="hot_reload")
    # Transient DB catalog error must not reset the old signature.
    monitor._enabled_plugin_rows = lambda: None
    assert monitor.scan_once() == []
    monitor._enabled_plugin_rows = lambda: [("p1", str(tmp_path))]
    a.write_text("a = 4")
    assert monitor.scan_once() == ["p1"]


@pytest.mark.django_db
def test_manifest_write_amplification(plugin):
    import time
    from django.test.utils import CaptureQueriesContext

    payload = fields(manifest={"blob": "x" * 425_000})
    with CaptureQueriesContext(connection) as baseline:
        start = time.monotonic()
        legacy = [PluginInstallSnapshot.objects.create(plugin=plugin, **payload) for _ in range(20)]
        baseline_elapsed = time.monotonic() - start
    with CaptureQueriesContext(connection) as optimized:
        start = time.monotonic()
        new = [create_install_snapshot(plugin_id=plugin.pk, **payload) for _ in range(20)]
        optimized_elapsed = time.monotonic() - start
    assert len({row.pk for row in legacy}) == 20
    assert len({row.pk for row in new}) == 1

    def snapshot_inserts(queries):
        return sum('INSERT INTO "PLUGIN_INSTALL_SNAPSHOT"' in q["sql"].upper() for q in queries)

    assert snapshot_inserts(baseline.captured_queries) == 20
    assert snapshot_inserts(optimized.captured_queries) == 1
    print(f"20 x 425000-byte manifest: inserts 20 -> 1; payload 8500000 -> 425000 B;"
          f" elapsed {baseline_elapsed * 1000:.2f} -> {optimized_elapsed * 1000:.2f} ms")


@pytest.mark.django_db
@pytest.mark.parametrize("fails", [False, True])
def test_runtime_reload_keeps_in_memory_rollback_without_install_snapshot(plugin, fails):
    from src.apps.plugin.core.manager import PluginManager

    plugin.status = "enabled"
    plugin.save(update_fields=["status"])
    manager = MagicMock()
    manager._get_manifest_for_plugin.return_value = (
        {"id": plugin.name, "version": plugin.version}, plugin.directory_name, "/tmp/example"
    )
    manager._sync_manifest_to_db.return_value = plugin
    manager.is_builtin_plugin.return_value = True
    runtime = object()
    manager.load_plugin.return_value = runtime
    if fails:
        manager.load_plugin.side_effect = RuntimeError("load failed")
        with pytest.raises(RuntimeError, match="load failed"):
            PluginManager._reload_idle_plugin(manager, plugin.name, True, "hot_reload")
        manager._restore_runtime_state.assert_called_once_with(manager._snapshot_runtime_state.return_value)
        assert manager._finish_lifecycle_run.call_args.args[1] == "rolled_back"
    else:
        assert PluginManager._reload_idle_plugin(manager, plugin.name, True, "hot_reload") is runtime
        manager._restore_runtime_state.assert_not_called()
        manager.enable_plugin.assert_called_once_with(plugin.name, confirm_sandbox_disable=True)
    manager._create_install_snapshot.assert_not_called()
    assert PluginInstallSnapshot.objects.count() == 0


def test_legacy_runtime_marker_creation_skips_filesystem_and_db():
    from src.apps.plugin.core.manager import PluginManager

    manager = MagicMock()
    assert PluginManager._create_install_snapshot(
        manager, "p1", rollback_path="runtime-snapshot:p1"
    ) is None
    manager.resolve_plugin_dir.assert_not_called()
    manager._plugin_dir_digest.assert_not_called()
    manager._frontend_asset_index.assert_not_called()
