
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from src.apps.plugin.core.port_adapters import StoragePortAdapter
from src.apps.plugin.ports.storage import ObjectListPage, ObjectMetadata
from src.apps.s3_storage import local_backend
from src.util import s3Utils


PREFIX = "plugin/test-plugin/data/"
STAMP = datetime(2026, 12, 30, 1, 0, tzinfo=timezone.utc)


class Remote:
    def __init__(self, keys):
        self.keys = keys
        self.calls = []
        self.fail_after = None

    def list_objects(self, bucket, *, prefix, recursive, start_after=""):
        self.calls.append(start_after)
        if start_after and self.fail_after == start_after:
            raise OSError("remote unavailable")
        for key in self.keys:
            if key.startswith(prefix) and key > start_after:
                yield SimpleNamespace(object_name=key, size=1, last_modified=STAMP)


def adapter_for(tmp_path, remote):
    return StoragePortAdapter("test-plugin", str(tmp_path), s3_client_factory=lambda: remote, bucket="test")


def test_bounded_remote_page_and_legacy_failure(tmp_path):
    expected = [f"{PREFIX}{i:04d}" for i in range(1205)]
    remote = Remote(expected + ["plugin/test-plugin-other/data/0000"])
    adapter = adapter_for(tmp_path, remote)
    with pytest.raises(RuntimeError, match="分页"):
        adapter.list_objects("test-plugin", "data/")
    page1 = adapter.list_objects_page("test-plugin", "data/")
    page2 = adapter.list_objects_page("test-plugin", "data/", cursor=page1.next_cursor)
    assert len(page1.items) == 1000
    assert len(page2.items) == 205
    assert page2.next_cursor is None
    assert [item.key for item in page1.items + page2.items] == expected
    assert page1.items[0].last_modified == int(STAMP.timestamp())
    assert remote.calls[-1] == expected[999]
    remote.fail_after = page1.next_cursor
    with pytest.raises(OSError, match="remote unavailable"):
        adapter.list_objects_page("test-plugin", "data/", cursor=page1.next_cursor)


@pytest.mark.parametrize("cursor", ["plugin/other/data/0000", "plugin/test-plugin/else/0000", "data/0000"])
def test_cursor_scope_checked_before_remote(tmp_path, cursor):
    remote = Remote([])
    adapter = adapter_for(tmp_path, remote)
    with pytest.raises(PermissionError):
        adapter.list_objects_page("test-plugin", "data/", cursor=cursor)
    assert not remote.calls


def test_reject_duplicate_remote_page(tmp_path):
    remote = Remote([PREFIX + "a", PREFIX + "a"])
    adapter = adapter_for(tmp_path, remote)
    with pytest.raises(s3Utils.S3StorageUnavailable):
        adapter.list_objects_page("test-plugin", "data/")


def test_local_real_files_across_pages(tmp_path, monkeypatch):
    monkeypatch.setattr(local_backend, "local_root", lambda: tmp_path)
    root = tmp_path / "test"
    directory = root / PREFIX
    directory.mkdir(parents=True)
    for i in range(1205):
        (directory / f"{i:04d}").write_bytes(b"x")
    (directory / "a").mkdir()
    (directory / "a" / "child").write_bytes(b"y")
    (directory / "a-").write_bytes(b"z")
    expected = sorted(path.relative_to(root).as_posix() for path in directory.rglob("*") if path.is_file())
    seen = []
    cursor = ""
    for _ in range(5):
        page = local_backend.list_objects_page("test", PREFIX, start_after=cursor, max_objects=400)
        if not page:
            break
        seen.extend(item["name"] for item in page)
        assert page[0]["last_modified"].tzinfo is timezone.utc
        cursor = page[-1]["name"]
    assert seen == expected


def test_manager_cleanup_uses_all_pages_and_rechecks(tmp_path, monkeypatch):
    from src.apps.plugin.core import manager

    keys = [f"{PREFIX}{i:04d}" for i in range(1205)]
    remaining = set(keys)
    deleted = []

    class Storage:
        def list_objects_page(self, plugin_id, *, cursor=None, limit=1000):
            candidates = sorted(key for key in remaining if cursor is None or key > cursor)
            rows = tuple(ObjectMetadata(key, 1, "", "", 1) for key in candidates[:limit])
            return ObjectListPage(rows, rows[-1].key if len(candidates) > limit else None)

        def delete_object(self, plugin_id, key):
            remaining.remove(key)
            deleted.append(key)

    monkeypatch.setattr(manager, "StoragePortAdapter", lambda *args: Storage())
    result = manager.PluginManager._delete_plugin_object_storage(None, "test-plugin", str(tmp_path))
    assert deleted == keys
    assert result == {"requested": True, "deleted_count": 1205, "deleted_keys": keys[:50], "truncated": True}


def test_manager_does_not_report_success_when_next_page_fails(tmp_path, monkeypatch):
    from src.apps.plugin.core import manager

    key = PREFIX + "a"
    deleted = []

    class Storage:
        def list_objects_page(self, plugin_id, *, cursor=None, limit=1000):
            if cursor:
                raise OSError("page failed")
            return ObjectListPage((ObjectMetadata(key, 1, "", "", 1),), key)

        def delete_object(self, plugin_id, key):
            deleted.append(key)

    monkeypatch.setattr(manager, "StoragePortAdapter", lambda *args: Storage())
    with pytest.raises(OSError, match="page failed"):
        manager.PluginManager._delete_plugin_object_storage(None, "test-plugin", str(tmp_path))
    assert deleted == [key]


def test_manager_rejects_cross_namespace_before_delete(tmp_path, monkeypatch):
    from src.apps.plugin.core import manager

    class Storage:
        def list_objects_page(self, plugin_id, *, cursor=None, limit=1000):
            return ObjectListPage((ObjectMetadata("plugin/another/a", 1, "", "", 1),), None)

        def delete_object(self, plugin_id, key):
            pytest.fail("out-of-scope deletion")

    monkeypatch.setattr(manager, "StoragePortAdapter", lambda *args: Storage())
    with pytest.raises(RuntimeError, match="越界"):
        manager.PluginManager._delete_plugin_object_storage(None, "test-plugin", str(tmp_path))

def test_configured_remote_failure_does_not_return_local_only(tmp_path, monkeypatch):
    monkeypatch.setattr(s3Utils, "_s3_mode", lambda: SimpleNamespace(configured=True))
    monkeypatch.setattr(s3Utils, "get_s3_bucket", lambda: "isolated")

    def unavailable():
        raise OSError("remote unavailable")

    monkeypatch.setattr(s3Utils, "get_s3_client", unavailable)
    monkeypatch.setattr(s3Utils, "_local", lambda: pytest.fail("must not hide remote failure"))
    with pytest.raises(OSError, match="remote unavailable"):
        s3Utils.list_s3_objects_page(PREFIX, max_objects=10)


@pytest.mark.django_db
def test_local_remote_union_ignores_migrated_and_deduplicates(tmp_path, monkeypatch):
    from src.apps.s3_storage.models import S3FallbackObject

    monkeypatch.setattr(s3Utils, "_s3_mode", lambda: SimpleNamespace(configured=True))
    monkeypatch.setattr(s3Utils, "get_s3_bucket", lambda: "isolated")
    monkeypatch.setattr(s3Utils, "get_s3_client", lambda: Remote([PREFIX + "a", PREFIX + "c", PREFIX + "e"]))
    monkeypatch.setattr(local_backend, "local_root", lambda: tmp_path)
    directory = tmp_path / "isolated" / PREFIX
    directory.mkdir(parents=True)
    for name in ("a", "b", "d"):
        (directory / name).write_bytes(b"local")
    S3FallbackObject.objects.create(bucket="isolated", object_key=PREFIX + "d", status=S3FallbackObject.STATUS_MIGRATED)
    page1 = s3Utils.list_s3_objects_page(PREFIX, max_objects=2)
    page2 = s3Utils.list_s3_objects_page(PREFIX, start_after=page1[-1]["name"], max_objects=2)
    assert [(entry["name"], entry["size"]) for entry in page1 + page2] == [
        (PREFIX + "a", 5), (PREFIX + "b", 5),
        (PREFIX + "c", 1), (PREFIX + "e", 1),
    ]
