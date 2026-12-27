"""能力声明一致性检查器的守护测试。

三类规则都曾在真实插件上「上线即 500」而 FakeHost 单测全绿（对象存储
Port 未声明、预签名通配 MIME、页大小超过模型声明）。这里用临时插件目录
做负向验证：每种坏形态都必须被静态抓到；同时锁定已知的「看起来像但不
是」的形态（宿主系统服务的自有分页契约）不误报。
"""
from __future__ import annotations

from pathlib import Path

import pytest

from src.apps.plugin.core.capability_policy import (
    find_capability_violations,
    find_page_size_violations,
    find_presigned_content_type_violations,
    find_storage_capability_violations,
)


def _make_plugin(
    root: Path,
    plugin_id: str,
    *,
    manifest: str,
    backend_files: dict[str, str],
) -> Path:
    """在临时目录中搭出一个含 plugin.yaml 与后端源码的最小插件目录。"""
    plugin_dir = root / plugin_id
    backend_dir = plugin_dir / "backend"
    backend_dir.mkdir(parents=True)
    (plugin_dir / "plugin.yaml").write_text(manifest, encoding="utf-8")
    for relative, source in backend_files.items():
        target = backend_dir / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(source, encoding="utf-8")
    (backend_dir / "__init__.py").write_text("", encoding="utf-8")
    return plugin_dir


_STORAGE_MANIFEST = """\
id: {plugin_id}
name: 示例插件
api_version: 2
database_models:
  - name: Demo
    table: {table}
    fields:
      name: {{ type: str, max_length: 64 }}
    access:
      operations: [list]
      max_page_size: 100
storage:
  bucket_quota_bytes: 1073741824
  max_object_bytes: 1048576
  allowed_content_types: [application/octet-stream, image/png]
  retention_days: 1
"""

_PLAIN_MANIFEST = """\
id: {plugin_id}
name: 示例插件
api_version: 2
database_models:
  - name: Demo
    table: {table}
    fields:
      name: {{ type: str, max_length: 64 }}
    access:
      operations: [list]
      max_page_size: 100
"""


def test_missing_storage_block_is_caught(tmp_path: Path) -> None:
    """代码引用 object_storage 而 manifest 无 storage 块 → 必须报。"""
    _make_plugin(
        tmp_path, "broken",
        manifest=_PLAIN_MANIFEST.format(plugin_id="broken", table="plugin_broken_demo"),
        backend_files={"svc.py": "def upload(ctx):\n    return ctx.object_storage.presigned_put('k')\n"},
    )
    violations = find_storage_capability_violations(tmp_path)
    rules = {item.rule for item in violations}
    assert rules == {"storage-capability-missing"}
    assert violations[0].plugin_id == "broken"


def test_declared_storage_is_not_flagged(tmp_path: Path) -> None:
    """声明了 storage 块且代码使用 → 不报。"""
    _make_plugin(
        tmp_path, "healthy",
        manifest=_STORAGE_MANIFEST.format(plugin_id="healthy", table="plugin_healthy_demo"),
        backend_files={"svc.py": "def upload(ctx):\n    return ctx.object_storage.presigned_put('k')\n"},
    )
    assert find_storage_capability_violations(tmp_path) == []


def test_wildcard_content_type_is_caught(tmp_path: Path) -> None:
    """通配 MIME 字面量的 presigned_put 调用 → 必须报。"""
    _make_plugin(
        tmp_path, "wildcard",
        manifest=_STORAGE_MANIFEST.format(plugin_id="wildcard", table="plugin_wildcard_demo"),
        backend_files={
            "svc.py": (
                "def upload(ctx):\n"
                "    return ctx.object_storage.presigned_put('k', content_type='image/*', max_size_bytes=10)\n"
            )
        },
    )
    violations = find_presigned_content_type_violations(tmp_path)
    assert len(violations) == 1
    assert violations[0].rule == "presigned-content-type-wildcard"
    assert "image/*" in violations[0].message


def test_concrete_content_type_is_not_flagged(tmp_path: Path) -> None:
    """具体 MIME 字面量 → 不报；变量参数无法静态判定 → 也不报。"""
    _make_plugin(
        tmp_path, "ok",
        manifest=_STORAGE_MANIFEST.format(plugin_id="ok", table="plugin_ok_demo"),
        backend_files={
            "svc.py": (
                "def upload(ctx, mime):\n"
                "    first = ctx.object_storage.presigned_put('a', content_type='image/png', max_size_bytes=10)\n"
                "    second = ctx.object_storage.presigned_put('b', content_type=mime, max_size_bytes=10)\n"
                "    return first, second\n"
            )
        },
    )
    assert find_presigned_content_type_violations(tmp_path) == []


def test_dataquery_page_size_over_ceiling_is_caught(tmp_path: Path) -> None:
    """页大小字面量（DataQuery）超过全部声明上限 → 必须报。"""
    _make_plugin(
        tmp_path, "oversized",
        manifest=_STORAGE_MANIFEST.format(plugin_id="oversized", table="plugin_oversized_demo"),
        backend_files={
            "svc.py": (
                "from src.plugin_sdk.data import DataQuery\n"
                "def listing(ctx):\n"
                "    return ctx.data.list(DataQuery(page_size=101))\n"
            )
        },
    )
    violations = find_page_size_violations(tmp_path)
    assert len(violations) == 1
    assert violations[0].rule == "page-size-exceeds-declaration"
    assert "101" in violations[0].message


def test_system_service_page_size_is_not_flagged(tmp_path: Path) -> None:
    """宿主系统服务（如用户目录）的分页有自己的契约，不受模型声明约束。

    ``ctx.users.list_visible(page_size=500)`` 曾被初版规则误报；宿主对
    users.visible.list 的真实约束是 1..500，500 合法。
    """
    _make_plugin(
        tmp_path, "duty_like",
        manifest=_PLAIN_MANIFEST.format(plugin_id="duty_like", table="plugin_duty_like_demo"),
        backend_files={
            "svc.py": (
                "def users(ctx):\n"
                "    return ctx.users.list_visible(page=1, page_size=500)\n"
            )
        },
    )
    assert find_page_size_violations(tmp_path) == []


def test_page_size_within_ceiling_is_not_flagged(tmp_path: Path) -> None:
    """页大小字面量（DataQuery）≤ 声明上限 → 不报。"""
    _make_plugin(
        tmp_path, "within",
        manifest=_STORAGE_MANIFEST.format(plugin_id="within", table="plugin_within_demo"),
        backend_files={
            "svc.py": (
                "from src.plugin_sdk.data import DataQuery\n"
                "def listing(ctx):\n"
                "    return ctx.data.list(DataQuery(page_size=100))\n"
            )
        },
    )
    assert find_page_size_violations(tmp_path) == []


def test_aggregate_finder_returns_all_rules(tmp_path: Path) -> None:
    """聚合入口同时返回多类违规。"""
    _make_plugin(
        tmp_path, "broken_multi",
        manifest=_PLAIN_MANIFEST.format(plugin_id="broken_multi", table="plugin_broken_multi_demo"),
        backend_files={
            "svc.py": (
                "from src.plugin_sdk.data import DataQuery\n"
                "def upload(ctx):\n"
                "    listed = ctx.data.list(DataQuery(page_size=999))\n"
                "    signed = ctx.object_storage.presigned_put('k', content_type='image/*', max_size_bytes=1)\n"
                "    return listed, signed\n"
            )
        },
    )
    rules = {item.rule for item in find_capability_violations(tmp_path)}
    assert rules == {"storage-capability-missing", "presigned-content-type-wildcard", "page-size-exceeds-declaration"}


@pytest.mark.parametrize("finder", [
    find_storage_capability_violations,
    find_presigned_content_type_violations,
    find_page_size_violations,
])
def test_empty_plugins_root_is_safe(tmp_path: Path, finder) -> None:
    """空目录 / 非插件目录不产生异常或违规。"""
    assert finder(tmp_path) == []
