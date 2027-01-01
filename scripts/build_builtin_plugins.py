#!/usr/bin/env python3
"""清点并预编译 src/plugins/ 下全部存量内置插件前端。"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from src.apps.plugin.core.frontend_builder import (
    build_plugin_frontend,
    discover_plugin_frontend_spec,
    verify_frontend_manifest,
)


def discover_all_builtin_plugin_dirs(plugins_root: Path) -> list[Path]:
    found: list[Path] = []
    for yaml_path in sorted(plugins_root.rglob("plugin.yaml")):
        parts = set(yaml_path.relative_to(plugins_root).parts)
        if parts & {"venv", ".venv", "node_modules", "tests", "__pycache__"}:
            continue
        found.append(yaml_path.parent)
    return found


def main() -> int:
    parser = argparse.ArgumentParser(description="清点并预编译所有内置插件前端资源")
    parser.add_argument("--plugins-root", default=str(REPO_ROOT / "src" / "plugins"))
    parser.add_argument("--plugin", action="append", default=[], help="仅构建指定 plugin_id（可重复）")
    parser.add_argument("--verify-only", action="store_true", help="仅校验现有预编译产物，不重新构建")
    parser.add_argument("--json", action="store_true", dest="as_json")
    args = parser.parse_args()

    only = set(args.plugin or [])
    plugin_dirs = discover_all_builtin_plugin_dirs(Path(args.plugins_root))
    results: list[dict] = []
    failures: list[dict] = []

    for plugin_dir in plugin_dirs:
        spec = discover_plugin_frontend_spec(plugin_dir)
        if only and spec.plugin_id not in only:
            continue
        if not spec.has_frontend:
            results.append({
                "plugin_id": spec.plugin_id,
                "has_frontend": False,
                "status": "skipped_backend_only",
            })
            continue

        if args.verify_only:
            ok, manifest, err = verify_frontend_manifest(plugin_dir, plugin_id=spec.plugin_id, verify_hashes=True)
            item = {
                "plugin_id": spec.plugin_id,
                "has_frontend": True,
                "status": "verified" if ok else "failed",
                "build_hash": (manifest or {}).get("build_hash", ""),
                "entries_count": len((manifest or {}).get("entries", {})),
                "error": err,
            }
            results.append(item)
            if not ok:
                failures.append(item)
            continue

        res = build_plugin_frontend(plugin_dir, plugin_id=spec.plugin_id)
        item = {
            "plugin_id": res.plugin_id,
            "has_frontend": res.has_frontend,
            "status": "built" if res.ok else "failed",
            "build_hash": res.build_hash,
            "entries_count": res.entries_count,
            "chunks_count": res.chunks_count,
            "files_count": res.files_count,
            "duration_ms": res.duration_ms,
            "error": res.error,
        }
        results.append(item)
        if not res.ok:
            failures.append(item)

    summary = {
        "total_plugins": len(results),
        "frontend_plugins": sum(1 for r in results if r["has_frontend"]),
        "backend_only_plugins": sum(1 for r in results if not r["has_frontend"]),
        "failed_count": len(failures),
        "results": results,
    }
    if args.as_json:
        print(json.dumps(summary, ensure_ascii=False, indent=2))
    else:
        for item in results:
            if not item["has_frontend"]:
                print(f"[SKIP]  {item['plugin_id']} (backend-only)")
            elif item["status"] in {"built", "verified"}:
                print(
                    f"[OK]    {item['plugin_id']} entries={item.get('entries_count', 0)} "
                    f"chunks={item.get('chunks_count', 0)} files={item.get('files_count', 0)} "
                    f"hash={item.get('build_hash', '')[:12]} ({item.get('duration_ms', 0)}ms)"
                )
            else:
                print(f"[FAIL]  {item['plugin_id']}: {item.get('error')}")
        print(
            f"\nTotal: {summary['total_plugins']} plugins "
            f"({summary['frontend_plugins']} frontend, {summary['backend_only_plugins']} backend-only), "
            f"failures={summary['failed_count']}"
        )

    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
