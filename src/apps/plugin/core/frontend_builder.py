"""插件前端预编译入口发现、隔离构建、产物校验与 Worker 任务封装。

安全与运行时约束：
- 仅通过纯静态解析（plugin.yaml + Python AST）发现入口，不导入/执行插件代码。
- 使用宿主固定工具链（``scripts/build_plugin_frontend.mjs``）在隔离环境中构建，
  不执行插件自带脚本。
- 无前端的插件不需要构建；有前端的插件在生产环境必须具备通过校验的
  ``frontend/dist/frontend-manifest.json`` 产物，禁止回退到源码编译。
"""
from __future__ import annotations

import ast
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parents[4]
BUILDER_SCRIPT = REPO_ROOT / "scripts" / "build_plugin_frontend.mjs"
MANIFEST_FILENAME = "frontend-manifest.json"
DIST_SUBDIR = "dist"

_MANIFEST_CACHE_LOCK = threading.Lock()
_MANIFEST_CACHE: dict[str, tuple[int, int, dict[str, Any]]] = {}


@dataclass(frozen=True)
class PluginFrontendSpec:
    plugin_id: str
    has_frontend: bool
    entries: tuple[str, ...]
    styles: tuple[str, ...]
    i18n_locales: tuple[str, ...]


@dataclass(frozen=True)
class FrontendBuildResult:
    ok: bool
    has_frontend: bool
    plugin_id: str
    build_hash: str = ""
    entries_count: int = 0
    chunks_count: int = 0
    files_count: int = 0
    duration_ms: int = 0
    error: str = ""
    manifest_path: str = ""


def _normalize_frontend_rel(raw: object) -> str:
    value = str(raw or "").strip().replace("\\", "/")
    while value.startswith("./"):
        value = value[2:]
    if value.startswith("frontend/"):
        value = value[len("frontend/"):]
    return value.strip("/")


def _extract_str_literal(node: ast.AST | None) -> str:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value.strip()
    return ""


def _extract_str_list_literal(node: ast.AST | None) -> list[str]:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [node.value.strip()] if node.value.strip() else []
    if isinstance(node, (ast.List, ast.Tuple)):
        items: list[str] = []
        for elt in node.elts:
            val = _extract_str_literal(elt)
            if val:
                items.append(val)
        return items
    return []


def _scan_backend_ast_entries(plugin_dir: Path) -> tuple[list[str], list[str]]:
    """纯 AST 静态提取后端声明的 frontend_component / dashboard_module 入口与样式。"""
    entries: list[str] = []
    styles: list[str] = []
    backend_dir = plugin_dir / "backend"
    if not backend_dir.is_dir():
        return entries, styles

    target_calls = {
        "frontend_component",
        "register_frontend_component",
        "register_dashboard_module",
        "dashboard_module",
    }

    for py_file in sorted(backend_dir.rglob("*.py")):
        # 跳过虚拟环境或测试目录
        parts = set(py_file.relative_to(backend_dir).parts)
        if parts & {"venv", ".venv", "__pycache__", "tests"}:
            continue
        try:
            tree = ast.parse(py_file.read_text(encoding="utf-8", errors="ignore"))
        except SyntaxError:
            continue

        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            call_name = ""
            if isinstance(func, ast.Name):
                call_name = func.id
            elif isinstance(func, ast.Attribute):
                call_name = func.attr
            if call_name not in target_calls:
                continue

            kw_map = {kw.arg: kw.value for kw in node.keywords if kw.arg}
            entry_val = (
                _extract_str_literal(kw_map.get("entry_file"))
                or _extract_str_literal(kw_map.get("entry"))
                or _extract_str_literal(kw_map.get("component"))
            )
            if not entry_val and len(node.args) >= 2 and call_name in {"frontend_component", "register_frontend_component"}:
                # 兼容位置参数形式 (name, entry_file, ...)
                candidate = _extract_str_literal(node.args[1])
                if candidate.endswith((".vue", ".ts", ".js")):
                    entry_val = candidate
            if entry_val:
                entries.append(entry_val)
            styles.extend(_extract_str_list_literal(kw_map.get("styles")))

    return entries, styles


def discover_plugin_frontend_spec(plugin_dir: str | Path, plugin_id: str = "") -> PluginFrontendSpec:
    """静态发现插件全部前端入口、声明样式与语言包（不执行插件代码）。"""
    root = Path(plugin_dir).resolve()
    manifest_path = root / "plugin.yaml"
    manifest: dict[str, Any] = {}
    if manifest_path.is_file():
        loaded = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
        if isinstance(loaded, dict):
            manifest = loaded

    resolved_id = plugin_id or str(manifest.get("id") or manifest.get("name") or root.name)
    frontend_dir = root / "frontend"
    if not frontend_dir.is_dir():
        return PluginFrontendSpec(resolved_id, False, (), (), ())

    entries: list[str] = []
    styles: list[str] = []

    config_entry = manifest.get("config_entry")
    if isinstance(config_entry, str):
        entries.append(config_entry)
    elif isinstance(config_entry, dict):
        if config_entry.get("entry_file"):
            entries.append(str(config_entry["entry_file"]))
        elif config_entry.get("entry"):
            entries.append(str(config_entry["entry"]))

    for list_key in ("frontend_components", "dashboard_modules", "host_slots"):
        items = manifest.get(list_key)
        if isinstance(items, list):
            for item in items:
                if not isinstance(item, dict):
                    continue
                for field_name in ("entry_file", "entry", "component"):
                    val = item.get(field_name)
                    if isinstance(val, str) and val.endswith((".vue", ".ts", ".js")):
                        entries.append(val)
                        break
                raw_styles = item.get("styles")
                if isinstance(raw_styles, list):
                    styles.extend(str(s) for s in raw_styles if isinstance(s, str))

    frontend_decl = manifest.get("frontend")
    if isinstance(frontend_decl, dict):
        raw_entries = frontend_decl.get("entries")
        if isinstance(raw_entries, list):
            for item in raw_entries:
                if isinstance(item, str):
                    entries.append(item)
                elif isinstance(item, dict) and item.get("entry_file"):
                    entries.append(str(item["entry_file"]))

    ast_entries, ast_styles = _scan_backend_ast_entries(root)
    entries.extend(ast_entries)
    styles.extend(ast_styles)

    # 去重并过滤为 frontend/ 内真实存在的文件
    normalized_entries: list[str] = []
    seen_entries: set[str] = set()
    for raw in entries:
        rel = _normalize_frontend_rel(raw)
        if not rel or rel in seen_entries:
            continue
        if (frontend_dir / rel).is_file():
            seen_entries.add(rel)
            normalized_entries.append(rel)

    # 如果 frontend/ 存在 .vue 顶层文件但 manifest/AST 未显式列出（例如自定义单页组件），仅在已发现为空时回落顶层 .vue
    if not normalized_entries:
        for candidate in sorted(frontend_dir.glob("*.vue")):
            rel = candidate.name
            if rel not in seen_entries:
                seen_entries.add(rel)
                normalized_entries.append(rel)

    normalized_styles: list[str] = []
    seen_styles: set[str] = set()
    for raw in styles:
        rel = _normalize_frontend_rel(raw)
        if rel and rel not in seen_styles and (frontend_dir / rel).is_file():
            seen_styles.add(rel)
            normalized_styles.append(rel)

    i18n_locales: list[str] = []
    i18n_dir = frontend_dir / "i18n"
    if i18n_dir.is_dir():
        for jf in sorted(i18n_dir.glob("*.json")):
            i18n_locales.append(jf.stem)

    has_frontend = bool(normalized_entries)
    return PluginFrontendSpec(
        plugin_id=resolved_id,
        has_frontend=has_frontend,
        entries=tuple(normalized_entries),
        styles=tuple(normalized_styles),
        i18n_locales=tuple(i18n_locales),
    )


def verify_frontend_manifest(
    plugin_dir: str | Path,
    plugin_id: str = "",
    *,
    verify_hashes: bool = True,
) -> tuple[bool, dict[str, Any] | None, str]:
    """校验插件预编译产物 manifest 的完整性、路径安全与内容指纹。"""
    root = Path(plugin_dir).resolve()
    dist_dir = (root / "frontend" / DIST_SUBDIR).resolve()
    manifest_file = dist_dir / MANIFEST_FILENAME
    if not manifest_file.is_file():
        return False, None, "缺少预编译产物清单 frontend/dist/frontend-manifest.json"
    try:
        manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
    except Exception as exc:
        return False, None, f"预编译清单解析失败: {exc}"
    if not isinstance(manifest, dict) or manifest.get("schema_version") != 1:
        return False, None, "预编译清单 schema_version 不受支持"
    if manifest.get("format") != "tenon-cjs-v1":
        return False, None, f"不支持的预编译产物格式: {manifest.get('format')}"
    if plugin_id and manifest.get("plugin_id") != plugin_id:
        return False, None, f"预编译清单 plugin_id 不匹配: {manifest.get('plugin_id')} != {plugin_id}"
    build_hash = str(manifest.get("build_hash") or "").strip()
    if len(build_hash) != 64:
        return False, None, "预编译清单缺少合法 build_hash"

    files_index = manifest.get("files")
    if not isinstance(files_index, dict) or not files_index:
        return False, None, "预编译清单文件索引为空"

    hash_lines: list[str] = []
    for rel_path in sorted(files_index.keys()):
        meta = files_index[rel_path]
        if not isinstance(rel_path, str) or not rel_path or rel_path.startswith("/") or ".." in Path(rel_path).parts:
            return False, None, f"预编译清单包含非法路径: {rel_path}"
        target = (dist_dir / rel_path).resolve()
        try:
            target.relative_to(dist_dir)
        except ValueError:
            return False, None, f"预编译清单路径越界: {rel_path}"
        if not target.is_file() or target.is_symlink():
            return False, None, f"预编译产物缺失或为软链接: {rel_path}"
        expected_sha = str((meta or {}).get("sha256") or "")
        if verify_hashes:
            actual_sha = hashlib.sha256(target.read_bytes()).hexdigest()
            if actual_sha != expected_sha:
                return False, None, f"预编译产物内容指纹校验失败: {rel_path}"
        hash_lines.append(f"{rel_path}:{expected_sha}")

    recomputed = hashlib.sha256("\n".join(hash_lines).encode("utf-8")).hexdigest()
    if recomputed != build_hash:
        return False, None, "预编译清单 build_hash 完整性校验失败"

    return True, manifest, ""


def read_verified_frontend_manifest(plugin_dir: str | Path, plugin_id: str = "") -> dict[str, Any] | None:
    """带 mtime 缓存地读取并验证插件预编译清单，失败返回 None。"""
    root = Path(plugin_dir).resolve()
    manifest_file = root / "frontend" / DIST_SUBDIR / MANIFEST_FILENAME
    try:
        st = manifest_file.stat()
    except OSError:
        return None
    cache_key = f"{root}:{plugin_id}"
    with _MANIFEST_CACHE_LOCK:
        cached = _MANIFEST_CACHE.get(cache_key)
        if cached and cached[0] == st.st_mtime_ns and cached[1] == st.st_size:
            return cached[2]
    ok, manifest, _err = verify_frontend_manifest(root, plugin_id=plugin_id, verify_hashes=True)
    if not ok or manifest is None:
        return None
    with _MANIFEST_CACHE_LOCK:
        _MANIFEST_CACHE[cache_key] = (st.st_mtime_ns, st.st_size, manifest)
    return manifest


def invalidate_frontend_manifest_cache(plugin_dir: str | Path | None = None) -> None:
    with _MANIFEST_CACHE_LOCK:
        if plugin_dir is None:
            _MANIFEST_CACHE.clear()
            return
        prefix = f"{Path(plugin_dir).resolve()}:"
        for key in [k for k in _MANIFEST_CACHE if k.startswith(prefix)]:
            _MANIFEST_CACHE.pop(key, None)


def build_plugin_frontend(
    plugin_dir: str | Path,
    plugin_id: str = "",
    *,
    out_dir: str | Path | None = None,
    timeout: int = 180,
) -> FrontendBuildResult:
    """在隔离环境中用宿主固定工具链构建插件前端产物（不运行插件自带脚本）。"""
    started = time.monotonic()
    spec = discover_plugin_frontend_spec(plugin_dir, plugin_id=plugin_id)
    if not spec.has_frontend:
        return FrontendBuildResult(
            ok=True,
            has_frontend=False,
            plugin_id=spec.plugin_id,
            duration_ms=int((time.monotonic() - started) * 1000),
        )

    node_bin = shutil.which("node")
    if not node_bin:
        return FrontendBuildResult(
            ok=False,
            has_frontend=True,
            plugin_id=spec.plugin_id,
            error="宿主缺少 node 运行时，无法预编译插件前端",
            duration_ms=int((time.monotonic() - started) * 1000),
        )
    if not BUILDER_SCRIPT.is_file():
        return FrontendBuildResult(
            ok=False,
            has_frontend=True,
            plugin_id=spec.plugin_id,
            error=f"缺少宿主前端构建脚本: {BUILDER_SCRIPT}",
            duration_ms=int((time.monotonic() - started) * 1000),
        )

    with tempfile.TemporaryDirectory(prefix=f"tenon-plugin-build-{spec.plugin_id}-") as tmpdir:
        spec_file = Path(tmpdir) / "spec.json"
        spec_file.write_text(
            json.dumps(
                {
                    "plugin_id": spec.plugin_id,
                    "entries": list(spec.entries),
                    "styles": list(spec.styles),
                    "i18n_locales": list(spec.i18n_locales),
                },
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        cmd = [
            node_bin,
            str(BUILDER_SCRIPT),
            "--plugin-id",
            spec.plugin_id,
            "--plugin-dir",
            str(Path(plugin_dir).resolve()),
            "--spec-json",
            str(spec_file),
        ]
        if out_dir is not None:
            cmd.extend(["--out-dir", str(Path(out_dir).resolve())])

        # 隔离环境变量：仅传入最小运行环境，禁用网络代理与插件 npm 脚本钩子
        isolated_env = {
            "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
            "HOME": tmpdir,
            "TMPDIR": tmpdir,
            "NODE_ENV": "production",
            "NO_PROXY": "*",
        }
        compiler_root = REPO_ROOT / "scripts" / "plugin-compiler" / "node_modules"
        if compiler_root.is_dir() and not (REPO_ROOT / "web_develop" / "node_modules").is_dir():
            isolated_env["TENON_PLUGIN_COMPILER_ROOT"] = str(compiler_root)
        try:
            proc = subprocess.run(
                cmd,
                cwd=tmpdir,
                env=isolated_env,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return FrontendBuildResult(
                ok=False,
                has_frontend=True,
                plugin_id=spec.plugin_id,
                error=f"插件前端构建超时（>{timeout}s）",
                duration_ms=int((time.monotonic() - started) * 1000),
            )

        if proc.returncode != 0:
            err_msg = (proc.stderr or proc.stdout or f"exit={proc.returncode}").strip()
            try:
                parsed_err = json.loads(err_msg.splitlines()[-1])
                if isinstance(parsed_err, dict) and parsed_err.get("error"):
                    err_msg = str(parsed_err["error"])
            except Exception:
                pass
            return FrontendBuildResult(
                ok=False,
                has_frontend=True,
                plugin_id=spec.plugin_id,
                error=err_msg[:2000],
                duration_ms=int((time.monotonic() - started) * 1000),
            )

        try:
            payload = json.loads((proc.stdout or "").strip().splitlines()[-1])
        except Exception as exc:
            return FrontendBuildResult(
                ok=False,
                has_frontend=True,
                plugin_id=spec.plugin_id,
                error=f"构建器输出解析失败: {exc}",
                duration_ms=int((time.monotonic() - started) * 1000),
            )

        invalidate_frontend_manifest_cache(plugin_dir)
        # 若构建输出到默认 dist，做一次宿主侧独立 sha256 校验
        if out_dir is None:
            ok, _manifest, verify_err = verify_frontend_manifest(plugin_dir, plugin_id=spec.plugin_id, verify_hashes=True)
            if not ok:
                return FrontendBuildResult(
                    ok=False,
                    has_frontend=True,
                    plugin_id=spec.plugin_id,
                    error=verify_err,
                    duration_ms=int((time.monotonic() - started) * 1000),
                )

        target_manifest = Path(out_dir or (Path(plugin_dir) / "frontend" / DIST_SUBDIR)) / MANIFEST_FILENAME
        return FrontendBuildResult(
            ok=True,
            has_frontend=True,
            plugin_id=spec.plugin_id,
            build_hash=str(payload.get("build_hash") or ""),
            entries_count=int(payload.get("entries_count") or 0),
            chunks_count=int(payload.get("chunks_count") or 0),
            files_count=int(payload.get("files_count") or 0),
            duration_ms=int((time.monotonic() - started) * 1000),
            manifest_path=str(target_manifest),
        )
