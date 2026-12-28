"""本地插件开发者工具链命令实现。"""

from __future__ import annotations

import hashlib
import ast
import json
import os
import platform
import subprocess
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from src.plugin_sdk.tools.manifest import load_manifest, validate_plugin_directory
from src.plugin_sdk.tools.packager import EXCLUDE_DIRS, EXCLUDE_FILENAMES, package_plugin


JS_BUDGET_INITIAL_GZIP_KB = 250
JS_BUDGET_CHUNK_GZIP_KB = 150
FORBIDDEN_FRONTEND_PATTERNS = {
    "raw_websocket": "new WebSocket(",
    "raw_eventsource": "new EventSource(",
    "direct_axios_import": "from 'axios'",
    "direct_axios_import_double": 'from "axios"',
    "hardcoded_api": '"/api/',
    "hardcoded_ws": '"/ws/',
}
WATCH_SUFFIXES = frozenset({".py", ".yaml", ".yml", ".json", ".vue", ".ts", ".tsx", ".js", ".jsx", ".css", ".scss", ".d.ts"})
TYPEGEN_DECLARATION_FILENAME = "tenon-plugin-env.d.ts"
TYPEGEN_TSCONFIG_FILENAME = "tsconfig.plugin.json"
PYRIGHTCONFIG_FILENAME = "pyrightconfig.json"
VSCODE_SETTINGS_PATH = ".vscode/settings.json"


@dataclass(frozen=True)
class ToolIssue:
    """单条工具问题：错误码、消息、严重级别与路径。"""

    code: str
    message: str
    severity: str = "warning"
    path: str = ""

    def to_dict(self) -> dict[str, Any]:
        """转为可序列化字典；空路径省略。"""
        data = {"code": self.code, "message": self.message, "severity": self.severity}
        if self.path:
            data["path"] = self.path
        return data


@dataclass(frozen=True)
class ToolReport:
    """工具命令报告：命令名、目录、成功标记、数据与问题列表。"""

    command: str
    plugin_dir: str
    ok: bool = True
    data: dict[str, Any] = field(default_factory=dict)
    issues: tuple[ToolIssue, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """转为可序列化字典；存在 error 问题时 ``ok`` 置假。"""
        return {
            "command": self.command,
            "plugin_dir": self.plugin_dir,
            "ok": self.ok and not any(issue.severity == "error" for issue in self.issues),
            "data": self.data,
            "issues": [issue.to_dict() for issue in self.issues],
        }


def _plugin_path(plugin_dir: str | os.PathLike[str]) -> Path:
    """把插件目录参数解析为绝对路径。"""
    return Path(plugin_dir).resolve()


def _manifest(plugin_dir: Path) -> dict[str, Any]:
    """读取插件 ``plugin.yaml``；不存在时返回空对象。"""
    path = plugin_dir / "plugin.yaml"
    if not path.exists():
        return {}
    return load_manifest(path)


def _frontend_dir(root: Path, manifest: dict[str, Any]) -> Path:
    """按 manifest 声明解析前端根目录，缺省为 ``frontend``。"""
    frontend = manifest.get("frontend") or {}
    frontend_root = "frontend"
    if isinstance(frontend, dict):
        frontend_root = str(frontend.get("root") or frontend_root)
    return root / frontend_root


def _package_manager(frontend_dir: Path) -> str:
    """按 lockfile 探测前端包管理器；无法判断时返回空字符串。"""
    if (frontend_dir / "pnpm-lock.yaml").exists():
        return "pnpm"
    if (frontend_dir / "yarn.lock").exists():
        return "yarn"
    if (frontend_dir / "package-lock.json").exists():
        return "npm"
    if (frontend_dir / "bun.lockb").exists():
        return "bun"
    return ""


def _read_json(value: str | None, *, default: Any = None) -> Any:
    """解析 JSON 字符串参数；空值返回 ``default``。

    Args:
        value: JSON 文本。
        default: 空值时返回的默认值。

    Returns:
        解析后的对象。

    Raises:
        ValueError: JSON 解析失败时抛出。
    """
    if value is None or str(value).strip() == "":
        return {} if default is None else default
    try:
        return json.loads(value)
    except json.JSONDecodeError as exc:
        raise ValueError(f"JSON 参数解析失败: {exc}") from exc


def _write_text_if_changed(path: Path, content: str) -> bool:
    """内容变化时写文件；返回是否实际写入。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() and path.read_text(encoding="utf-8") == content:
        return False
    path.write_text(content, encoding="utf-8")
    return True


def _write_json_if_changed(path: Path, payload: dict[str, Any]) -> bool:
    """以排序键 JSON 形式写文件（内容变化才写）；返回是否写入。"""
    content = json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    return _write_text_if_changed(path, content)


def _merge_json_file(path: Path, patch: dict[str, Any]) -> bool:
    """把补丁键值合并进已有 JSON 文件；有变化才写回。"""
    current: dict[str, Any] = {}
    if path.exists():
        try:
            loaded = json.loads(path.read_text(encoding="utf-8") or "{}")
            if isinstance(loaded, dict):
                current = loaded
        except json.JSONDecodeError:
            current = {}
    changed = False
    for key, value in patch.items():
        if current.get(key) != value:
            current[key] = value
            changed = True
    if changed or not path.exists():
        return _write_json_if_changed(path, current)
    return False


def _sha256_file(path: Path) -> str:
    """分块计算文件的 SHA-256 摘要。"""
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _host_url(host: str, path: str) -> str:
    """拼接宿主 API 完整 URL；未提供 host 时抛出 ``ValueError``。"""
    base = str(host or "").strip().rstrip("/")
    if not base:
        raise ValueError("需要传入 --host 才能调用宿主 API")
    if not path.startswith("/"):
        path = f"/{path}"
    return f"{base}{path}"


def _host_json_request(host: str, path: str, token: str = "", *, method: str = "GET", body: dict[str, Any] | None = None) -> dict[str, Any]:
    """向宿主发送 JSON 请求；HTTP 错误也归一化为状态码与响应体。"""
    data = None
    headers = {"Accept": "application/json"}
    if body is not None:
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(_host_url(host, path), data=data, headers=headers, method=method.upper())
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            text = response.read().decode("utf-8", errors="replace")
            return {
                "status": response.status,
                "body": json.loads(text) if text else None,
            }
    except urllib.error.HTTPError as exc:
        text = exc.read().decode("utf-8", errors="replace")
        try:
            body_payload = json.loads(text) if text else None
        except json.JSONDecodeError:
            body_payload = text
        return {"status": exc.code, "body": body_payload}


def _host_upload_file(host: str, path: str, token: str, file_path: Path, fields: dict[str, Any] | None = None) -> dict[str, Any]:
    """以 multipart/form-data 向宿主上传文件；HTTP 错误归一化返回。"""
    boundary = f"----tenon-plugin-{int(time.time() * 1000)}"
    chunks: list[bytes] = []
    for key, value in (fields or {}).items():
        chunks.append(f"--{boundary}\r\n".encode("utf-8"))
        chunks.append(f'Content-Disposition: form-data; name="{key}"\r\n\r\n'.encode("utf-8"))
        chunks.append(str(value).encode("utf-8"))
        chunks.append(b"\r\n")
    chunks.append(f"--{boundary}\r\n".encode("utf-8"))
    chunks.append(
        (
            f'Content-Disposition: form-data; name="file"; filename="{file_path.name}"\r\n'
            "Content-Type: application/zip\r\n\r\n"
        ).encode("utf-8")
    )
    chunks.append(file_path.read_bytes())
    chunks.append(b"\r\n")
    chunks.append(f"--{boundary}--\r\n".encode("utf-8"))
    headers = {
        "Accept": "application/json",
        "Content-Type": f"multipart/form-data; boundary={boundary}",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(_host_url(host, path), data=b"".join(chunks), headers=headers, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=120) as response:
            text = response.read().decode("utf-8", errors="replace")
            return {"status": response.status, "body": json.loads(text) if text else None}
    except urllib.error.HTTPError as exc:
        text = exc.read().decode("utf-8", errors="replace")
        try:
            body_payload = json.loads(text) if text else None
        except json.JSONDecodeError:
            body_payload = text
        return {"status": exc.code, "body": body_payload}


def _run(args: list[str], cwd: Path) -> dict[str, Any]:
    """在指定目录执行子进程并返回截断后的输出回执。"""
    proc = subprocess.run(args, cwd=str(cwd), text=True, capture_output=True, check=False)
    return {
        "args": args,
        "cwd": str(cwd),
        "returncode": proc.returncode,
        "stdout": proc.stdout[-12000:],
        "stderr": proc.stderr[-12000:],
    }


def _package_scripts(package_json: Path) -> tuple[dict[str, str], str]:
    """读取 ``package.json`` 的 scripts；返回脚本映射与错误说明。"""
    if not package_json.exists():
        return {}, "frontend/package.json 不存在"
    try:
        payload = json.loads(package_json.read_text(encoding="utf-8") or "{}")
    except json.JSONDecodeError as exc:
        return {}, f"frontend/package.json 解析失败: {exc}"
    scripts = payload.get("scripts") if isinstance(payload, dict) else {}
    if not isinstance(scripts, dict):
        return {}, "frontend/package.json scripts 必须是对象"
    return {str(key): str(value) for key, value in scripts.items()}, ""


def _frontend_test_script(target: str) -> str:
    """把测试目标映射为前端 npm script 名。"""
    if target == "component":
        return "test:component"
    if target == "e2e":
        return "test:e2e"
    if target == "a11y":
        return "test:a11y"
    return "test"


def run_hmr_dev_server(
    plugin_dir: str | os.PathLike[str],
    *,
    bind: str = "127.0.0.1",
    port: int = 5173,
    dry_run: bool = False,
    timeout_seconds: int = 0,
) -> ToolReport:
    """启动插件前端 Vue/Vite HMR dev server。

    Args:
        plugin_dir: 插件根目录。
        bind: dev server 绑定地址。
        port: dev server 端口。
        dry_run: 只输出启动命令，不启动长期进程。
        timeout_seconds: 最多运行秒数；0 表示持续运行。

    Returns:
        工具报告；缺 frontend/lockfile/package.json 时 ``ok`` 为假。
    """
    root = _plugin_path(plugin_dir)
    manifest = _manifest(root)
    frontend_dir = _frontend_dir(root, manifest)
    package_manager = _package_manager(frontend_dir)
    issues: list[ToolIssue] = []
    if not frontend_dir.exists():
        return ToolReport(
            "dev-hmr",
            str(root),
            ok=False,
            data={"frontend_dir": str(frontend_dir)},
            issues=(ToolIssue("frontend_missing", "插件没有 frontend 目录，无法启动 Vue HMR", "error", str(frontend_dir)),),
        )
    if not package_manager:
        return ToolReport(
            "dev-hmr",
            str(root),
            ok=False,
            data={"frontend_dir": str(frontend_dir)},
            issues=(ToolIssue("frontend_lockfile_missing", "缺少 lockfile，无法判断包管理器", "error", str(frontend_dir)),),
        )
    package_json = frontend_dir / "package.json"
    if not package_json.exists():
        return ToolReport(
            "dev-hmr",
            str(root),
            ok=False,
            data={"frontend_dir": str(frontend_dir), "package_manager": package_manager},
            issues=(ToolIssue("package_json_missing", "frontend/package.json 不存在，无法启动 dev server", "error", str(package_json)),),
        )
    try:
        package_payload = json.loads(package_json.read_text(encoding="utf-8") or "{}")
    except json.JSONDecodeError as exc:
        return ToolReport(
            "dev-hmr",
            str(root),
            ok=False,
            data={"frontend_dir": str(frontend_dir), "package_manager": package_manager},
            issues=(ToolIssue("package_json_invalid", f"frontend/package.json 解析失败: {exc}", "error", str(package_json)),),
        )
    scripts = package_payload.get("scripts") if isinstance(package_payload, dict) else {}
    if not isinstance(scripts, dict) or "dev" not in scripts:
        issues.append(ToolIssue("frontend_dev_script_missing", "frontend/package.json 缺少 scripts.dev", "error", str(package_json)))

    args = [package_manager, "run", "dev", "--", "--host", str(bind or "127.0.0.1"), "--port", str(int(port or 5173))]
    data = {
        "plugin_id": manifest.get("id", root.name),
        "frontend_dir": str(frontend_dir),
        "package_manager": package_manager,
        "args": args,
        "url": f"http://{bind or '127.0.0.1'}:{int(port or 5173)}",
        "env": {
            "SM_PLUGIN_ID": str(manifest.get("id") or root.name),
            "SM_PLUGIN_FRONTEND_ROOT": str(frontend_dir),
        },
        "hmr": {
            "vue_sfc": True,
            "source_map": True,
            "plugin_alias": "@/ -> frontend root",
            "virtual_modules": ["@tenon/plugin-sdk", "@tenon/plugin-ui"],
        },
    }
    if dry_run or issues:
        return ToolReport("dev-hmr", str(root), ok=not issues, data=data, issues=tuple(issues))

    env = os.environ.copy()
    env.update(data["env"])
    proc = subprocess.Popen(args, cwd=str(frontend_dir), env=env)
    try:
        returncode = proc.wait(timeout=int(timeout_seconds) if timeout_seconds else None)
    except subprocess.TimeoutExpired:
        proc.terminate()
        returncode = proc.wait(timeout=10)
    except KeyboardInterrupt:
        proc.terminate()
        returncode = proc.wait(timeout=10)
    data["returncode"] = returncode
    return ToolReport("dev-hmr", str(root), ok=returncode == 0, data=data)


def _watch_files(root: Path) -> dict[str, int]:
    """采集插件目录内关注文件的相对路径与修改时间快照。"""
    files: dict[str, int] = {}
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        rel_parts = path.relative_to(root).parts
        if any(part in EXCLUDE_DIRS or part == "node_modules" for part in rel_parts):
            continue
        if path.name in EXCLUDE_FILENAMES:
            continue
        if path.suffix.lower() not in WATCH_SUFFIXES and path.name != "plugin.yaml":
            continue
        files[path.relative_to(root).as_posix()] = int(path.stat().st_mtime_ns)
    return files


def _changed_paths(before: dict[str, int], after: dict[str, int]) -> list[str]:
    """对比两份文件快照，返回新增、删除或修改的路径列表。"""
    keys = sorted(set(before) | set(after))
    return [key for key in keys if before.get(key) != after.get(key)]


def watch_dev_plugin(
    plugin_dir: str | os.PathLike[str],
    *,
    host: str = "",
    token: str = "",
    interval: float = 1.0,
    write_types: bool = False,
    reload_plugin: bool = True,
    max_events: int = 0,
) -> ToolReport:
    """监听插件文件变化，触发校验、类型刷新与宿主 reload。

    Args:
        plugin_dir: 插件根目录。
        host: 宿主开发地址；配合 ``reload_plugin`` 触发插件重载。
        token: 调用宿主 API 的 Bearer token。
        interval: 轮询间隔秒数。
        write_types: 变化时是否同步写编辑器类型声明。
        reload_plugin: 校验通过后是否调用宿主 reload。
        max_events: 处理指定次数后退出；0 表示持续运行。

    Returns:
        工具报告，``data.watch`` 标记停止或完成，``data.events`` 为事件列表。
    """
    root = _plugin_path(plugin_dir)
    manifest = _manifest(root)
    plugin_id = str(manifest.get("id") or root.name)
    events: list[dict[str, Any]] = []
    last_snapshot = _watch_files(root)
    if write_types:
        typegen_plugin(root, write=True)

    try:
        while True:
            time.sleep(max(0.2, float(interval or 1.0)))
            current = _watch_files(root)
            changed = _changed_paths(last_snapshot, current)
            if not changed:
                continue
            validation = validate_plugin_directory(root, check_source=True).to_dict()
            event: dict[str, Any] = {
                "changed": changed,
                "validation": validation,
                "typegen": typegen_plugin(root, write=True).to_dict() if write_types else None,
                "reload": None,
            }
            if host and reload_plugin and validation.get("valid"):
                event["reload"] = _host_json_request(
                    host,
                    f"/api/plugins/{plugin_id}/reload",
                    token,
                    method="POST",
                    body={"confirm_sandbox_disable": False},
                )
            events.append(event)
            last_snapshot = current
            if max_events and len(events) >= int(max_events):
                break
    except KeyboardInterrupt:
        return ToolReport("dev", str(root), data={"plugin_id": plugin_id, "watch": "stopped", "events": events})

    return ToolReport("dev", str(root), data={"plugin_id": plugin_id, "watch": "completed", "events": events})


def build_dev_report(plugin_dir: str | os.PathLike[str]) -> ToolReport:
    """汇总插件 dev/HMR 工程配置检查报告。

    Args:
        plugin_dir: 插件根目录。

    Returns:
        工具报告，含前端目录、包管理器与 HMR 能力说明。
    """
    root = _plugin_path(plugin_dir)
    manifest = _manifest(root)
    frontend_dir = _frontend_dir(root, manifest)
    package_manager = _package_manager(frontend_dir)
    issues: list[ToolIssue] = []
    if frontend_dir.exists() and not package_manager:
        issues.append(ToolIssue("frontend_lockfile_missing", "前端目录缺少 lockfile，无法保证可复现构建", "warning", str(frontend_dir)))
    if manifest and not manifest.get("sdk_version"):
        issues.append(ToolIssue("sdk_version_missing", "manifest 未声明 sdk_version", "warning", "plugin.yaml"))
    if manifest and int(manifest.get("package_format") or 1) < 2:
        issues.append(ToolIssue("legacy_package_format", "新插件建议使用 package_format: 2", "warning", "plugin.yaml"))
    return ToolReport(
        "dev",
        str(root),
        data={
            "plugin_id": manifest.get("id", root.name),
            "frontend_dir": str(frontend_dir) if frontend_dir.exists() else "",
            "package_manager": package_manager,
            "hmr": {
                "vue": bool(frontend_dir.exists()),
                "backend_reload": True,
                "manifest_watch": True,
                "type_watch": True,
                "reload_keeps_last_good_runtime": True,
                "command": "tenon-plugin dev . --hmr",
            },
            "aliases": {"@/": "frontend root", "@tenon/*": "host virtual modules"},
        },
        issues=tuple(issues),
    )


def _decorator_call_name(decorator: ast.AST) -> str:
    """把装饰器表达式还原为点分名称（如 ``ctx.events.route``）。"""
    node = decorator.func if isinstance(decorator, ast.Call) else decorator
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    parts.reverse()
    return ".".join(parts)


def _attribute_chain(node: ast.AST) -> tuple[str, ...]:
    """返回调用表达式的属性链，用于识别 ``ctx.events.publish`` 一类调用。"""

    parts: list[str] = []
    current = node
    while isinstance(current, ast.Attribute):
        parts.append(current.attr)
        current = current.value
    if isinstance(current, ast.Name):
        parts.append(current.id)
    parts.reverse()
    return tuple(parts)


def _call_string_argument(call: ast.Call, keyword_names: tuple[str, ...] = ("name",)) -> str:
    """读取调用的第一个字符串参数或指定字符串关键字参数。"""

    return _call_string_argument_at(call, 0, keyword_names)


def _call_string_argument_at(call: ast.Call, index: int, keyword_names: tuple[str, ...] = ("name",)) -> str:
    """读取调用的指定位置字符串参数或指定字符串关键字参数。"""

    if call.args:
        try:
            positional = call.args[index]
        except IndexError:
            positional = None
        if isinstance(positional, ast.Constant) and isinstance(positional.value, str):
            return positional.value.strip()
    for keyword in call.keywords:
        if keyword.arg in keyword_names and isinstance(keyword.value, ast.Constant) and isinstance(keyword.value.value, str):
            return keyword.value.value.strip()
    return ""


def _decorator_string_arg(decorator: ast.AST, keyword_names: tuple[str, ...] = ("name",)) -> str:
    """读取装饰器的字符串名称，兼容位置参数和 ``name=`` 写法。"""

    if not isinstance(decorator, ast.Call):
        return ""
    return _call_string_argument(decorator, keyword_names)


def _decorator_keyword_string_arg(decorator: ast.AST, keyword_name: str) -> str:
    """读取装饰器的字符串关键字参数，不回退到位置参数。"""

    if not isinstance(decorator, ast.Call):
        return ""
    for keyword in decorator.keywords:
        if keyword.arg == keyword_name and isinstance(keyword.value, ast.Constant) and isinstance(keyword.value.value, str):
            return keyword.value.value.strip()
    return ""


def _decorator_string_list_arg(
    decorator: ast.AST,
    *,
    keyword_name: str,
    positional_index: int,
) -> list[str]:
    """读取装饰器中的字符串或字符串列表参数。"""

    if not isinstance(decorator, ast.Call):
        return []
    value_node: ast.AST | None = None
    if len(decorator.args) > positional_index:
        value_node = decorator.args[positional_index]
    for keyword in decorator.keywords:
        if keyword.arg == keyword_name:
            value_node = keyword.value
            break
    if isinstance(value_node, ast.Constant) and isinstance(value_node.value, str):
        return [value_node.value.strip()]
    if isinstance(value_node, (ast.List, ast.Tuple)):
        values: list[str] = []
        for item in value_node.elts:
            if isinstance(item, ast.Constant) and isinstance(item.value, str):
                values.append(item.value.strip())
        return [item for item in values if item]
    return []


def _normalize_contract_event_name(name: str) -> str:
    """标准化事件名称，兼容冒号和点分隔写法。"""

    return str(name or "").strip().replace(":", ".")


def _collect_event_call_symbols(call: ast.Call, symbols: dict[str, set[str]]) -> None:
    """从事件 publish/subscribe 调用中收集生产者和消费者。"""

    chain = _attribute_chain(call.func)
    if len(chain) < 2:
        if not chain or chain[-1] not in {"_create_outbox", "publish_domain_event"}:
            return
    event_index = 0
    if chain[-1:] == ("_create_outbox",):
        # 两种本地 helper 形态都支持：``(event_name, ...)`` 与
        # ``(repository, event_name, ...)``。首参为字面量时它就是事件名，
        # 否则声明的事件位于第二个参数。
        event_index = 0 if _call_string_argument_at(call, 0, ()) else 1
    event_name = _normalize_contract_event_name(
        _call_string_argument_at(call, event_index, ("name", "event_name"))
    )
    if not event_name:
        return
    if chain[-2:] in {("events", "publish"), ("events", "publish_sync")}:
        symbols["event_producers"].add(event_name)
        symbols["events"].add(event_name)
    elif chain[-1] in {"_create_outbox", "publish_domain_event"}:
        symbols["event_producers"].add(event_name)
        symbols["events"].add(event_name)
    elif chain[-2:] in {("events", "subscribe"), ("events", "subscribe_once")}:
        symbols["event_consumers"].add(event_name)
        symbols["events"].add(event_name)


def _record_cross_plugin_call(symbols: dict[str, set[str]], key: str, target_plugin_id: str, operation_name: str) -> None:
    """记录跨插件调用，使用稳定字符串便于 JSON 输出和后续校验。"""

    target = str(target_plugin_id or "").strip()
    operation = str(operation_name or "").strip()
    if target and operation:
        symbols[key].add(f"{target}::{operation}")


def _collect_cross_plugin_call_symbols(call: ast.Call, symbols: dict[str, set[str]]) -> None:
    """从 plugin_api / plugin_hook 调用中收集目标插件和操作名。"""

    chain = _attribute_chain(call.func)
    if not chain:
        return
    method = chain[-1]
    if method in {"call_plugin_api", "call_plugin_api_async"} or chain[-2:] in {("plugins", "call_api"), ("plugins", "call_api_async")}:
        target = _call_string_argument_at(call, 0, ("target_plugin_id", "plugin_id"))
        api_name = _call_string_argument_at(call, 1, ("api_name", "name"))
        _record_cross_plugin_call(symbols, "plugin_api_calls", target, api_name)
    elif method in {"trigger_plugin_hook", "trigger_plugin_hook_async"} or chain[-2:] in {("plugins", "trigger_hook"), ("plugins", "trigger_hook_async")}:
        target = _call_string_argument_at(call, 0, ("target_plugin_id", "plugin_id"))
        hook_name = _call_string_argument_at(call, 1, ("hook_name", "name"))
        _record_cross_plugin_call(symbols, "plugin_hook_calls", target, hook_name)


def _annotation_contract_type(annotation: ast.AST | None) -> str:
    """把 Python 返回注解折算成 JSON Schema 基础类型。"""

    if annotation is None:
        return ""
    text = ast.unparse(annotation).strip()
    normalized = text.replace("typing.", "")
    root = normalized.split("[", 1)[0].split("|", 1)[0].strip()
    type_map = {
        "dict": "object",
        "Dict": "object",
        "Mapping": "object",
        "MutableMapping": "object",
        "list": "array",
        "List": "array",
        "Sequence": "array",
        "tuple": "array",
        "Tuple": "array",
        "str": "string",
        "int": "integer",
        "float": "number",
        "bool": "boolean",
        "None": "null",
        "NoneType": "null",
    }
    return type_map.get(root, normalized)


def _record_return_type(symbols: dict[str, set[str]], key: str, name: str, return_type: str) -> None:
    """记录契约入口返回类型，保留空字符串用于提示缺失注解。"""

    entry_name = str(name or "").strip()
    if entry_name:
        symbols[key].add(f"{entry_name}::{return_type}")


def _record_api_route_symbol(
    symbols: dict[str, set[str]],
    *,
    path: str,
    methods: list[str],
    handler: str,
    required_permission: str,
) -> None:
    """记录 Python Hook 声明的 API 路由，供契约文件增量匹配。"""

    key_path, key_methods = _api_route_key({"path": path, "methods": methods or ["GET"]})
    if not key_path:
        return
    method_text = ",".join(key_methods)
    route_key = f"{key_path}::{method_text}"
    symbols["api_routes"].add(route_key)
    if handler:
        symbols["api_route_handlers"].add(f"{route_key}::{handler}")
    if required_permission:
        symbols["api_route_permissions"].add(f"{route_key}::{required_permission}")


def _collect_backend_contract_symbols(root: Path) -> dict[str, set[str]]:
    """静态扫描 backend 源码，收集契约相关符号（路由、事件、跨插件调用等）。"""
    symbols: dict[str, set[str]] = {
        "callables": set(),
        "handlers": set(),
        "api_routes": set(),
        "api_route_handlers": set(),
        "api_route_permissions": set(),
        "events": set(),
        "event_producers": set(),
        "event_consumers": set(),
        "plugin_apis": set(),
        "plugin_hooks": set(),
        "plugin_api_calls": set(),
        "plugin_hook_calls": set(),
        "plugin_api_return_types": set(),
        "plugin_hook_return_types": set(),
    }
    backend = root / "backend"
    if not backend.is_dir():
        return symbols
    for path in sorted(backend.rglob("*.py")):
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        except (SyntaxError, UnicodeDecodeError):
            continue
        rel = path.relative_to(backend)
        module_parts = list(rel.with_suffix("").parts)
        if module_parts[-1:] == ["__init__"]:
            module_parts = module_parts[:-1]
        module = ".".join(module_parts)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                _collect_event_call_symbols(node, symbols)
                _collect_cross_plugin_call_symbols(node, symbols)
                continue
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            names = {node.name}
            if module:
                names.add(f"{module}.{node.name}")
                names.add(f"backend.{module}.{node.name}")
            else:
                names.add(f"backend.{node.name}")
            symbols["callables"].update(names)
            return_type = _annotation_contract_type(node.returns) if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) else ""
            for decorator in node.decorator_list:
                decorator_name = _decorator_call_name(decorator)
                first_arg = _decorator_string_arg(decorator, ("name", "event_name", "path"))
                if decorator_name.endswith(".route") or decorator_name == "route":
                    _record_api_route_symbol(
                        symbols,
                        path=first_arg,
                        methods=_decorator_string_list_arg(decorator, keyword_name="methods", positional_index=1) or ["GET"],
                        handler=node.name,
                        required_permission=_decorator_keyword_string_arg(decorator, "required_permission"),
                    )
                elif decorator_name.endswith(".handler") or decorator_name == "handler":
                    symbols["handlers"].add(first_arg or node.name)
                elif decorator_name.endswith(".event") or decorator_name == "event":
                    event_name = _normalize_contract_event_name(first_arg or node.name)
                    symbols["events"].add(event_name)
                    symbols["event_consumers"].add(event_name)
                elif decorator_name.endswith(".plugin_api") or decorator_name == "plugin_api":
                    api_name = first_arg or node.name
                    symbols["plugin_apis"].add(api_name)
                    _record_return_type(symbols, "plugin_api_return_types", api_name, return_type)
                elif decorator_name.endswith(".plugin_hook") or decorator_name == "plugin_hook":
                    hook_name = first_arg or node.name
                    symbols["plugin_hooks"].add(hook_name)
                    _record_return_type(symbols, "plugin_hook_return_types", hook_name, return_type)
    return symbols


def _handler_exists(handler: str, symbols: dict[str, set[str]]) -> bool:
    """判断 handler 名称是否存在于已收集的可调用符号中。"""
    handler = str(handler or "").strip()
    if not handler:
        return False
    candidates = {handler, handler.split(".")[-1]}
    return bool(candidates & symbols["callables"] or candidates & symbols["handlers"])


def _load_contract_json_files(root: Path, section: str) -> list[dict[str, Any]]:
    """加载 ``contracts/<section>`` 下的全部 ``*.schema.json`` 契约文件。"""
    contract_dir = root / "contracts" / section
    if not contract_dir.is_dir():
        return []
    payloads: list[dict[str, Any]] = []
    for path in sorted(contract_dir.glob("*.schema.json")):
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            payloads.append({"__path": str(path.relative_to(root)), "__error": f"JSON 解析失败: {exc}"})
            continue
        if isinstance(payload, dict):
            payload["__path"] = str(path.relative_to(root))
            payloads.append(payload)
        else:
            payloads.append({"__path": str(path.relative_to(root)), "__error": "契约文件顶层必须是对象"})
    return payloads


def _contract_declares_section(manifest: dict[str, Any], section: str) -> bool:
    """判断 manifest 的 ``contracts`` 声明是否包含指定 section。"""
    contracts = manifest.get("contracts")
    if contracts is True:
        return True
    if isinstance(contracts, dict):
        value = contracts.get(section) or contracts.get(section.replace("-", "_"))
        return bool(value)
    if isinstance(contracts, list):
        return section in contracts or section.replace("-", "_") in contracts
    return False


def _contract_records(payloads: list[dict[str, Any]], section: str) -> list[dict[str, Any]]:
    """把契约文件载荷展开为逐条记录，解析错误也作为记录保留。"""
    key = {
        "api": "routes",
        "events": "events",
        "hooks": "hooks",
        "plugin-api": "plugin_api",
    }.get(section, section)
    records: list[dict[str, Any]] = []
    for payload in payloads:
        if payload.get("__error"):
            records.append(payload)
            continue
        items = payload.get(key)
        if items is None and section == "api" and payload.get("path"):
            items = [payload]
        if items is None and section in {"events", "hooks", "plugin-api"} and payload.get("name"):
            items = [payload]
        if isinstance(items, list):
            for item in items:
                if isinstance(item, dict):
                    merged = dict(item)
                    merged.setdefault("__path", payload.get("__path", ""))
                    records.append(merged)
                else:
                    records.append({"__path": payload.get("__path", ""), "__error": f"{section} 契约项必须是对象"})
        else:
            records.append({"__path": payload.get("__path", ""), "__error": f"{section} 契约缺少 {key} 列表"})
    return records


def _api_route_key(route: dict[str, Any]) -> tuple[str, tuple[str, ...]]:
    """归一化 API 路由为 ``(去首尾斜杠路径, 排序后方法元组)``。"""
    methods = route.get("methods") or route.get("method") or ["GET"]
    if isinstance(methods, str):
        methods = [methods]
    method_tuple = tuple(sorted(str(method or "").upper() for method in methods if str(method or "").strip()))
    return str(route.get("path") or "").strip().strip("/"), method_tuple


def _backend_api_route_records(symbols: dict[str, set[str]]) -> list[dict[str, Any]]:
    """将 Python Hook route 符号还原为 API route 记录。"""

    handlers: dict[str, str] = {}
    for value in symbols.get("api_route_handlers", set()):
        parts = value.split("::", 2)
        if len(parts) == 3:
            handlers[f"{parts[0]}::{parts[1]}"] = parts[2]
    permissions: dict[str, str] = {}
    for value in symbols.get("api_route_permissions", set()):
        parts = value.split("::", 2)
        if len(parts) == 3:
            permissions[f"{parts[0]}::{parts[1]}"] = parts[2]
    records: list[dict[str, Any]] = []
    for value in sorted(symbols.get("api_routes", set())):
        path, methods_text = _split_cross_plugin_call(value)
        if not path:
            continue
        methods = [method for method in methods_text.split(",") if method]
        key = f"{path}::{methods_text}"
        records.append({
            "path": path,
            "methods": methods or ["GET"],
            "handler": handlers.get(key, ""),
            "required_permission": permissions.get(key, ""),
        })
    return records


def _event_contract_direction(item: dict[str, Any]) -> str:
    """读取事件契约方向，兼容 direction/role/producer/consumer 写法。"""

    direction = str(item.get("direction") or item.get("role") or "").strip().lower()
    if direction:
        return direction
    if item.get("producer") is True or item.get("emits") is True:
        return "producer"
    if item.get("consumer") is True or item.get("subscribes") is True:
        return "consumer"
    return ""


def _manifest_dependency_ids(manifest: dict[str, Any]) -> set[str]:
    """读取 manifest 中声明的依赖插件 ID。"""

    result: set[str] = set()
    for item in manifest.get("dependencies") or []:
        if isinstance(item, str):
            value = item.strip()
        elif isinstance(item, dict):
            value = str(item.get("id") or item.get("plugin") or item.get("plugin_id") or "").strip()
        else:
            value = ""
        if value:
            result.add(value)
    return result


def _has_scoped_permission(permissions: set[str], prefix: str, target_plugin_id: str, operation_name: str) -> bool:
    """检查跨插件调用是否具备 scoped 权限。"""

    target = str(target_plugin_id or "").strip()
    operation = str(operation_name or "").strip()
    if not target or not operation:
        return False
    scoped = f"{prefix}:{target}.{operation}"
    wildcard = f"{prefix}:{target}.*"
    return scoped in permissions or wildcard in permissions


def _split_cross_plugin_call(value: str) -> tuple[str, str]:
    """拆分跨插件调用符号。"""

    if "::" not in value:
        return "", ""
    target, operation = value.split("::", 1)
    return target.strip(), operation.strip()


def _symbol_entry_map(values: set[str]) -> dict[str, str]:
    """把 ``name::value`` 形式的符号集合转换为字典。"""

    result: dict[str, str] = {}
    for value in values:
        name, mapped = _split_cross_plugin_call(value)
        if name:
            result[name] = mapped
    return result


def _contract_schema_type(item: dict[str, Any], *keys: str) -> str:
    """读取契约 schema 的基础 type 字段。"""

    for key in keys:
        schema = item.get(key)
        if isinstance(schema, dict):
            schema_type = schema.get("type")
            if isinstance(schema_type, str):
                return schema_type.strip()
            if isinstance(schema_type, list):
                return "|".join(str(value).strip() for value in schema_type if str(value).strip())
    return ""


def _schema_type_matches_annotation(expected: str, actual: str) -> bool:
    """判断 JSON Schema 基础类型是否和返回注解兼容。"""

    expected_values = {item.strip() for item in str(expected or "").split("|") if item.strip()}
    if not expected_values:
        return True
    if actual in expected_values:
        return True
    if actual == "number" and {"integer", "number"} & expected_values:
        return True
    return False


def _validate_return_type_contract(
    issues: list[ToolIssue],
    *,
    section: str,
    name: str,
    item: dict[str, Any],
    return_types: dict[str, str],
) -> None:
    """校验 Hook/plugin_api 返回类型契约。"""

    code_section = section.replace("-", "_")
    expected_type = _contract_schema_type(item, "return_schema", "response_schema")
    if not expected_type:
        return
    actual_type = return_types.get(name)
    if actual_type is None:
        return
    if not actual_type:
        issues.append(ToolIssue(
            f"contract_{code_section}_return_annotation_missing",
            f"{section} {name} 声明了返回 schema，但 handler 缺少返回类型注解",
            "warning",
            item.get("__path", ""),
        ))
        return
    if not _schema_type_matches_annotation(expected_type, actual_type):
        issues.append(ToolIssue(
            f"contract_{code_section}_return_type_mismatch",
            f"{section} {name} 返回类型注解 {actual_type} 与契约 schema type {expected_type} 不一致",
            "error",
            item.get("__path", ""),
        ))


def _validate_cross_plugin_calls(
    issues: list[ToolIssue],
    *,
    plugin_id: str,
    call_values: set[str],
    dependency_ids: set[str],
    permissions: set[str],
    permission_prefix: str,
    label: str,
) -> None:
    """校验跨插件调用是否声明依赖和权限。"""

    broad_permission = permission_prefix in permissions
    for value in sorted(call_values):
        target, operation = _split_cross_plugin_call(value)
        if not target or not operation or target == plugin_id:
            continue
        if target not in dependency_ids:
            issues.append(ToolIssue(
                f"contract_{label}_dependency_missing",
                f"{label} 调用未在 dependencies 声明目标插件: {target}.{operation}",
                "error",
                "plugin.yaml",
            ))
        has_scoped = _has_scoped_permission(permissions, permission_prefix, target, operation)
        if not broad_permission and not has_scoped:
            issues.append(ToolIssue(
                f"contract_{label}_permission_missing",
                f"{label} 调用缺少权限: {permission_prefix}:{target}.{operation}",
                "error",
                "plugin.yaml",
            ))
        elif broad_permission and not has_scoped:
            issues.append(ToolIssue(
                f"contract_{label}_scoped_permission_missing",
                f"{label} 调用建议声明 scoped 权限: {permission_prefix}:{target}.{operation}",
                "warning",
                "plugin.yaml",
            ))


def validate_contracts(plugin_dir: str | os.PathLike[str]) -> ToolReport:
    """校验 manifest 声明、后端符号与 contracts/ 契约文件的一致性。

    Args:
        plugin_dir: 插件根目录。

    Returns:
        工具报告，``data`` 含后端符号与契约文件清单。
    """
    root = _plugin_path(plugin_dir)
    manifest = _manifest(root)
    manifest_report = validate_plugin_directory(root, check_source=True)
    issues: list[ToolIssue] = [
        ToolIssue(issue.code, issue.message, issue.severity, issue.path)
        for issue in manifest_report.issues
    ]
    symbols = _collect_backend_contract_symbols(root)
    plugin_api_return_types = _symbol_entry_map(symbols["plugin_api_return_types"])
    plugin_hook_return_types = _symbol_entry_map(symbols["plugin_hook_return_types"])
    permissions = {
        item.get("permission") if isinstance(item, dict) else item
        for item in (manifest.get("permissions") or [])
    }
    permissions = {str(item or "").strip() for item in permissions if str(item or "").strip()}
    plugin_id = str(manifest.get("id") or root.name)
    dependency_ids = _manifest_dependency_ids(manifest)

    for route in manifest.get("api_routes") or []:
        if not isinstance(route, dict):
            continue
        handler = str(route.get("handler") or "").strip()
        if handler and not _handler_exists(handler, symbols):
            issues.append(ToolIssue("contract_api_handler_missing", f"API route handler 不存在: {handler}", "error", "plugin.yaml"))
        required_permission = str(route.get("required_permission") or "").strip()
        if required_permission and required_permission not in {"allowAny", "authenticated"} and required_permission not in permissions and not required_permission.startswith("plugin."):
            issues.append(ToolIssue("contract_api_permission_not_declared", f"API route 权限未在 manifest permissions 声明: {required_permission}", "warning", "plugin.yaml"))

    for item in manifest.get("plugin_apis") or []:
        if isinstance(item, dict):
            handler = str(item.get("handler") or "").strip()
            name = str(item.get("name") or "").strip()
            if handler and not _handler_exists(handler, symbols):
                issues.append(ToolIssue("contract_plugin_api_handler_missing", f"plugin_api handler 不存在: {handler}", "error", "plugin.yaml"))
            if name and name not in symbols["plugin_apis"] and not handler:
                issues.append(ToolIssue("contract_plugin_api_not_implemented", f"plugin_api 未在后端声明: {name}", "warning", "plugin.yaml"))

    for item in manifest.get("plugin_hooks") or []:
        if isinstance(item, dict):
            handler = str(item.get("handler") or "").strip()
            name = str(item.get("name") or "").strip()
            if handler and not _handler_exists(handler, symbols):
                issues.append(ToolIssue("contract_plugin_hook_handler_missing", f"plugin_hook handler 不存在: {handler}", "error", "plugin.yaml"))
            if name and name not in symbols["plugin_hooks"] and not handler:
                issues.append(ToolIssue("contract_plugin_hook_not_implemented", f"plugin_hook 未在后端声明: {name}", "warning", "plugin.yaml"))

    _validate_cross_plugin_calls(
        issues,
        plugin_id=plugin_id,
        call_values=symbols["plugin_api_calls"],
        dependency_ids=dependency_ids,
        permissions=permissions,
        permission_prefix="plugin.api",
        label="plugin_api",
    )
    _validate_cross_plugin_calls(
        issues,
        plugin_id=plugin_id,
        call_values=symbols["plugin_hook_calls"],
        dependency_ids=dependency_ids,
        permissions=permissions,
        permission_prefix="plugin.hook",
        label="plugin_hook",
    )

    loaded_contracts = {section: _load_contract_json_files(root, section) for section in ("api", "events", "hooks", "plugin-api")}
    contract_records = {section: _contract_records(payloads, section) for section, payloads in loaded_contracts.items()}
    contract_dir_exists = (root / "contracts").is_dir()
    for section, payloads in loaded_contracts.items():
        for payload in payloads:
            if payload.get("__error"):
                issues.append(ToolIssue("contract_schema_invalid", payload["__error"], "error", payload.get("__path", "")))
    if not contract_dir_exists and any(manifest.get(key) for key in ("api_routes", "events", "plugin_hooks", "plugin_apis")):
        issues.append(ToolIssue("contract_files_missing", "插件声明了 API/Event/Hook/plugin_api，但缺少 contracts/ 契约目录", "warning", "contracts"))

    api_contracts = [item for item in contract_records["api"] if not item.get("__error")]
    api_contract_keys = {_api_route_key(item): item for item in api_contracts}
    api_routes = [
        route
        for route in manifest.get("api_routes") or []
        if isinstance(route, dict)
    ]
    api_routes.extend(_backend_api_route_records(symbols))
    api_route_keys = {_api_route_key(route): route for route in api_routes}
    for contract in api_contracts:
        key = _api_route_key(contract)
        route = api_route_keys.get(key)
        if route is None:
            issues.append(ToolIssue("contract_api_route_not_declared", f"API route 契约没有对应 manifest 声明: {key[0]} {','.join(key[1])}", "error", contract.get("__path", "")))
            continue
        if str(contract.get("handler") or route.get("handler") or "").strip() != str(route.get("handler") or "").strip():
            issues.append(ToolIssue("contract_api_handler_mismatch", f"API route {key[0]} handler 与契约不一致", "error", contract.get("__path", "")))
        if contract.get("required_permission") and str(contract.get("required_permission")) != str(route.get("required_permission") or ""):
            issues.append(ToolIssue("contract_api_permission_mismatch", f"API route {key[0]} required_permission 与契约不一致", "error", contract.get("__path", "")))
        if "request_schema" not in contract:
            issues.append(ToolIssue("contract_api_request_schema_missing", f"API route {key[0]} 缺少 request_schema", "warning", contract.get("__path", "")))
        if "response_schema" not in contract:
            issues.append(ToolIssue("contract_api_response_schema_missing", f"API route {key[0]} 缺少 response_schema", "warning", contract.get("__path", "")))
    if _contract_declares_section(manifest, "api"):
        for route in api_routes:
            key = _api_route_key(route)
            if key not in api_contract_keys:
                issues.append(ToolIssue("contract_api_route_missing", f"API route 缺少契约文件覆盖: {key[0]} {','.join(key[1])}", "error", "contracts/api"))
                continue

    manifest_events = set()
    for event in manifest.get("events") or []:
        if isinstance(event, str):
            manifest_events.add(_normalize_contract_event_name(event))
        elif isinstance(event, dict):
            event_name = _normalize_contract_event_name(str(event.get("name") or ""))
            manifest_events.add(event_name)
            handler = str(event.get("handler") or "").strip()
            if handler and not _handler_exists(handler, symbols):
                issues.append(ToolIssue("contract_event_handler_missing", f"事件 handler 不存在: {handler}", "error", "plugin.yaml"))
    event_contracts = [item for item in contract_records["events"] if not item.get("__error")]
    if event_contracts or _contract_declares_section(manifest, "events"):
        for item in event_contracts:
            name = _normalize_contract_event_name(str(item.get("name") or ""))
            if not name:
                issues.append(ToolIssue("contract_event_name_missing", "事件契约缺少 name", "error", item.get("__path", "")))
                continue
            direction = _event_contract_direction(item)
            if direction in {"producer", "publish", "publisher", "emit", "emitter"} and name not in symbols["event_producers"]:
                issues.append(ToolIssue("contract_event_producer_missing", f"事件契约声明生产者但源码未发布事件: {name}", "error", item.get("__path", "")))
            if direction in {"consumer", "subscribe", "subscriber", "handler"} and name not in symbols["event_consumers"] and name not in manifest_events:
                issues.append(ToolIssue("contract_event_consumer_missing", f"事件契约声明消费者但源码未订阅事件: {name}", "error", item.get("__path", "")))
            if name not in manifest_events and name not in symbols["events"]:
                issues.append(ToolIssue("contract_event_without_producer_or_consumer", f"事件契约没有对应 manifest 声明或后端订阅: {name}", "error", item.get("__path", "")))
            if "payload_schema" not in item:
                issues.append(ToolIssue("contract_event_payload_schema_missing", f"事件 {name} 缺少 payload_schema", "warning", item.get("__path", "")))

    for section, manifest_key, symbol_key in (("hooks", "plugin_hooks", "plugin_hooks"), ("plugin-api", "plugin_apis", "plugin_apis")):
        manifest_names = {
            str(item.get("name") or "").strip()
            for item in manifest.get(manifest_key) or []
            if isinstance(item, dict)
        }
        return_types = plugin_hook_return_types if section == "hooks" else plugin_api_return_types
        records = [item for item in contract_records[section] if not item.get("__error")]
        if records or _contract_declares_section(manifest, section):
            for item in records:
                name = str(item.get("name") or "").strip()
                if not name:
                    issues.append(ToolIssue(f"contract_{section}_name_missing", f"{section} 契约缺少 name", "error", item.get("__path", "")))
                    continue
                if name not in manifest_names and name not in symbols[symbol_key]:
                    issues.append(ToolIssue(f"contract_{section}_not_declared", f"{section} 契约没有 manifest 或后端声明: {name}", "error", item.get("__path", "")))
                if "request_schema" not in item and "arguments_schema" not in item:
                    issues.append(ToolIssue(f"contract_{section}_request_schema_missing", f"{section} {name} 缺少 request/arguments schema", "warning", item.get("__path", "")))
                if "response_schema" not in item and "return_schema" not in item:
                    issues.append(ToolIssue(f"contract_{section}_response_schema_missing", f"{section} {name} 缺少 response/return schema", "warning", item.get("__path", "")))
                _validate_return_type_contract(
                    issues,
                    section=section,
                    name=name,
                    item=item,
                    return_types=return_types,
                )

    return ToolReport(
        "contract",
        str(root),
        data={
            "plugin_id": manifest.get("id", root.name),
            "backend_symbols": {key: sorted(value) for key, value in symbols.items()},
            "contracts": {
                section: [item.get("__path", "") for item in payloads]
                for section, payloads in loaded_contracts.items()
            },
        },
        issues=tuple(issues),
    )


def run_test(plugin_dir: str | os.PathLike[str], target: str = "all", *, passthrough: bool = False) -> ToolReport:
    """按计划运行或规划插件测试（unit/contract/security/前端各目标）。

    Args:
        plugin_dir: 插件根目录。
        target: 测试目标；``all`` 表示全部。
        passthrough: 为真时实际执行发现的 pytest/npm 命令。

    Returns:
        工具报告，``data.results`` 为各测试 kind 的执行或跳过回执。
    """
    root = _plugin_path(plugin_dir)
    target = str(target or "all").strip() or "all"
    explicit_target = target != "all"
    issues: list[ToolIssue] = []
    results: list[dict[str, Any]] = []

    if target in {"all", "unit", "contract", "security"}:
        report = validate_plugin_directory(root, check_source=True)
        results.append({"kind": "manifest_contract", "result": report.to_dict()})
        if not report.valid:
            issues.append(ToolIssue("manifest_contract_failed", "manifest/source 契约校验失败", "error", report.manifest_path))

    if target in {"all", "contract"}:
        contract_report = validate_contracts(root)
        results.append({"kind": "api_event_hook_contract", "result": contract_report.to_dict()})
        for issue in contract_report.issues:
            if issue.severity == "error":
                issues.append(ToolIssue(issue.code, issue.message, issue.severity, issue.path))

    tests_dir = root / "tests"
    if target in {"all", "unit", "security"}:
        pytest_args = [sys.executable, "-m", "pytest", "tests"]
        missing_code = "unit_tests_missing"
        missing_message = "插件缺少 tests 目录，无法运行 unit 测试"
        if target == "security":
            pytest_args = [sys.executable, "-m", "pytest", "tests/security"]
            missing_code = "security_tests_missing"
            missing_message = "插件缺少 tests/security 目录，无法运行 security 测试"
        if target == "all" and not tests_dir.exists():
            results.append({"kind": "python_tests", "skipped": "tests directory not found"})
        elif target == "security" and not (tests_dir / "security").exists():
            issues.append(ToolIssue(missing_code, missing_message, "error" if explicit_target else "warning", str(tests_dir / "security")))
            results.append({"kind": "python_tests", "target": "security", "skipped": "tests/security directory not found"})
        elif tests_dir.exists():
            if passthrough:
                results.append(_run(pytest_args, root))
            else:
                results.append({"kind": "python_tests", "args": pytest_args, "skipped": "pass --run to execute"})
        else:
            issues.append(ToolIssue(missing_code, missing_message, "error", str(tests_dir)))
            results.append({"kind": "python_tests", "target": target, "skipped": "tests directory not found"})

    frontend_dir = root / "frontend"
    package_manager = _package_manager(frontend_dir)
    if target in {"all", "component", "e2e", "a11y"}:
        script = _frontend_test_script(target)
        if not frontend_dir.exists():
            severity = "error" if explicit_target else "warning"
            issues.append(ToolIssue("frontend_missing_for_test", f"插件缺少 frontend 目录，无法运行 {target} 前端测试", severity, str(frontend_dir)))
            results.append({"kind": "frontend_tests", "target": target, "skipped": "frontend directory not found"})
        elif not package_manager:
            severity = "error" if explicit_target else "warning"
            issues.append(ToolIssue("frontend_package_manager_missing", f"frontend 缺少 lockfile，无法运行 {target} 前端测试", severity, str(frontend_dir)))
            results.append({"kind": "frontend_tests", "target": target, "skipped": "frontend lockfile not found"})
        else:
            scripts, script_error = _package_scripts(frontend_dir / "package.json")
            if script_error:
                severity = "error" if explicit_target else "warning"
                issues.append(ToolIssue("frontend_package_json_invalid", script_error, severity, str(frontend_dir / "package.json")))
                results.append({"kind": "frontend_tests", "target": target, "skipped": script_error})
            elif script not in scripts:
                severity = "error" if explicit_target else "warning"
                issues.append(ToolIssue("frontend_test_script_missing", f"frontend/package.json 缺少 scripts.{script}", severity, str(frontend_dir / "package.json")))
                results.append({"kind": "frontend_tests", "target": target, "script": script, "skipped": "script not found"})
            else:
                args = [package_manager, "run", script]
                if passthrough:
                    results.append(_run(args, frontend_dir))
                else:
                    results.append({"kind": "frontend_tests", "args": args, "skipped": "pass --run to execute"})

    return ToolReport("test", str(root), data={"target": target, "results": results}, issues=tuple(issues))


def analyze_plugin(plugin_dir: str | os.PathLike[str]) -> ToolReport:
    """分析插件前端源码体积并对照构建预算给出提示。

    Args:
        plugin_dir: 插件根目录。

    Returns:
        工具报告，``data`` 含预算与前端文件清单。
    """
    root = _plugin_path(plugin_dir)
    issues: list[ToolIssue] = []
    files: list[dict[str, Any]] = []
    frontend_dir = root / "frontend"
    if frontend_dir.exists():
        for path in sorted(frontend_dir.rglob("*")):
            if not path.is_file() or any(part == "node_modules" for part in path.parts):
                continue
            if path.suffix.lower() not in {".js", ".mjs", ".ts", ".tsx", ".vue", ".css"}:
                continue
            size = path.stat().st_size
            rel = path.relative_to(root).as_posix()
            files.append({"path": rel, "bytes": size})
            if size > JS_BUDGET_CHUNK_GZIP_KB * 1024 * 3:
                issues.append(ToolIssue("large_frontend_source", f"{rel} 体积较大，建议懒加载或拆分", "warning", rel))
    return ToolReport(
        "analyze",
        str(root),
        data={
            "budgets": {
                "initial_js_gzip_kb": JS_BUDGET_INITIAL_GZIP_KB,
                "lazy_chunk_gzip_kb": JS_BUDGET_CHUNK_GZIP_KB,
            },
            "frontend_files": files,
        },
        issues=tuple(issues),
    )


def profile_plugin(plugin_dir: str | os.PathLike[str]) -> ToolReport:
    """扫描插件前端源码中的禁止模式（裸 WebSocket、直连 axios、硬编码路径）。

    Args:
        plugin_dir: 插件根目录。

    Returns:
        工具报告，命中禁止模式时含 error 级问题。
    """
    root = _plugin_path(plugin_dir)
    issues: list[ToolIssue] = []
    frontend_dir = root / "frontend"
    if frontend_dir.exists():
        for path in sorted(frontend_dir.rglob("*")):
            if not path.is_file() or path.suffix.lower() not in {".vue", ".ts", ".tsx", ".js", ".jsx"}:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
            rel = path.relative_to(root).as_posix()
            for code, needle in FORBIDDEN_FRONTEND_PATTERNS.items():
                if needle in text:
                    issues.append(ToolIssue(code, f"{rel} 命中禁止模式 {needle!r}，请改用插件 SDK", "error", rel))
    return ToolReport(
        "profile",
        str(root),
        data={"checks": ["raw_ws_sse", "direct_axios", "hardcoded_paths", "resource_release"]},
        issues=tuple(issues),
    )


def _typescript_declarations(plugin_id: str) -> str:
    """生成 ``@tenon/plugin-sdk`` 与 ``@tenon/plugin-ui`` 的 TypeScript 声明文本。"""
    composables = [
        "usePluginSDK",
        "usePluginHttp",
        "usePluginRealtime",
        "usePluginHost",
        "usePluginStorage",
        "usePluginCapabilities",
        "usePluginPermission",
        "usePluginFeature",
        "usePluginRouter",
        "usePluginNotification",
        "usePluginTask",
        "usePluginUpload",
        "usePluginDownload",
        "usePluginStream",
        "usePluginWebSocket",
        "usePluginSSE",
        "usePluginPolling",
        "usePluginPagedQuery",
        "usePluginInfiniteQuery",
        "usePluginLazyComponent",
        "usePluginLazyVisible",
        "usePluginState",
        "usePluginLocalState",
        "usePluginSessionState",
        "usePluginPersistentState",
        "usePluginUserPreference",
        "usePluginPreferences",
        "usePluginSettings",
        "usePluginSecretRef",
        "usePluginForm",
        "usePluginI18n",
        "usePluginTime",
        "usePluginTheme",
        "usePluginDebug",
    ]
    ui_exports = [
        "PluginPageShell",
        "PluginToolbar",
        "PluginEmptyState",
        "PluginLoadingState",
        "PluginErrorState",
        "PluginIcon",
        "PluginDataTable",
        "PluginPagination",
        "PluginInfiniteList",
        "PluginLazyMount",
        "PluginRetryState",
        "PluginStreamLogViewer",
        "PluginRealtimeStatus",
        "PluginFileUpload",
        "PluginFilePicker",
        "PluginObjectBrowser",
        "PluginSchemaForm",
        "PluginSecretRefField",
        "PluginJsonEditor",
        "PluginYamlEditor",
        "PluginTaskProgress",
        "PluginPreferencePanel",
        "PluginSettingsForm",
        "PluginColumnSettings",
        "PluginViewModeToggle",
        "PluginDashboardFrame",
        "PluginConfirmDialog",
        "NodeSelect",
        "NodeGroupSelect",
        "UserSelect",
        "TwoFactorVerifier",
    ]
    composable_lines = "\n".join(f"  export function {name}(...args: any[]): any;" for name in composables)
    ui_lines = "\n".join(f"  export const {name}: any;" for name in ui_exports)
    return f"""// Generated by tenon-plugin typegen for {plugin_id}.
// This file is safe to regenerate and is intended for Volar/TypeScript completion.

/// <reference types="vite/client" />

declare module "@tenon/plugin-sdk" {{
  export class PluginClientError extends Error {{
    code: string;
    retryable: boolean;
    retryAfter: number | null;
    traceId: string;
    fieldErrors: Record<string, string[]>;
    details: Record<string, unknown>;
  }}
  export const pluginSDKKey: any;
  export function createPluginSDK(...args: any[]): any;
  export function providePluginSDK(...args: any[]): any;
{composable_lines}
}}

declare module "@tenon/plugin-ui" {{
{ui_lines}
}}

declare module "*.vue" {{
  const component: any;
  export default component;
}}
"""


def _tsconfig_payload() -> dict[str, Any]:
    """生成插件前端 ``tsconfig.plugin.json`` 的配置载荷。"""
    return {
        "compilerOptions": {
            "baseUrl": ".",
            "paths": {
                "@/*": ["./*"],
                "@tenon/plugin-sdk": [f"./{TYPEGEN_DECLARATION_FILENAME}"],
                "@tenon/plugin-ui": [f"./{TYPEGEN_DECLARATION_FILENAME}"],
            },
            "types": ["vite/client"],
            "moduleResolution": "Bundler",
            "strict": True,
            "skipLibCheck": True,
        },
        "include": ["./**/*", f"./{TYPEGEN_DECLARATION_FILENAME}"],
    }


def _pyright_payload(root: Path) -> dict[str, Any]:
    """生成 ``pyrightconfig.json`` 配置载荷，把 SDK 目录加入解析路径。"""
    sdk_dir = Path(__file__).resolve().parents[1]
    try:
        sdk_path = os.path.relpath(sdk_dir, root)
    except ValueError:
        sdk_path = str(sdk_dir)
    return {
        "include": ["backend", "tests"],
        "extraPaths": [sdk_path],
        "typeCheckingMode": "basic",
        "reportMissingImports": "warning",
    }


def typegen_plugin(plugin_dir: str | os.PathLike[str], *, write: bool = False) -> ToolReport:
    """生成（或写出）插件编辑器类型声明与配置建议。

    Args:
        plugin_dir: 插件根目录。
        write: 为真时把声明与配置文件写入磁盘。

    Returns:
        工具报告，``data.files`` 为生成的文件清单，``written``/``changed``
        仅在写入模式下有值。
    """
    root = _plugin_path(plugin_dir)
    manifest = _manifest(root)
    plugin_id = str(manifest.get("id") or root.name)
    frontend_dir = _frontend_dir(root, manifest)
    declaration_path = frontend_dir / TYPEGEN_DECLARATION_FILENAME
    tsconfig_path = frontend_dir / TYPEGEN_TSCONFIG_FILENAME
    pyright_path = root / PYRIGHTCONFIG_FILENAME
    vscode_path = root / VSCODE_SETTINGS_PATH

    files = [
        {
            "kind": "typescript_declarations",
            "path": str(declaration_path),
            "content": _typescript_declarations(plugin_id),
        },
        {
            "kind": "typescript_config",
            "path": str(tsconfig_path),
            "json": _tsconfig_payload(),
        },
        {
            "kind": "python_editor_config",
            "path": str(pyright_path),
            "json": _pyright_payload(root),
        },
    ]
    written: list[str] = []
    changed: list[str] = []
    if write:
        for item in files:
            path = Path(item["path"])
            if "content" in item:
                did_change = _write_text_if_changed(path, str(item["content"]))
            else:
                did_change = _write_json_if_changed(path, item["json"])
            written.append(str(path))
            if did_change:
                changed.append(str(path))
        vscode_changed = _merge_json_file(
            vscode_path,
            {
                "python.analysis.extraPaths": _pyright_payload(root)["extraPaths"],
                "typescript.preferences.importModuleSpecifier": "non-relative",
                "volar.takeOverMode.enabled": True,
            },
        )
        written.append(str(vscode_path))
        if vscode_changed:
            changed.append(str(vscode_path))

    return ToolReport(
        "typegen",
        str(root),
        data={
            "plugin_id": plugin_id,
            "frontend_dir": str(frontend_dir),
            "modules": {
                "@/": "当前插件 frontend 根目录",
                "@tenon/plugin-sdk": "宿主提供的插件前端 SDK 虚拟模块",
                "@tenon/plugin-ui": "宿主提供的插件公共 UI 虚拟模块",
            },
            "write_supported": True,
            "written": written,
            "changed": changed,
            "files": files if not write else [{"kind": item["kind"], "path": item["path"]} for item in files],
        },
    )


def doctor_plugin(plugin_dir: str | os.PathLike[str]) -> ToolReport:
    """汇总体检报告：manifest、dev 配置、体积分析、禁止模式与类型补全。

    Args:
        plugin_dir: 插件根目录。

    Returns:
        工具报告，``data`` 含各子报告与后续操作建议。
    """
    root = _plugin_path(plugin_dir)
    manifest_report = validate_plugin_directory(root, check_source=True)
    dev_report = build_dev_report(root)
    analyze_report = analyze_plugin(root)
    profile_report = profile_plugin(root)
    typegen_report = typegen_plugin(root, write=False)
    issues: list[ToolIssue] = []
    for issue in manifest_report.issues:
        issues.append(ToolIssue(issue.code, issue.message, issue.severity, issue.path))
    for report in (dev_report, analyze_report, profile_report, typegen_report):
        issues.extend(report.issues)

    manifest = _manifest(root)
    frontend_dir = _frontend_dir(root, manifest)
    if frontend_dir.exists() and not (frontend_dir / TYPEGEN_DECLARATION_FILENAME).exists():
        issues.append(
            ToolIssue(
                "typegen_missing",
                f"缺少 {TYPEGEN_DECLARATION_FILENAME}，编辑器可能无法补全 @tenon/* 和插件 @/ 别名",
                "warning",
                str(frontend_dir),
            )
        )
    if not (Path(__file__).resolve().parents[1] / "py.typed").exists():
        issues.append(ToolIssue("sdk_py_typed_missing", "SDK 包缺少 py.typed，Python 编辑器类型补全不完整", "warning", "src.plugin_sdk"))

    return ToolReport(
        "doctor",
        str(root),
        ok=manifest_report.valid and profile_report.to_dict()["ok"],
        data={
            "environment": {
                "python": platform.python_version(),
                "platform": platform.platform(),
            },
            "manifest": manifest_report.to_dict(),
            "dev": dev_report.to_dict(),
            "analyze": analyze_report.to_dict(),
            "profile": profile_report.to_dict(),
            "typegen": typegen_report.to_dict(),
            "next_actions": [
                "tenon-plugin typegen --write .",
                "tenon-plugin test contract .",
                "tenon-plugin profile .",
            ],
        },
        issues=tuple(issues),
    )


def debug_plugin(
    plugin_dir: str | os.PathLike[str],
    action: str,
    *,
    host: str = "",
    token: str = "",
    route_path: str = "",
    method: str = "GET",
    payload: dict[str, Any] | None = None,
    query: dict[str, Any] | None = None,
    stream_id: str = "",
    storage_key: str = "",
    session_id: str = "",
    limit: int = 200,
) -> ToolReport:
    """调用或规划宿主插件 debug/devtools 请求。

    Args:
        plugin_dir: 插件根目录。
        action: 调试动作（diagnostics、start-trace、api-probe 等）。
        host: 宿主地址；为空时只输出计划请求不实际调用。
        token: Bearer token。
        route_path: api-probe 路由路径或 stream/storage 探测目标。
        method: api-probe 的 HTTP 方法。
        payload: JSON 请求体。
        query: JSON 查询参数。
        stream_id: stream-probe 的流 ID。
        storage_key: storage-probe 的对象 key。
        session_id: stop-trace 的 trace 会话 ID。
        limit: tail-traces 返回数量。

    Returns:
        工具报告；动作未知或缺少必要参数时 ``ok`` 为假。
    """
    root = _plugin_path(plugin_dir)
    manifest = _manifest(root)
    plugin_id = str(manifest.get("id") or root.name)
    action = str(action or "diagnostics").strip()
    payload = payload or {}
    query = query or {}
    host_paths = {
        "diagnostics": ("GET", f"/api/plugins/{plugin_id}/devtools/diagnostics", None),
        "start-trace": ("POST", f"/api/plugins/{plugin_id}/devtools/trace-sessions", payload or {"scopes": ["api", "frontend"], "redaction_level": "strict"}),
        "tail-traces": ("GET", f"/api/plugins/{plugin_id}/devtools/traces?limit={int(limit)}", None),
        "api-probe": (
            "POST",
            f"/api/plugins/{plugin_id}/devtools/api-probe",
            {
                "route_path": route_path,
                "method": method.upper(),
                "payload": payload,
                "query": query,
                "confirm": bool(payload.get("confirm", False)) if isinstance(payload, dict) else False,
            },
        ),
        "stream-probe": (
            "POST",
            f"/api/plugins/{plugin_id}/devtools/stream-probe",
            {"stream_id": stream_id or route_path},
        ),
        "storage-probe": (
            "POST",
            f"/api/plugins/{plugin_id}/devtools/storage-probe",
            {"prefix": storage_key or route_path},
        ),
    }
    if action == "stop-trace":
        if not session_id:
            return ToolReport(
                "debug",
                str(root),
                ok=False,
                data={"action": action},
                issues=(ToolIssue("trace_session_id_missing", "stop-trace 需要 --session-id", "error"),),
            )
        host_paths[action] = ("DELETE", f"/api/plugins/{plugin_id}/devtools/trace-sessions/{session_id}", None)

    if action not in host_paths:
        return ToolReport(
            "debug",
            str(root),
            ok=False,
            data={"action": action},
            issues=(ToolIssue("unknown_debug_action", f"未知 debug 动作: {action}", "error"),),
        )

    request_method, request_path, request_body = host_paths[action]
    planned = {
        "plugin_id": plugin_id,
        "action": action,
        "method": request_method,
        "path": request_path,
        "body": request_body,
    }
    if not host:
        return ToolReport("debug", str(root), data={"planned_request": planned, "skipped": "pass --host and --token to call host API"})
    response = _host_json_request(host, request_path, token, method=request_method, body=request_body)
    return ToolReport("debug", str(root), ok=int(response.get("status") or 500) < 400, data={"request": planned, "response": response})


def install_local_plugin(
    plugin_dir: str | os.PathLike[str],
    *,
    host: str = "",
    token: str = "",
    output: str = "",
    confirm_sandbox_disable: bool = False,
) -> ToolReport:
    """本地打包插件并可选上传安装到宿主。

    Args:
        plugin_dir: 插件根目录。
        host: 宿主地址；为空时只打包并给出安装端点。
        token: Bearer token。
        output: 打包输出目录。
        confirm_sandbox_disable: 上传时是否确认允许关闭沙箱的插件。

    Returns:
        工具报告，``data`` 含打包结果、SHA-256 与上传回执。
    """
    root = _plugin_path(plugin_dir)
    package_result = package_plugin(root, output_dir=output or None, allow_warnings=True)
    archive_path = Path(package_result.archive_path)
    data: dict[str, Any] = {
        "package": package_result.to_dict(),
        "sha256": _sha256_file(archive_path),
        "install_endpoint": "/api/plugins/upload",
    }
    if host:
        response = _host_upload_file(
            host,
            "/api/plugins/upload",
            token,
            archive_path,
            fields={"confirm_sandbox_disable": str(bool(confirm_sandbox_disable)).lower()},
        )
        data["response"] = response
        ok = int(response.get("status") or 500) < 400
    else:
        data["skipped"] = "pass --host and --token to upload/install package"
        ok = True
    return ToolReport("install-local", str(root), ok=ok, data=data)


def _sbom_for_plugin(root: Path) -> dict[str, Any]:
    """生成插件 SBOM：逐文件记录路径、大小与 SHA-256。"""
    components: list[dict[str, Any]] = []
    for path in sorted(root.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        if any(part in EXCLUDE_DIRS for part in path.relative_to(root).parts):
            continue
        if path.name in EXCLUDE_FILENAMES:
            continue
        rel = path.relative_to(root).as_posix()
        components.append({"path": rel, "bytes": path.stat().st_size, "sha256": _sha256_file(path)})
    return {"format": "tenon-plugin-sbom-v1", "components": components}


def _source_map_index_for_plugin(root: Path, manifest: dict[str, Any]) -> dict[str, Any]:
    """扫描前端 sourcemap 文件并生成索引（含摘要与来源清单）。"""
    frontend_dir = _frontend_dir(root, manifest)
    if not frontend_dir.exists():
        return {"format": "tenon-plugin-sourcemap-index-v1", "maps": []}
    maps: list[dict[str, Any]] = []
    for path in sorted(frontend_dir.rglob("*.map")):
        if not path.is_file() or any(part == "node_modules" for part in path.relative_to(frontend_dir).parts):
            continue
        rel = path.relative_to(frontend_dir).as_posix()
        try:
            payload = json.loads(path.read_text(encoding="utf-8", errors="ignore") or "{}")
        except json.JSONDecodeError:
            payload = {}
        sources = payload.get("sources") if isinstance(payload, dict) else []
        source_root = payload.get("sourceRoot", "") if isinstance(payload, dict) else ""
        maps.append(
            {
                "map": rel,
                "sha256": _sha256_file(path),
                "file": payload.get("file", "") if isinstance(payload, dict) else "",
                "source_root": source_root,
                "sources": [str(item) for item in (sources or [])[:200]],
                "source_count": len(sources or []),
            }
        )
    return {"format": "tenon-plugin-sourcemap-index-v1", "maps": maps}


def release_plugin(
    plugin_dir: str | os.PathLike[str],
    *,
    output: str = "",
    filename: str = "",
    allow_warnings: bool = False,
    write_metadata: bool = False,
) -> ToolReport:
    """生成发布包及 SHA-256、SBOM、sourcemap 索引与构建元数据。

    Args:
        plugin_dir: 插件根目录。
        output: 打包输出目录。
        filename: 发布包文件名。
        allow_warnings: 是否允许带 warning 级问题发布。
        write_metadata: 是否把 ``.build.json`` 与 ``.sbom.json`` 写入磁盘。

    Returns:
        工具报告，``data`` 含打包结果、元数据、SBOM 与索引。
    """
    root = _plugin_path(plugin_dir)
    package_result = package_plugin(root, output_dir=output or None, filename=filename, allow_warnings=allow_warnings)
    archive_path = Path(package_result.archive_path)
    manifest = _manifest(root)
    archive_hash = package_result.sha256 or _sha256_file(archive_path)
    sbom = _sbom_for_plugin(root)
    source_map_index = _source_map_index_for_plugin(root, manifest)
    metadata = {
        "plugin_id": manifest.get("id", root.name),
        "version": manifest.get("version", ""),
        "sdk_version": manifest.get("sdk_version", ""),
        "host_version": manifest.get("host_version", ""),
        "package_format": int(manifest.get("package_format") or 1),
        "archive": str(archive_path),
        "sha256": archive_hash,
        "signature": {"status": "unsigned"},
        "supply_chain": package_result.supply_chain or {},
        "sbom": {"format": sbom["format"], "component_count": len(sbom["components"])},
        "source_map_index": {
            "format": source_map_index["format"],
            "map_count": len(source_map_index["maps"]),
        },
        "build": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "timestamp_policy": "normalized-by-package-consumer",
        },
    }
    written: list[str] = []
    if write_metadata:
        metadata_path = archive_path.with_suffix(".build.json")
        sbom_path = archive_path.with_suffix(".sbom.json")
        if _write_json_if_changed(metadata_path, metadata):
            written.append(str(metadata_path))
        if _write_json_if_changed(sbom_path, sbom):
            written.append(str(sbom_path))
    return ToolReport(
        "release",
        str(root),
        data={
            "package": package_result.to_dict(),
            "metadata": metadata,
            "sbom": sbom if not write_metadata else {"path": str(archive_path.with_suffix(".sbom.json"))},
            "source_map_index": source_map_index,
            "written": written,
        },
    )
