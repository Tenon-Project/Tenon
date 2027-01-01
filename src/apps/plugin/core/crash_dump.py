"""插件出错自动 Dump 引擎与快照管理。

当插件在加载、HTTP 路由、跨插件 API/Hook、事件总线、Worker、WebSocket 或节点动作
中发生未预期异常时，自动采集脱敏的诊断快照并原子落盘至：

    logs/plugins/<plugin_id>/dumps/<YYYYMMDDTHHMMSSZ>_<8位hex>.json

设计原则：
1. 绝不干扰或覆盖原始异常（全链路 fail-safe）。
2. 同一异常沿多层边界冒泡时通过 WeakKeyDictionary 自动去重，只生成 1 份 Dump。
3. 同一插件同一故障指纹在节流窗口内（默认 60s）最多落盘 1 次，防止异常循环打爆磁盘。
4. 写盘前对堆栈、局部变量、调用上下文与最近日志执行严格脱敏；仅对基础类型/容器做
   受限长度 repr()，绝不触发 Django ORM 查询或自定义 __repr__ 副作用。
5. 单文件上限、每插件最大数量/总字节数与保留期全部受硬配额保护，文件权限 0600。
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import linecache
import os
import re
import sys
import threading
import time
import traceback
import uuid
from collections import OrderedDict
from collections.abc import Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src.apps.plugin.core.plugin_logging import (
    DEFAULT_LOG_DIRECTORY,
    get_plugin_log_dir,
    get_plugin_logs_root,
    get_recent_plugin_logs,
    redact_log_text,
    validate_safe_plugin_id,
)
from src.util.secret_masking import is_sensitive_field

DUMP_SCHEMA_VERSION = 1
DUMP_DIRNAME = "dumps"
DUMP_ID_RE = re.compile(r"^[0-9]{8}T[0-9]{6}Z_[a-f0-9]{8}$")

PLUGIN_DUMP_DEDUP_SECONDS_ENV = "PLUGIN_DUMP_DEDUP_SECONDS"
DEFAULT_PLUGIN_DUMP_DEDUP_SECONDS = 60
PLUGIN_DUMP_MAX_FILES_ENV = "PLUGIN_DUMP_MAX_FILES"
DEFAULT_PLUGIN_DUMP_MAX_FILES = 50
PLUGIN_DUMP_MAX_TOTAL_BYTES_ENV = "PLUGIN_DUMP_MAX_TOTAL_BYTES"
DEFAULT_PLUGIN_DUMP_MAX_TOTAL_BYTES = 20 * 1024 * 1024  # 20 MB
PLUGIN_DUMP_RETENTION_DAYS = 30
PLUGIN_DUMP_MAX_SINGLE_BYTES = 256 * 1024  # 256 KB
PLUGIN_DUMP_MAX_FRAMES = 20
PLUGIN_DUMP_MAX_LOCALS_PER_FRAME = 15
PLUGIN_DUMP_MAX_LOCAL_VALUE_CHARS = 256
PLUGIN_DUMP_MAX_RECENT_LOGS = 50
PLUGIN_DUMP_MAX_TRACEBACK_CHARS = 32_768
PLUGIN_DUMP_LIST_MAX_LIMIT = 200

_SENSITIVE_NAME_RE = re.compile(
    r"(?i)(authorization|bearer|jwt|token|secret|password|passwd|api[_-]?key|"
    r"private[_-]?key|credential|cookie|session|ticket|dsn|signature|hmac)"
)

# 预期业务 4xx / 授权拒绝类异常名集合：不触发崩溃 Dump
_IGNORED_ERROR_TYPE_NAMES = frozenset({
    "PluginValidationError",
    "PluginNotFoundError",
    "PluginPermissionError",
    "PluginConflictError",
    "PluginRateLimitError",
    "PluginQuotaError",
    "StreamAccessDenied",
    "SandboxNotConfirmedError",
})

# All canonical output-frame transport actions may carry unredacted process
# bytes. Match the same generic owner grammar as the authenticated envelope;
# never rely on arbitrary base64 or secret-pattern detection.
_SENSITIVE_OUTPUT_ACTION = re.compile(r"plugin:[A-Za-z0-9_.-]{1,64}:output_(?:frame|batch)")
_OUTPUT_DIAGNOSTICS: ContextVar[dict[str, object] | None] = ContextVar(
    "plugin_sensitive_output_diagnostics", default=None,
)
SENSITIVE_OUTPUT_ERROR = "authenticated output frame failure (details withheld)"
SENSITIVE_PRIVATE_BULK_ERROR = "private bulk API failure (details withheld)"


def sensitive_output_identity(action: str, node_uuid: str | None, payload: Mapping[str, Any]) -> dict[str, object] | None:
    """只有固定协议身份字段可跨越诊断边界。"""
    if not isinstance(action, str) or not _SENSITIVE_OUTPUT_ACTION.fullmatch(action):
        return None
    identity: dict[str, object] = {"action": action}
    for key, value in (("node_uuid", node_uuid), ("job_id", payload.get("job_id"))):
        if isinstance(value, str):
            try:
                if str(uuid.UUID(value)) == value:
                    identity[key] = value
            except ValueError:
                pass
    handle = payload.get("request_id")
    if type(handle) is str and re.fullmatch(r"dispatch-[0-9a-f]{64}", handle):
        identity["handle_id"] = handle
    seq = payload.get("seq")
    if type(seq) is int and 0 <= seq <= 2**53 - 1:
        identity["seq"] = seq
    if payload.get("stream") in ("stdout", "stderr"):
        identity["stream"] = payload["stream"]
    return identity


def sensitive_diagnostic_message(identity: Mapping[str, object]) -> str:
    """Classify host-bound sensitive API failures without exposing exception values."""
    if identity.get("private_bulk") is True:
        action=identity.get("action")
        if type(action) is str and re.fullmatch(r"[A-Za-z0-9_.:-]{1,256}",action):
            return f"{SENSITIVE_PRIVATE_BULK_ERROR}: {action}"
        return SENSITIVE_PRIVATE_BULK_ERROR
    return SENSITIVE_OUTPUT_ERROR


def current_sensitive_diagnostic_message(error) -> str | None:
    identity=_OUTPUT_DIAGNOSTICS.get()
    if identity is None:
        identity=sensitive_output_error_identity(error)
    return sensitive_diagnostic_message(identity) if identity is not None else None


@contextmanager
def bind_sensitive_output_diagnostics(identity: dict[str, object] | None):
    """绑定敏感输出诊断上下文到当前 ContextVar。"""
    token = _OUTPUT_DIAGNOSTICS.set(identity)
    try:
        yield
    finally:
        _OUTPUT_DIAGNOSTICS.reset(token)


def in_sensitive_output_diagnostics() -> bool:
    """判断当前是否处于敏感输出诊断上下文。"""
    return _OUTPUT_DIAGNOSTICS.get() is not None


# Host-only trusted marker keeps sensitivity across exception propagation after
# the ContextVar scope resets. It controls diagnostics only, never authority.
_SENSITIVE_EXCEPTION_MARKER = object()


def mark_sensitive_output_error(error, identity):
    """在异常对象上标记敏感输出错误身份（仅宿主内部使用）。"""
    # Store fixed host-created identifiers, never payload values. Keep metadata
    # even when route identifiers are malformed rather than fail-open to a dump.
    safe = {"action": "plugin.private_bulk", "private_bulk": True}
    if isinstance(identity, Mapping):
        for name in ("action","caller_plugin_id","target_plugin_id"):
            value=identity.get(name)
            if type(value) is str and re.fullmatch(r"[A-Za-z0-9_.:-]{1,256}",value):
                safe[name]=value
    error._tenon_sensitive_output_error = (_SENSITIVE_EXCEPTION_MARKER, safe)
    return error


def sensitive_output_error_identity(error):
    """从异常对象提取敏感输出错误身份（仅宿主内部使用）。"""
    try:
        marker = error._tenon_sensitive_output_error
    except AttributeError:
        return None
    if type(marker) is tuple and len(marker)==2 and marker[0] is _SENSITIVE_EXCEPTION_MARKER and type(marker[1]) is dict:
        return dict(marker[1])
    return None



@dataclass(frozen=True)
class PluginDumpContext:
    """触发自动 Dump 时的结构化调用上下文（不可变 DTO）。"""

    phase: str = "plugin.runtime"
    callable_name: str = ""
    caller_plugin_id: str = ""
    request_id: str = ""
    actor_user_id: int | None = None
    route: str = ""
    method: str = ""
    extra: Mapping[str, Any] = field(default_factory=dict)
    sensitive_output_identity: Mapping[str, object] | None = None


@dataclass(frozen=True)
class PluginDumpSummary:
    """崩溃 Dump 列表项摘要（不可变 DTO）。"""

    dump_id: str
    plugin_id: str
    created_at: str
    phase: str
    callable_name: str
    error_type: str
    error_message: str
    fingerprint: str
    size_bytes: int

    def to_dict(self) -> dict[str, Any]:
        """返回摘要字典表示。"""
        return {
            "dump_id": self.dump_id,
            "plugin_id": self.plugin_id,
            "created_at": self.created_at,
            "phase": self.phase,
            "callable_name": self.callable_name,
            "error_type": self.error_type,
            "error_message": self.error_message,
            "fingerprint": self.fingerprint,
            "size_bytes": self.size_bytes,
        }


_STATE_LOCK = threading.RLock()
# 记录近期已转储的异常对象 (id(exc), type(exc)) -> (monotonic, dump_id)，
# 避免异常跨层冒泡重复生成多份 Dump（内置 Exception 子类不支持 weakref）
_DUMPED_EXCEPTION_IDS: OrderedDict[tuple[int, type], tuple[float, str]] = OrderedDict()
_DUMPED_EXCEPTION_TTL_SECONDS = 10.0
_DUMPED_EXCEPTION_MAX_ENTRIES = 256
# (plugin_id, fingerprint) -> (last_dump_monotonic, last_dump_id, suppressed_count)
_FINGERPRINT_THROTTLE: dict[tuple[str, str], tuple[float, str, int]] = {}
_FINGERPRINT_THROTTLE_MAX_ENTRIES = 1024
# (file_path, mtime_ns, size_bytes) -> PluginDumpSummary dict，避免列表接口重复全量 json.loads
_DUMP_SUMMARY_CACHE: OrderedDict[tuple[str, int, int], dict[str, Any]] = OrderedDict()
_DUMP_SUMMARY_CACHE_MAX_ENTRIES = 512


def _resolve_int_env(env_name: str, default: int, *, minimum: int = 0) -> int:
    """从环境变量解析整数值，非法或低于最小值时回退默认。"""
    raw = os.getenv(env_name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        return default
    return value if value >= minimum else default


def _resolve_dedup_seconds() -> int:
    """解析异常去重窗口秒数。"""
    return _resolve_int_env(PLUGIN_DUMP_DEDUP_SECONDS_ENV, DEFAULT_PLUGIN_DUMP_DEDUP_SECONDS, minimum=0)


def _resolve_max_files() -> int:
    """解析每插件最大 Dump 文件数。"""
    return _resolve_int_env(PLUGIN_DUMP_MAX_FILES_ENV, DEFAULT_PLUGIN_DUMP_MAX_FILES, minimum=1)


def _resolve_max_total_bytes() -> int:
    """解析每插件 Dump 总字节数上限。"""
    return _resolve_int_env(PLUGIN_DUMP_MAX_TOTAL_BYTES_ENV, DEFAULT_PLUGIN_DUMP_MAX_TOTAL_BYTES, minimum=1024)


def _default_logs_dir() -> Path:
    """返回默认日志目录（Django BASE_DIR/logs 或兜底常量）。"""
    try:
        from django.conf import settings

        if settings.configured:
            return Path(settings.BASE_DIR) / "logs"
    except Exception:
        pass
    return DEFAULT_LOG_DIRECTORY


def validate_safe_dump_id(dump_id: object) -> str | None:
    """校验 Dump ID 格式合法性（YYYYMMDDTHHMMSSZ_8位hex），非法返回 None。"""
    if not isinstance(dump_id, str):
        return None
    cleaned = dump_id.strip()
    if not cleaned or not DUMP_ID_RE.fullmatch(cleaned):
        return None
    return cleaned


def get_plugin_dumps_dir(plugin_id: str, logs_dir: str | Path | None = None) -> Path:
    """返回插件 Dump 目录路径，并校验目录不越界。"""
    base = Path(logs_dir) if logs_dir is not None else _default_logs_dir()
    plugin_dir = get_plugin_log_dir(plugin_id, base)
    dumps_dir = (plugin_dir / DUMP_DIRNAME).resolve()
    try:
        dumps_dir.relative_to(plugin_dir)
    except ValueError as exc:
        raise ValueError(f"插件 Dump 目录越界: {plugin_id!r}") from exc
    return dumps_dir


def _resolve_dump_file(plugin_id: str, dump_id: str, logs_dir: str | Path | None = None) -> Path | None:
    """解析 Dump 文件路径，校验 ID 合法性与目录不越界。"""
    safe_dump_id = validate_safe_dump_id(dump_id)
    if not safe_dump_id:
        return None
    dumps_dir = get_plugin_dumps_dir(plugin_id, logs_dir=logs_dir)
    target = (dumps_dir / f"{safe_dump_id}.json").resolve()
    try:
        target.relative_to(dumps_dir)
    except ValueError:
        return None
    return target


def _should_skip_exception(exc: BaseException) -> bool:
    """过滤预期业务 4xx / 权限拒绝类异常，避免无意义崩溃快照。"""
    current: BaseException | None = exc
    seen: set[int] = set()
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        cls_name = type(current).__name__
        if cls_name in _IGNORED_ERROR_TYPE_NAMES:
            return True
        if cls_name == "PluginExecutionError":
            try:
                error_type = current.error_type
            except AttributeError:
                error_type = ""
            err_type = str(error_type or "")
            if err_type in _IGNORED_ERROR_TYPE_NAMES:
                return True
        current = current.__cause__ or current.__context__
    return False


def _lookup_existing_dump_id(exc: BaseException) -> str | None:
    """沿异常链查找已转储的 Dump ID，用于跨层冒泡去重。"""
    now = time.monotonic()
    with _STATE_LOCK:
        current: BaseException | None = exc
        seen: set[int] = set()
        while current is not None and id(current) not in seen:
            seen.add(id(current))
            if type(current).__name__ == "PluginExecutionError":
                try:
                    dump_id = current.dump_id
                except AttributeError:
                    dump_id = ""
                attached = str(dump_id or "")
                if attached:
                    return attached
            key = (id(current), type(current))
            entry = _DUMPED_EXCEPTION_IDS.get(key)
            if entry is not None:
                if (now - entry[0]) <= _DUMPED_EXCEPTION_TTL_SECONDS:
                    return entry[1]
                _DUMPED_EXCEPTION_IDS.pop(key, None)
            current = current.__cause__ or current.__context__
    return None


def _record_dumped_exception(exc: BaseException, dump_id: str) -> None:
    """记录异常对象与 Dump ID 的映射，用于后续去重查找。"""
    now = time.monotonic()
    with _STATE_LOCK:
        for target in (exc, exc.__cause__):
            if target is None:
                continue
            key = (id(target), type(target))
            _DUMPED_EXCEPTION_IDS[key] = (now, dump_id)
            _DUMPED_EXCEPTION_IDS.move_to_end(key)
        while len(_DUMPED_EXCEPTION_IDS) > _DUMPED_EXCEPTION_MAX_ENTRIES:
            _DUMPED_EXCEPTION_IDS.popitem(last=False)


def _is_sensitive_key(name: str) -> bool:
    """判断字段名是否属于敏感字段（需脱敏）。"""
    return is_sensitive_field(name) or bool(_SENSITIVE_NAME_RE.search(name))


def _safe_summarize_value(value: Any, *, depth: int = 0) -> str:
    """安全序列化局部变量值，绝不触发 ORM 查询或危险 __repr__。"""
    if value is None or isinstance(value, (bool, int, float)):
        return repr(value)
    if isinstance(value, str):
        redacted = redact_log_text(value)
        if len(redacted) > PLUGIN_DUMP_MAX_LOCAL_VALUE_CHARS:
            redacted = redacted[:PLUGIN_DUMP_MAX_LOCAL_VALUE_CHARS] + "...(truncated)"
        return repr(redacted)
    if isinstance(value, bytes):
        return f"<bytes len={len(value)}>"
    if depth >= 2:
        return f"<{type(value).__name__}>"
    if isinstance(value, (list, tuple, set, frozenset)):
        items = [_safe_summarize_value(item, depth=depth + 1) for item in list(value)[:8]]
        suffix = f", ...(+{len(value) - 8})" if len(value) > 8 else ""
        summary = f"[{', '.join(items)}{suffix}]"
        return summary[:PLUGIN_DUMP_MAX_LOCAL_VALUE_CHARS]
    if isinstance(value, dict):
        pairs = []
        for idx, (k, v) in enumerate(value.items()):
            if idx >= 8:
                pairs.append(f"...(+{len(value) - 8})")
                break
            key_str = str(k)
            if _is_sensitive_key(key_str):
                pairs.append(f"{key_str!r}: '***'")
            else:
                pairs.append(f"{key_str!r}: {_safe_summarize_value(v, depth=depth + 1)}")
        summary = "{" + ", ".join(pairs) + "}"
        return summary[:PLUGIN_DUMP_MAX_LOCAL_VALUE_CHARS]
    return f"<{type(value).__module__}.{type(value).__name__}>"


def _sanitize_mapping(mapping: Mapping[str, Any]) -> dict[str, Any]:
    """对映射进行脱敏处理，敏感字段替换为 ***，嵌套映射递归处理。"""
    result: dict[str, Any] = {}
    for idx, (key, value) in enumerate(mapping.items()):
        if idx >= 30:
            break
        key_str = str(key)
        if _is_sensitive_key(key_str):
            result[key_str] = "***"
        elif isinstance(value, Mapping):
            result[key_str] = _sanitize_mapping(value)
        elif isinstance(value, (str, int, float, bool)) or value is None:
            result[key_str] = redact_log_text(value) if isinstance(value, str) else value
        else:
            result[key_str] = _safe_summarize_value(value)
    return result


def _is_plugin_frame(filename: str, plugin_id: str, plugin_dir: str = "") -> bool:
    """判断堆栈帧是否属于指定插件目录。"""
    normalized = filename.replace("\\", "/")
    if plugin_dir:
        norm_dir = plugin_dir.replace("\\", "/").rstrip("/")
        if norm_dir and normalized.startswith(norm_dir + "/"):
            return True
    markers = (
        f"/plugins/{plugin_id}/",
        f"plugins/{plugin_id}/",
        f"plugins.{plugin_id}.",
    )
    return any(marker in normalized for marker in markers)


def _safe_exception_message(exc: BaseException) -> str:
    """安全提取异常消息并脱敏，截断至 2000 字符。"""
    try:
        return redact_log_text(str(exc))[:2000]
    except Exception:
        return f"<unprintable {type(exc).__name__}>"


def _safe_format_exception(exc: BaseException) -> str:
    """安全格式化异常堆栈并脱敏，截断至上限字符数。"""
    try:
        raw = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
        return redact_log_text(raw)[:PLUGIN_DUMP_MAX_TRACEBACK_CHARS]
    except Exception:
        try:
            tb_text = "".join(traceback.format_tb(exc.__traceback__))
        except Exception:
            tb_text = ""
        fallback = f"{tb_text}{type(exc).__name__}: <unprintable exception>"
        return redact_log_text(fallback)[:PLUGIN_DUMP_MAX_TRACEBACK_CHARS]


def _extract_frames(exc: BaseException, plugin_id: str, plugin_dir: str = "") -> list[dict[str, Any]]:
    """从异常堆栈提取帧信息，仅保留最近 N 帧，插件帧与最内层帧采集局部变量。"""
    raw_frames = []
    tb = exc.__traceback__
    while tb is not None:
        raw_frames.append((tb.tb_frame, tb.tb_lineno))
        tb = tb.tb_next

    if len(raw_frames) > PLUGIN_DUMP_MAX_FRAMES:
        raw_frames = raw_frames[-PLUGIN_DUMP_MAX_FRAMES:]

    total = len(raw_frames)
    extracted: list[dict[str, Any]] = []
    for idx, (frame, lineno) in enumerate(raw_frames):
        code = frame.f_code
        filename = str(code.co_filename or "")
        in_plugin = _is_plugin_frame(filename, plugin_id, plugin_dir)
        is_innermost = idx >= max(0, total - 3)
        code_line = linecache.getline(filename, lineno).strip() if filename else ""

        locals_snapshot: dict[str, str] = {}
        if in_plugin or is_innermost:
            count = 0
            for var_name, var_val in list(frame.f_locals.items()):
                if count >= PLUGIN_DUMP_MAX_LOCALS_PER_FRAME:
                    break
                if not isinstance(var_name, str) or var_name.startswith("__"):
                    continue
                if _is_sensitive_key(var_name):
                    locals_snapshot[var_name] = "'***'"
                else:
                    try:
                        locals_snapshot[var_name] = _safe_summarize_value(var_val)
                    except Exception:
                        locals_snapshot[var_name] = f"<unreadable {type(var_val).__name__}>"
                count += 1

        extracted.append({
            "filename": redact_log_text(filename),
            "lineno": lineno,
            "function": str(code.co_name or ""),
            "code_line": redact_log_text(code_line[:240]),
            "in_plugin": in_plugin,
            "locals": locals_snapshot,
        })
    return extracted


def _extract_cause_chain(exc: BaseException) -> list[dict[str, str]]:
    """提取异常因果链（最多 5 层），每层含类型、模块与脱敏消息。"""
    chain: list[dict[str, str]] = []
    current = exc.__cause__ or exc.__context__
    seen: set[int] = {id(exc)}
    while current is not None and id(current) not in seen and len(chain) < 5:
        seen.add(id(current))
        chain.append({
            "type": type(current).__name__,
            "module": type(current).__module__,
            "message": _safe_exception_message(current)[:1000],
        })
        current = current.__cause__ or current.__context__
    return chain


def _collect_plugin_metadata(plugin_id: str) -> tuple[dict[str, Any], str]:
    """安全采集插件元信息（仅读内存注册表，不触碰数据库事务）。"""
    meta: dict[str, Any] = {
        "plugin_id": plugin_id,
        "version": "",
        "sandbox_disabled": False,
        "permissions": [],
    }
    plugin_dir = ""
    registry_mod = sys.modules.get("src.apps.plugin.core.registry")
    if registry_mod is None:
        return meta, plugin_dir
    registry_cls = registry_mod.__dict__.get("PluginRegistry")
    if registry_cls is None:
        return meta, plugin_dir
    try:
        reg = registry_cls()
        plugin_obj = reg.get_plugin(plugin_id)
        if plugin_obj is not None:
            try:
                version = plugin_obj.version
            except AttributeError:
                version = ""
            meta["version"] = str(version or "")
        ctx = reg.get_context(plugin_id)
        if ctx is not None:
            try:
                sandbox_disabled = ctx.sandbox_disabled
            except AttributeError:
                sandbox_disabled = False
            meta["sandbox_disabled"] = bool(sandbox_disabled)
            try:
                perms = ctx.permissions
            except AttributeError:
                perms = ()
            perms = perms or ()
            meta["permissions"] = [str(p) for p in perms][:64]
            try:
                configured_plugin_dir = ctx.plugin_dir
            except AttributeError:
                configured_plugin_dir = ""
            plugin_dir = str(configured_plugin_dir or "")
    except Exception:
        pass
    return meta, plugin_dir


def _collect_invocation_fallback(context: PluginDumpContext | None) -> dict[str, Any]:
    """收集调用上下文回退信息，优先使用显式 context，否则从当前调用上下文推断。"""
    phase = context.phase if context else "plugin.runtime"
    callable_name = context.callable_name if context else ""
    caller_plugin_id = context.caller_plugin_id if context else ""
    request_id = context.request_id if context else ""
    actor_user_id = context.actor_user_id if context else None
    route = context.route if context else ""
    method = context.method if context else ""
    extra = _sanitize_mapping(context.extra) if (context and context.extra) else {}

    invocation_mod = sys.modules.get("src.apps.plugin.core.invocation")
    if invocation_mod is not None:
        get_current = invocation_mod.__dict__.get("get_current_invocation")
        if callable(get_current):
            try:
                inv = get_current()
            except Exception:
                inv = None
            if inv is not None:
                if not callable_name:
                    callable_name = inv.callable_name
                if not caller_plugin_id:
                    caller_plugin_id = inv.caller_plugin_id
                if not request_id:
                    request_id = inv.request_id
                if actor_user_id is None:
                    actor_user_id = inv.actor_user_id
                if phase == "plugin.runtime" and inv.capability:
                    phase = inv.capability

    return {
        "phase": str(phase or "plugin.runtime"),
        "callable": str(callable_name or ""),
        "caller_plugin_id": str(caller_plugin_id or ""),
        "request_id": str(request_id or ""),
        "actor_user_id": actor_user_id,
        "route": redact_log_text(route),
        "method": str(method or ""),
        "extra": extra,
    }


def _compute_fingerprint(plugin_id: str, phase: str, error_type: str, frames: list[dict[str, Any]]) -> str:
    """计算故障指纹（SHA-256 前 32 位），用于节流去重。"""
    anchor = ""
    for frame in reversed(frames):
        if frame.get("in_plugin"):
            anchor = f"{frame.get('filename')}:{frame.get('lineno')}:{frame.get('function')}"
            break
    if not anchor and frames:
        last = frames[-1]
        anchor = f"{last.get('filename')}:{last.get('lineno')}:{last.get('function')}"
    raw = f"{plugin_id}|{phase}|{error_type}|{anchor}".encode("utf-8", errors="replace")
    return "sha256:" + hashlib.sha256(raw).hexdigest()[:32]


def _prune_dumps_dir(dumps_dir: Path) -> list[str]:
    """清理过期与超额 Dump 文件，返回已删除路径列表。"""
    removed: list[str] = []
    if not dumps_dir.is_dir():
        return removed

    cutoff = time.time() - PLUGIN_DUMP_RETENTION_DAYS * 86400
    max_total_bytes = _resolve_max_total_bytes()
    max_files = _resolve_max_files()
    remaining: list[tuple[float, int, str]] = []

    try:
        with os.scandir(dumps_dir) as it:
            for entry in it:
                if not entry.name.endswith(".json") or not entry.is_file():
                    continue
                try:
                    st = entry.stat()
                except OSError:
                    continue
                if st.st_mtime < cutoff:
                    try:
                        os.remove(entry.path)
                        removed.append(entry.path)
                    except OSError:
                        continue
                else:
                    remaining.append((st.st_mtime, st.st_size, entry.path))
    except OSError:
        return removed

    remaining.sort(key=lambda item: item[0], reverse=True)
    used_bytes = 0
    kept = 0
    for idx, (_mtime, size, path) in enumerate(remaining):
        if idx == 0:
            used_bytes += size
            kept += 1
            continue
        if kept >= max_files or (used_bytes + size > max_total_bytes):
            try:
                os.remove(path)
                removed.append(path)
            except OSError:
                continue
        else:
            used_bytes += size
            kept += 1
    return removed


def _encode_bounded_dump(payload: dict[str, Any]) -> bytes:
    """编码 Dump 载荷为 JSON 字节，超出单文件上限时依次裁剪日志、帧局部变量与堆栈。"""
    encoded = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8", errors="replace")
    if len(encoded) <= PLUGIN_DUMP_MAX_SINGLE_BYTES:
        return encoded
    # 超出单文件上限时，依次裁剪 recent_logs、frame locals 和 formatted traceback
    trimmed = dict(payload)
    trimmed["recent_logs"] = list(payload.get("recent_logs") or [])[-15:]
    encoded = json.dumps(trimmed, ensure_ascii=False, indent=2).encode("utf-8", errors="replace")
    if len(encoded) <= PLUGIN_DUMP_MAX_SINGLE_BYTES:
        return encoded
    tb = dict(trimmed.get("traceback") or {})
    tb["frames"] = [
        {**frame, "locals": {}}
        for frame in (tb.get("frames") or [])[-10:]
    ]
    tb["formatted"] = str(tb.get("formatted") or "")[:8192]
    trimmed["traceback"] = tb
    trimmed["truncated"] = True
    return json.dumps(trimmed, ensure_ascii=False, indent=2).encode("utf-8", errors="replace")


async def capture_plugin_error_dump_async(
    plugin_id: str, exc: BaseException, *, context: PluginDumpContext,
) -> str | None:
    """异步捕获插件错误 Dump（委托线程池执行同步版本）。"""
    return await asyncio.to_thread(capture_plugin_error_dump, plugin_id, exc, context=context)


def capture_plugin_error_dump(
    plugin_id: str,
    exc: BaseException,
    *,
    context: PluginDumpContext | None = None,
    logs_dir: str | Path | None = None,
) -> str | None:
    """在插件执行异常时自动生成脱敏崩溃 Dump，返回 dump_id（跳过或失败返回 None）。"""
    try:
        safe_id = validate_safe_plugin_id(plugin_id)
        if not safe_id:
            return None
        if _should_skip_exception(exc):
            return None

        existing_id = _lookup_existing_dump_id(exc)
        if existing_id:
            return existing_id

        from src.apps.plugin.core.sandbox import host_runtime_context

        # Read host-owned metadata/config without granting plugin-provided exception
        # objects or traceback formatters host privileges.
        with host_runtime_context():
            plugin_meta, plugin_dir = _collect_plugin_metadata(safe_id)
        sensitive_identity = _OUTPUT_DIAGNOSTICS.get()
        if sensitive_identity is None:
            sensitive_identity = sensitive_output_error_identity(exc)
        if sensitive_identity is None and context is not None and context.sensitive_output_identity is not None:
            # The manager's outer exception handler runs after its context exits.
            # Re-validate rather than accepting any arbitrary caller metadata.
            supplied = context.sensitive_output_identity
            sensitive_identity = sensitive_output_identity(
                supplied.get("action"), supplied.get("node_uuid"), {
                    "job_id": supplied.get("job_id"), "request_id": supplied.get("handle_id"),
                    "seq": supplied.get("seq"), "stream": supplied.get("stream"),
                },
            )
        error_type = type(exc).__name__
        if sensitive_identity is not None:
            # Raw transport bytes can occur in any local, exception argument,
            # traceback formatter, or recent log. None are diagnostic-safe.
            phase="plugin.sensitive_private_bulk" if sensitive_identity.get("private_bulk") is True else "plugin.sensitive_output"
            trigger = {"phase": phase, "callable": sensitive_identity.get("action",phase),
                       "caller_plugin_id": "", "request_id": "", "actor_user_id": None,
                       "route": "", "method": "", "extra": sensitive_identity}
            frames = []
        else:
            trigger = _collect_invocation_fallback(context)
            frames = _extract_frames(exc, safe_id, plugin_dir=plugin_dir)
        fingerprint = _compute_fingerprint(safe_id, trigger["phase"], error_type, frames)

        # 指纹节流：同插件同故障指纹在窗口内不重复落盘
        with host_runtime_context():
            dedup_seconds = _resolve_dedup_seconds()
        now_mono = time.monotonic()
        throttle_key = (safe_id, fingerprint)
        with _STATE_LOCK:
            prev = _FINGERPRINT_THROTTLE.get(throttle_key)
            if prev is not None and dedup_seconds > 0 and (now_mono - prev[0]) < dedup_seconds:
                _FINGERPRINT_THROTTLE[throttle_key] = (prev[0], prev[1], prev[2] + 1)
                _record_dumped_exception(exc, prev[1])
                return prev[1]

        now_utc = datetime.now(timezone.utc)
        dump_id = f"{now_utc.strftime('%Y%m%dT%H%M%SZ')}_{uuid.uuid4().hex[:8]}"
        formatted_tb = "" if sensitive_identity is not None else _safe_format_exception(exc)

        payload: dict[str, Any] = {
            "schema_version": DUMP_SCHEMA_VERSION,
            "dump_id": dump_id,
            "created_at": now_utc.isoformat(),
            "fingerprint": fingerprint,
            "plugin": plugin_meta,
            "trigger": trigger,
            "error": {
                "type": error_type,
                "module": type(exc).__module__,
                "message": sensitive_diagnostic_message(sensitive_identity) if sensitive_identity is not None else _safe_exception_message(exc),
                "cause_chain": [] if sensitive_identity is not None else _extract_cause_chain(exc),
            },
            "traceback": {
                "formatted": formatted_tb,
                "frames": frames,
            },
            "recent_logs": [] if sensitive_identity is not None else get_recent_plugin_logs(safe_id, limit=PLUGIN_DUMP_MAX_RECENT_LOGS),
            "runtime": {
                "pid": os.getpid(),
                "thread": threading.current_thread().name,
                "python_version": sys.version.split()[0],
            },
        }

        encoded = _encode_bounded_dump(payload)
        # Only the already bounded and redacted bytes cross the host write boundary.
        with host_runtime_context():
            dumps_dir = get_plugin_dumps_dir(safe_id, logs_dir=logs_dir)
            dumps_dir.mkdir(parents=True, exist_ok=True)
            target_path = dumps_dir / f"{dump_id}.json"
            tmp_path = dumps_dir / f".{dump_id}.{os.getpid()}.tmp"
            with tmp_path.open("wb") as fh:
                fh.write(encoded)
            try:
                os.chmod(tmp_path, 0o600)
            except OSError:
                pass
            os.replace(tmp_path, target_path)

        with _STATE_LOCK:
            if len(_FINGERPRINT_THROTTLE) >= _FINGERPRINT_THROTTLE_MAX_ENTRIES:
                _FINGERPRINT_THROTTLE.clear()
            _FINGERPRINT_THROTTLE[throttle_key] = (now_mono, dump_id, 0)
        _record_dumped_exception(exc, dump_id)

        with host_runtime_context():
            _prune_dumps_dir(dumps_dir)

        try:
            from src.util.logger import Log

            Log.bind(plugin_id=safe_id).error(
                f"[PluginDump] 插件 {safe_id} 异常已自动转储: "
                f"dump_id={dump_id} phase={trigger['phase']} error={error_type}"
            )
        except Exception:
            pass
        return dump_id
    except Exception:
        # 自动 Dump 失败绝不覆盖原始插件异常
        return None


def list_plugin_dumps(
    plugin_id: str,
    *,
    limit: int = 50,
    logs_dir: str | Path | None = None,
) -> list[dict[str, Any]]:
    """列出插件 Dump 摘要，按修改时间倒序，带内存缓存。"""
    safe_id = validate_safe_plugin_id(plugin_id)
    if not safe_id:
        return []
    max_items = max(1, min(int(limit), PLUGIN_DUMP_LIST_MAX_LIMIT))
    dumps_dir = get_plugin_dumps_dir(safe_id, logs_dir=logs_dir)
    if not dumps_dir.is_dir():
        return []

    try:
        candidates = sorted(
            (p for p in dumps_dir.glob("*.json") if p.is_file() and validate_safe_dump_id(p.stem)),
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
    except OSError:
        return []

    summaries: list[dict[str, Any]] = []
    for path in candidates[:max_items]:
        try:
            st = path.stat()
        except OSError:
            continue
        cache_key = (str(path), st.st_mtime_ns, st.st_size)
        with _STATE_LOCK:
            cached = _DUMP_SUMMARY_CACHE.get(cache_key)
            if cached is not None:
                _DUMP_SUMMARY_CACHE.move_to_end(cache_key)
                summaries.append(dict(cached))
                continue
        try:
            raw = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        except (OSError, ValueError):
            continue
        if not isinstance(raw, dict):
            continue
        trigger = raw.get("trigger") if isinstance(raw.get("trigger"), dict) else {}
        error = raw.get("error") if isinstance(raw.get("error"), dict) else {}
        summary = PluginDumpSummary(
            dump_id=str(raw.get("dump_id") or path.stem),
            plugin_id=safe_id,
            created_at=str(raw.get("created_at") or ""),
            phase=str(trigger.get("phase") or ""),
            callable_name=str(trigger.get("callable") or ""),
            error_type=str(error.get("type") or ""),
            error_message=redact_log_text(str(error.get("message") or ""))[:300],
            fingerprint=str(raw.get("fingerprint") or ""),
            size_bytes=st.st_size,
        )
        summary_dict = summary.to_dict()
        with _STATE_LOCK:
            _DUMP_SUMMARY_CACHE[cache_key] = summary_dict
            _DUMP_SUMMARY_CACHE.move_to_end(cache_key)
            while len(_DUMP_SUMMARY_CACHE) > _DUMP_SUMMARY_CACHE_MAX_ENTRIES:
                _DUMP_SUMMARY_CACHE.popitem(last=False)
        summaries.append(dict(summary_dict))
    return summaries


def get_plugin_dump(
    plugin_id: str,
    dump_id: str,
    *,
    logs_dir: str | Path | None = None,
) -> dict[str, Any] | None:
    """读取指定 Dump 的完整 JSON 内容，非法或不存在返回 None。"""
    safe_id = validate_safe_plugin_id(plugin_id)
    if not safe_id:
        return None
    target = _resolve_dump_file(safe_id, dump_id, logs_dir=logs_dir)
    if target is None or not target.is_file():
        return None
    try:
        data = json.loads(target.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    return data


def delete_plugin_dump(
    plugin_id: str,
    dump_id: str,
    *,
    logs_dir: str | Path | None = None,
) -> bool:
    """删除指定 Dump 文件，成功返回 True。"""
    safe_id = validate_safe_plugin_id(plugin_id)
    if not safe_id:
        return False
    target = _resolve_dump_file(safe_id, dump_id, logs_dir=logs_dir)
    if target is None or not target.is_file():
        return False
    try:
        target.unlink()
        return True
    except OSError:
        return False


def clear_plugin_dumps(
    plugin_id: str,
    *,
    logs_dir: str | Path | None = None,
) -> int:
    """清空插件所有 Dump 文件，返回已删除数量。"""
    safe_id = validate_safe_plugin_id(plugin_id)
    if not safe_id:
        return 0
    dumps_dir = get_plugin_dumps_dir(safe_id, logs_dir=logs_dir)
    if not dumps_dir.is_dir():
        return 0
    deleted = 0
    try:
        for path in dumps_dir.glob("*.json"):
            if path.is_file() and validate_safe_dump_id(path.stem):
                try:
                    path.unlink()
                    deleted += 1
                except OSError:
                    continue
    except OSError:
        return deleted
    return deleted


def sweep_expired_plugin_dumps(*, logs_dir: str | Path | None = None) -> list[str]:
    """扫描所有插件 Dump 目录并清理过期/超额文件，返回已删除路径列表。"""
    removed: list[str] = []
    base = Path(logs_dir) if logs_dir is not None else _default_logs_dir()
    plugins_root = get_plugin_logs_root(base)
    if not plugins_root.is_dir():
        return removed
    try:
        for entry in plugins_root.iterdir():
            if not entry.is_dir() or not validate_safe_plugin_id(entry.name):
                continue
            dumps_dir = entry / DUMP_DIRNAME
            if dumps_dir.is_dir():
                removed.extend(_prune_dumps_dir(dumps_dir))
    except OSError:
        return removed
    return removed


def reset_crash_dump_state() -> None:
    """清理内存去重与节流状态（仅供测试使用）。"""
    with _STATE_LOCK:
        _DUMPED_EXCEPTION_IDS.clear()
        _FINGERPRINT_THROTTLE.clear()
        _DUMP_SUMMARY_CACHE.clear()
