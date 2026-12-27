"""插件独立日志分离路由器与脱敏工具。

本模块刻意保持纯标准库实现（无 Django 顶层导入），以便 `src/util/logger.py`
在进程启动极早期安全挂载，不会引发循环导入或提前触发 Django settings 初始化。

目录布局（`logs` 为基于仓库根解析的绝对路径，不随进程工作目录变化）：
    logs/plugins/<plugin_id>/<YYYY-MM-DD>.log
    logs/plugins/<plugin_id>/<YYYY-MM-DD>.<pid>.log   # manage.py runserver 模式
"""
from __future__ import annotations

import glob
import os
import re
import shutil
import sys
import threading
import time
from collections import OrderedDict, deque
from dataclasses import dataclass
from pathlib import Path
from typing import IO

DEFAULT_LOG_DIRECTORY = Path(__file__).resolve().parents[4] / "logs"
PLUGIN_LOG_DIRNAME = "plugins"
PLUGIN_LOG_DATE_FORMAT = "%Y-%m-%d"
RUNSERVER_ARGV_MARKER = "runserver"

PLUGIN_LOG_RETENTION_DAYS = 30
PLUGIN_LOG_MAX_FILE_BYTES_ENV = "PLUGIN_LOG_MAX_FILE_BYTES"
DEFAULT_PLUGIN_LOG_MAX_FILE_BYTES = 10 * 1024 * 1024  # 10 MB
PLUGIN_LOG_MAX_TOTAL_BYTES_ENV = "PLUGIN_LOG_MAX_TOTAL_BYTES"
DEFAULT_PLUGIN_LOG_MAX_TOTAL_BYTES = 50 * 1024 * 1024  # 50 MB
PLUGIN_LOG_RING_BUFFER_SIZE = 50
PLUGIN_LOG_MAX_OPEN_HANDLES = 32
PLUGIN_LOG_MAX_LINE_CHARS = 20_000

PLUGIN_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,100}$")
_PLUGIN_MODULE_PREFIX_RE = re.compile(r"^plugins\.([A-Za-z0-9_-]{1,100})(?:\.|$)")

_BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b")
_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.MULTILINE,
)
_SENSITIVE_ASSIGNMENT_RE = re.compile(
    r"(?i)(?P<prefix>\b(?:authorization|access[_-]?token|refresh[_-]?token|"
    r"server[_-]?token|node[_-]?token|api[_-]?key|api[_-]?secret|secret[_-]?key|"
    r"secret|password|passwd|client[_-]?secret|download[_-]?ticket|ws[_-]?ticket|"
    r"private[_-]?key|token)\b\s*[:=]\s*)"
    r"(?P<quote>['\"]?)(?P<value>Bearer\s+[^,\s&'\"\]})]+|[^,\s&'\"\]})]+)(?P=quote)"
)


def redact_log_text(value: str) -> str:
    """对日志或诊断文本中的凭据、令牌与私钥执行统一脱敏。"""
    text = str(value or "")
    if not text:
        return ""
    if "PRIVATE KEY" in text:
        text = _PRIVATE_KEY_RE.sub("***PRIVATE_KEY_REDACTED***", text)
    if "=" in text or ":" in text:
        text = _SENSITIVE_ASSIGNMENT_RE.sub(
            lambda match: (
                f"{match.group('prefix')}"
                f"{'Bearer ***' if match.group('value').lower().startswith('bearer ') else '***'}"
            ),
            text,
        )
    if "bearer " in text or "Bearer " in text or "BEARER " in text:
        text = _BEARER_RE.sub("Bearer ***", text)
    if "eyJ" in text:
        text = _JWT_RE.sub("***", text)
    return text


def validate_safe_plugin_id(plugin_id: object) -> str | None:
    """校验 plugin_id 仅包含安全字符，杜绝目录穿越。"""
    if not isinstance(plugin_id, str):
        return None
    cleaned = plugin_id.strip()
    if not cleaned or not PLUGIN_ID_RE.fullmatch(cleaned):
        return None
    return cleaned


def _resolve_positive_int_env(env_name: str, default: int) -> int:
    """从环境变量读取正整数配置，缺失或非法时返回默认值。"""
    raw = os.getenv(env_name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        return default
    return value if value > 0 else default


def resolve_plugin_log_max_file_bytes() -> int:
    """解析单文件日志大小上限。"""
    return _resolve_positive_int_env(
        PLUGIN_LOG_MAX_FILE_BYTES_ENV,
        DEFAULT_PLUGIN_LOG_MAX_FILE_BYTES,
    )


def resolve_plugin_log_max_total_bytes() -> int:
    """解析日志总容量上限。"""
    return _resolve_positive_int_env(
        PLUGIN_LOG_MAX_TOTAL_BYTES_ENV,
        DEFAULT_PLUGIN_LOG_MAX_TOTAL_BYTES,
    )


def resolve_active_plugin_id(record_name: str = "") -> str | None:
    """推断当前日志记录归属的 plugin_id。

    只读取已加载模块的上下文变量，绝不在日志路径中触发新的模块导入。
    """
    if record_name:
        match = _PLUGIN_MODULE_PREFIX_RE.match(record_name)
        if match:
            return validate_safe_plugin_id(match.group(1))

    invocation_mod = sys.modules.get("src.apps.plugin.core.invocation")
    if invocation_mod is not None:
        get_current = invocation_mod.__dict__.get("get_current_invocation")
        if callable(get_current):
            try:
                inv = get_current()
            except Exception:
                inv = None
            if inv is not None:
                candidate = validate_safe_plugin_id(inv.target_plugin_id)
                if candidate:
                    return candidate

    sandbox_mod = sys.modules.get("src.apps.plugin.core.sandbox")
    if sandbox_mod is not None:
        ctx_var = sandbox_mod.__dict__.get("_plugin_context")
        if ctx_var is not None:
            try:
                ctx = ctx_var.get()
            except Exception:
                ctx = None
            if isinstance(ctx, dict):
                candidate = validate_safe_plugin_id(ctx.get("plugin_id"))
                if candidate:
                    return candidate

    return None


def _prune_paths(
    paths: list[str],
    *,
    days: int,
    max_total_bytes: int,
    preserve_latest: bool = False,
) -> list[str]:
    """按保留天数与总容量上限清理日志文件，返回被删除的路径列表。

    Args:
        paths: 待清理的日志文件路径列表。
        days: 保留天数，超期文件直接删除。
        max_total_bytes: 总容量上限，超出时从最旧文件开始删除。
        preserve_latest: 为真时保留最新一个文件不删除。

    Returns:
        实际被删除的文件路径列表。
    """
    removed: list[str] = []
    cutoff = time.time() - days * 86400
    remaining: list[tuple[float, int, str]] = []

    for path in paths:
        try:
            st = os.stat(path)
        except OSError:
            continue
        if st.st_mtime < cutoff:
            try:
                os.remove(path)
                removed.append(path)
            except OSError:
                continue
        else:
            remaining.append((st.st_mtime, st.st_size, path))

    remaining.sort(key=lambda item: item[0], reverse=True)
    used_bytes = 0
    for idx, (_mtime, size, path) in enumerate(remaining):
        if preserve_latest and idx == 0:
            used_bytes += size
            continue
        if used_bytes + size > max_total_bytes:
            try:
                os.remove(path)
                removed.append(path)
            except OSError:
                continue
        else:
            used_bytes += size
    return removed


def get_plugin_logs_root(logs_dir: str | Path = DEFAULT_LOG_DIRECTORY) -> Path:
    """返回插件日志根目录。"""
    return (Path(logs_dir) / PLUGIN_LOG_DIRNAME).resolve()


def get_plugin_log_dir(plugin_id: str, logs_dir: str | Path = DEFAULT_LOG_DIRECTORY) -> Path:
    """返回指定插件的日志目录，并校验路径不越界。

    Args:
        plugin_id: 插件标识。
        logs_dir: 日志根目录。

    Returns:
        插件日志目录的绝对路径。

    Raises:
        ValueError: plugin_id 无效或解析路径越界。
    """
    safe_id = validate_safe_plugin_id(plugin_id)
    if not safe_id:
        raise ValueError(f"无效的 plugin_id: {plugin_id!r}")
    root = get_plugin_logs_root(logs_dir)
    target = (root / safe_id).resolve()
    try:
        target.relative_to(root)
    except ValueError as exc:
        raise ValueError(f"插件日志路径越界: {plugin_id!r}") from exc
    return target


@dataclass
class _OpenLogHandle:
    """已打开的插件日志文件句柄及其状态。"""

    date_str: str
    path: Path
    stream: IO[bytes]
    size_bytes: int = 0


class PluginLogRouter:
    """按 plugin_id 分离落盘并维护内存 RingBuffer 的 Loguru 自定义 sink。"""

    def __init__(
        self,
        *,
        logs_dir: str | Path = DEFAULT_LOG_DIRECTORY,
        max_file_bytes: int | None = None,
        max_total_bytes: int | None = None,
        retention_days: int = PLUGIN_LOG_RETENTION_DAYS,
        ring_buffer_size: int = PLUGIN_LOG_RING_BUFFER_SIZE,
        max_open_handles: int = PLUGIN_LOG_MAX_OPEN_HANDLES,
    ) -> None:
        """初始化插件日志路由器与各项容量、保留策略。"""
        self._logs_dir = Path(logs_dir)
        self._max_file_bytes = (
            max_file_bytes if max_file_bytes is not None else resolve_plugin_log_max_file_bytes()
        )
        self._max_total_bytes = (
            max_total_bytes if max_total_bytes is not None else resolve_plugin_log_max_total_bytes()
        )
        self._retention_days = max(1, int(retention_days))
        self._ring_buffer_size = max(1, int(ring_buffer_size))
        self._max_open_handles = max(1, int(max_open_handles))
        self._lock = threading.RLock()
        self._handles: OrderedDict[str, _OpenLogHandle] = OrderedDict()
        self._ring_buffers: dict[str, deque[str]] = {}
        self._rotate_seq = 0

    @property
    def logs_dir(self) -> Path:
        """返回日志根目录。"""
        return self._logs_dir

    def _effective_max_file_bytes(self) -> int:
        """返回生效的单文件日志大小上限。"""
        return self._max_file_bytes

    def _effective_max_total_bytes(self) -> int:
        """返回生效的日志总容量上限。"""
        return self._max_total_bytes

    def _target_log_path(self, plugin_dir: Path, date_str: str) -> Path:
        """计算目标日志文件路径；runserver 模式按进程区分文件。"""
        if RUNSERVER_ARGV_MARKER in sys.argv:
            return plugin_dir / f"{date_str}.{os.getpid()}.log"
        return plugin_dir / f"{date_str}.log"

    def _close_handle_locked(self, plugin_id: str) -> None:
        """关闭并移除指定插件的日志句柄（需持有锁）。"""
        handle = self._handles.pop(plugin_id, None)
        if handle is not None:
            try:
                handle.stream.flush()
                handle.stream.close()
            except OSError:
                pass

    def _evict_if_needed_locked(self) -> None:
        """在句柄数达到上限时淘汰最旧句柄（需持有锁）。"""
        while len(self._handles) >= self._max_open_handles:
            _oldest_id, handle = self._handles.popitem(last=False)
            try:
                handle.stream.flush()
                handle.stream.close()
            except OSError:
                pass

    def _open_handle_locked(self, plugin_id: str, date_str: str) -> _OpenLogHandle:
        """打开指定插件的日志文件句柄并登记（需持有锁）。"""
        plugin_dir = get_plugin_log_dir(plugin_id, self._logs_dir)
        plugin_dir.mkdir(parents=True, exist_ok=True)
        path = self._target_log_path(plugin_dir, date_str)
        self._evict_if_needed_locked()
        stream = path.open("ab")
        try:
            initial_size = os.fstat(stream.fileno()).st_size
        except OSError:
            initial_size = 0
        handle = _OpenLogHandle(date_str=date_str, path=path, stream=stream, size_bytes=initial_size)
        self._handles[plugin_id] = handle
        return handle

    def _rotate_locked(self, plugin_id: str, handle: _OpenLogHandle, date_str: str) -> _OpenLogHandle:
        """轮转日志文件并清理超期文件，返回新句柄（需持有锁）。"""
        self._close_handle_locked(plugin_id)
        plugin_dir = handle.path.parent
        if handle.path.exists():
            self._rotate_seq += 1
            stamp = time.strftime("%H%M%S", time.localtime())
            rotated = plugin_dir / f"{handle.path.stem}.{stamp}.{self._rotate_seq}.log"
            try:
                os.replace(handle.path, rotated)
            except OSError:
                pass
        _prune_paths(
            glob.glob(str(plugin_dir / "*.log")),
            days=self._retention_days,
            max_total_bytes=self._effective_max_total_bytes(),
            preserve_latest=False,
        )
        return self._open_handle_locked(plugin_id, date_str)

    def write(self, message) -> None:
        """作为 Loguru sink 入口：按 extra['plugin_id'] 分离脱敏落盘。"""
        record = message.record
        plugin_id = validate_safe_plugin_id(record["extra"].get("plugin_id"))
        if not plugin_id:
            return

        raw_text = str(message)
        if len(raw_text) > PLUGIN_LOG_MAX_LINE_CHARS:
            raw_text = raw_text[:PLUGIN_LOG_MAX_LINE_CHARS] + "...(truncated)\n"
        redacted = redact_log_text(raw_text)
        if not redacted.endswith("\n"):
            redacted += "\n"
        encoded = redacted.encode("utf-8", errors="replace")
        date_str = record["time"].strftime(PLUGIN_LOG_DATE_FORMAT)

        with self._lock:
            buf = self._ring_buffers.get(plugin_id)
            if buf is None:
                buf = deque(maxlen=self._ring_buffer_size)
                self._ring_buffers[plugin_id] = buf
            buf.append(redacted.rstrip("\r\n"))

            try:
                handle = self._handles.get(plugin_id)
                if handle is None:
                    handle = self._open_handle_locked(plugin_id, date_str)
                elif handle.date_str != date_str:
                    self._close_handle_locked(plugin_id)
                    handle = self._open_handle_locked(plugin_id, date_str)
                else:
                    self._handles.move_to_end(plugin_id)

                if handle.size_bytes > 0 and handle.size_bytes + len(encoded) > self._max_file_bytes:
                    handle = self._rotate_locked(plugin_id, handle, date_str)

                handle.stream.write(encoded)
                handle.stream.flush()
                handle.size_bytes += len(encoded)
            except OSError:
                # 写插件日志绝不能抛出异常中断主业务流程
                self._close_handle_locked(plugin_id)

    def get_recent_logs(self, plugin_id: str, limit: int = PLUGIN_LOG_RING_BUFFER_SIZE) -> list[str]:
        """返回指定插件内存 RingBuffer 中最近的日志行。"""
        safe_id = validate_safe_plugin_id(plugin_id)
        if not safe_id:
            return []
        max_items = max(1, min(int(limit), self._ring_buffer_size))
        with self._lock:
            buf = self._ring_buffers.get(safe_id)
            if not buf:
                return []
            return list(buf)[-max_items:]

    def close_plugin(self, plugin_id: str) -> None:
        """关闭指定插件的日志句柄。"""
        safe_id = validate_safe_plugin_id(plugin_id)
        if not safe_id:
            return
        with self._lock:
            self._close_handle_locked(safe_id)

    def close_all(self) -> None:
        """关闭所有已打开的日志句柄。"""
        with self._lock:
            for plugin_id in list(self._handles.keys()):
                self._close_handle_locked(plugin_id)

    def remove_plugin_logs(self, plugin_id: str) -> bool:
        """删除指定插件的日志目录与内存缓存。

        Args:
            plugin_id: 插件标识。

        Returns:
            是否实际删除了日志目录。
        """
        safe_id = validate_safe_plugin_id(plugin_id)
        if not safe_id:
            return False
        with self._lock:
            self._close_handle_locked(safe_id)
            self._ring_buffers.pop(safe_id, None)
            try:
                plugin_dir = get_plugin_log_dir(safe_id, self._logs_dir)
            except ValueError:
                return False
            if plugin_dir.is_dir():
                shutil.rmtree(plugin_dir, ignore_errors=True)
                return True
            return False


_ROUTER_LOCK = threading.Lock()
_DEFAULT_ROUTER: PluginLogRouter | None = None


def get_plugin_log_router(logs_dir: str | Path = DEFAULT_LOG_DIRECTORY) -> PluginLogRouter:
    """获取全局默认插件日志路由器（单例）。"""
    global _DEFAULT_ROUTER
    if _DEFAULT_ROUTER is None:
        with _ROUTER_LOCK:
            if _DEFAULT_ROUTER is None:
                _DEFAULT_ROUTER = PluginLogRouter(logs_dir=logs_dir)
    return _DEFAULT_ROUTER


def get_recent_plugin_logs(plugin_id: str, limit: int = PLUGIN_LOG_RING_BUFFER_SIZE) -> list[str]:
    """读取指定插件最近的日志行（便捷函数）。"""
    return get_plugin_log_router().get_recent_logs(plugin_id, limit=limit)


def close_plugin_logger(plugin_id: str) -> None:
    """关闭指定插件的日志句柄（便捷函数）。"""
    if _DEFAULT_ROUTER is not None:
        _DEFAULT_ROUTER.close_plugin(plugin_id)


def remove_plugin_log_artifacts(plugin_id: str, *, logs_dir: str | Path | None = None) -> bool:
    """删除指定插件的日志产物（便捷函数）。

    Args:
        plugin_id: 插件标识。
        logs_dir: 可选的日志根目录；为空时使用全局路由器。

    Returns:
        是否实际删除了日志目录。
    """
    if logs_dir is not None:
        router = PluginLogRouter(logs_dir=logs_dir)
        return router.remove_plugin_logs(plugin_id)
    return get_plugin_log_router().remove_plugin_logs(plugin_id)


def sweep_expired_plugin_logs(
    days: int = PLUGIN_LOG_RETENTION_DAYS,
    *,
    logs_dir: str | Path = DEFAULT_LOG_DIRECTORY,
    max_total_bytes: int | None = None,
) -> list[str]:
    """清理各插件独立日志目录中过期或超出总容量上限的 .log 文件。"""
    removed: list[str] = []
    budget = resolve_plugin_log_max_total_bytes() if max_total_bytes is None else max_total_bytes
    plugins_root = get_plugin_logs_root(logs_dir)
    if not plugins_root.is_dir():
        return removed
    try:
        for entry in plugins_root.iterdir():
            if not entry.is_dir() or not validate_safe_plugin_id(entry.name):
                continue
            log_paths = glob.glob(str(entry / "*.log"))
            if not log_paths:
                continue
            removed.extend(
                _prune_paths(
                    log_paths,
                    days=days,
                    max_total_bytes=budget,
                    preserve_latest=True,
                )
            )
    except OSError:
        return removed
    return removed
