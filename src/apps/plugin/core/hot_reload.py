"""插件热重载监控：轮询插件文件变更并按需触发单插件热重载。"""
import hashlib
import os
import stat
import sys
import threading
import time
from pathlib import Path

from django.db import close_old_connections

from src.util.logger import Log


WATCHED_SUFFIXES = frozenset({
    ".py",
    ".yaml",
    ".yml",
    ".json",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".vue",
    ".css",
    ".scss",
    ".html",
})
FRONTEND_ASSET_SUFFIXES = WATCHED_SUFFIXES - {".py", ".yaml", ".yml"}
IGNORED_DIR_NAMES = frozenset({
    ".git",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".venv",
    "venv",
    "node_modules",
    "dist",
    "build",
    "data",
    "tests",
    "plugin_migrations",
})
IGNORED_FILE_NAMES = frozenset({
    "package_metadata.json",
})


def django_autoreload_is_active() -> bool:
    """判断当前进程是否处在 Django runserver 自动重载模式。"""
    if os.environ.get("RUN_MAIN") == "true":
        return True
    if "runserver" in sys.argv and "--noreload" not in sys.argv:
        return True
    return False


def _poll_settings() -> tuple[bool, float]:
    from src.apps.setting.models import Settings
    from src.apps.setting.services.settings_reader import get_settings_values

    enabled_key = "plugin.hot_reload_enabled"
    interval_key = "plugin.hot_reload_poll_interval_seconds"
    try:
        values = get_settings_values((enabled_key, interval_key))
    except Exception as exc:
        Log.debug(f"[PluginHotReload] 读取轮询设置失败: {exc}")
        return True, 2.0
    try:
        interval = float(values.get(interval_key, 2.0))
    except (TypeError, ValueError):
        interval = 2.0
    return Settings.cast_to_type(values.get(enabled_key, "true"), bool), max(0.5, min(30.0, interval))


def _setting_float(key: str, default: float, minimum: float, maximum: float) -> float:
    """从系统设置表读取浮点配置，并限制到安全范围。"""
    try:
        from src.apps.setting.models import Settings

        row = Settings.objects.filter(key=key).first()
        value = float(row.value) if row is not None else default
    except Exception as exc:
        Log.debug(f"[PluginHotReload] 读取设置 {key} 失败，使用默认值 {default}: {exc}")
        value = default
    return max(minimum, min(maximum, value))


class PluginHotReloadMonitor:
    """插件热重载轮询器，不重启主进程，只重载发生变化的单个插件。"""

    def __init__(self, plugin_manager) -> None:
        """初始化插件热重载轮询器。"""
        self._plugin_manager = plugin_manager
        self._thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._lock = threading.Lock()
        self._signatures: dict[str, str] = {}
        self._last_reload_at: dict[str, float] = {}
        self._approvals: dict[str, frozenset[str]] = {}
        self._pending: dict[str, tuple[str, frozenset[str]]] = {}
        self._backoff: dict[str, tuple[str, int, float]] = {}
        self._file_digests: dict[str, dict[str, tuple[tuple[int, ...], bytes]]] = {}

    def start(self) -> bool:
        """启动后台监控线程；Django autoreload 开启时直接禁用。"""
        if django_autoreload_is_active():
            Log.info("[PluginHotReload] Django autoreload 已启用，插件自动热重载已禁用")
            return False
        with self._lock:
            if self._thread and self._thread.is_alive():
                return True
            self._stop_event.clear()
            self._thread = threading.Thread(
                target=self._run,
                name="plugin-hot-reload-monitor",
                daemon=True,
            )
            self._thread.start()
            Log.info("[PluginHotReload] 插件热重载监控器已启动")
            return True

    def stop(self) -> None:
        """停止后台监控线程。"""
        self._stop_event.set()
        thread = self._thread
        if thread and thread.is_alive():
            thread.join(timeout=5)

    def _run(self) -> None:
        """轮询插件文件变更并触发单插件热重载。

        ``close_old_connections`` 必须包在 try 内：测试或进程退出阶段数据库
        连接已被销毁，此时调用会抛异常。放在循环顶部无保护会让整个监控线程
        静默崩掉——生产里表现为热重载突然失效且没有任何日志。
        """
        while not self._stop_event.is_set():
            try:
                close_old_connections()
                enabled, interval = _poll_settings()
                if enabled:
                    self.scan_once()
                else:
                    self._plugin_manager.reconcile_runtime_state()
            except Exception as exc:
                interval = 2.0
                Log.debug(f"[PluginHotReload] 插件热重载扫描失败: {exc}")
            finally:
                try:
                    close_old_connections()
                except Exception:  # noqa: BLE001 - 关连接失败不应终止监控线程
                    pass
            self._stop_event.wait(interval)

    def scan_once(self) -> list[str]:
        """执行一次热重载扫描，返回本次重载的插件 ID 列表。"""
        lifecycle_changes = self._plugin_manager.reconcile_runtime_state()
        loaded_plugin_ids = lifecycle_changes.get("loaded", [])
        unloaded_plugin_ids = lifecycle_changes.get("unloaded", [])
        if loaded_plugin_ids or unloaded_plugin_ids:
            Log.debug(
                "[PluginHotReload] 插件运行时状态已对账: "
                f"loaded={loaded_plugin_ids}, unloaded={unloaded_plugin_ids}"
            )
        plugin_rows = self._enabled_plugin_rows()
        if plugin_rows is None:
            return []
        active_ids = {plugin_id for plugin_id, _ in plugin_rows}
        active_dirs = {str(Path(plugin_dir).resolve()) for _, plugin_dir in plugin_rows}
        for table in (self._signatures, self._last_reload_at, self._approvals, self._pending, self._backoff):
            for inactive in table.keys() - active_ids:
                table.pop(inactive, None)
        for inactive in self._file_digests.keys() - active_dirs:
            self._file_digests.pop(inactive, None)
        reloaded: list[str] = []
        for plugin_id, plugin_dir in plugin_rows:
            signature = self._plugin_signature(plugin_dir)
            if signature is None:
                continue
            previous = self._signatures.get(plugin_id)
            if previous is None:
                self._signatures[plugin_id] = signature
                continue
            pending = self._pending.get(plugin_id)
            retry = self._backoff.get(plugin_id)
            if previous == signature:
                self._pending.pop(plugin_id, None)
                self._backoff.pop(plugin_id, None)
                continue
            if pending == (signature, self._approvals.get(plugin_id, frozenset())):
                continue
            if retry and retry[0] == signature and time.monotonic() < retry[2]:
                continue
            if not self._can_reload(plugin_id):
                continue
            from .manager import PermissionNotApprovedError
            self._pending.pop(plugin_id, None)
            self._backoff.pop(plugin_id, None)
            try:
                if self._reload_plugin(plugin_id):
                    self._signatures[plugin_id] = signature
                    reloaded.append(plugin_id)
                else:
                    delay = min(300, retry[1] * 2 if retry and retry[0] == signature else 5)
                    self._backoff[plugin_id] = (signature, delay, time.monotonic() + delay)
            except PermissionNotApprovedError:
                self._pending[plugin_id] = (signature, self._approvals.get(plugin_id, frozenset()))
        return reloaded

    def _enabled_plugin_rows(self) -> list[tuple[str, str]] | None:
        """读取已启用插件及其目录（经插件管理器双根解析）。

        内置插件位于内置根（可能处于分组嵌套布局），外置插件位于外置根；
        统一经 ``resolve_plugin_dir`` 按目录名解析，解析失败的条目跳过。
        """
        try:
            from src.apps.plugin.models import Plugin

            rows: list[tuple[str, str]] = []
            for row in Plugin.objects.filter(status="enabled").only("name", "directory_name", "approved_permissions"):
                self._approvals[row.name] = frozenset(row.approved_permissions or ())
                plugin_dir, _is_builtin = self._plugin_manager.resolve_plugin_dir(str(row.directory_name))
                if not plugin_dir:
                    continue
                rows.append((row.name, plugin_dir))
            return rows
        except Exception as exc:
            Log.debug(f"[PluginHotReload] 读取已启用插件列表失败: {exc}")
            return None

    @staticmethod
    def _file_metadata(file_stat: os.stat_result) -> tuple[int, ...]:
        return (
            file_stat.st_dev, file_stat.st_ino, file_stat.st_size,
            file_stat.st_mtime_ns, file_stat.st_ctime_ns,
        )

    def _plugin_signature(self, plugin_dir: str) -> str | None:
        """增量内容签名：仅重新读取元数据变化的文件，touch 不产生热重载。"""
        root = Path(plugin_dir).resolve()
        if not root.is_dir():
            return None
        previous = self._file_digests.get(str(root), {})
        current: dict[str, tuple[tuple[int, ...], bytes]] = {}
        fingerprint = hashlib.sha256()
        def on_walk_error(error):
            raise error

        try:
            for directory, subdirs, files in os.walk(root, onerror=on_walk_error):
                subdirs[:] = sorted(name for name in subdirs if name not in IGNORED_DIR_NAMES)
                for name in sorted(files):
                    path = Path(directory) / name
                    if path.suffix.lower() not in WATCHED_SUFFIXES or self._is_ignored(path, root):
                        continue
                    file_stat = path.stat()
                    if not stat.S_ISREG(file_stat.st_mode):
                        continue
                    relative = path.relative_to(root).as_posix()
                    metadata = self._file_metadata(file_stat)
                    entry = previous.get(relative)
                    if entry is None or entry[0] != metadata:
                        with path.open("rb") as source:
                            if self._file_metadata(os.fstat(source.fileno())) != metadata:
                                return None
                            digest = hashlib.file_digest(source, "sha256").digest()
                            if self._file_metadata(os.fstat(source.fileno())) != metadata:
                                return None
                        if self._file_metadata(path.stat()) != metadata:
                            return None
                        entry = (metadata, digest)
                    current[relative] = entry
                    encoded = os.fsencode(relative)
                    fingerprint.update(len(encoded).to_bytes(8, "big"))
                    fingerprint.update(encoded)
                    fingerprint.update(entry[1])
        except OSError:
            # 文件在保存/替换过程中，保留旧签名，下次再扫。
            return None
        self._file_digests[str(root)] = current
        return fingerprint.hexdigest()

    def _is_ignored(self, path: Path, root: Path) -> bool:
        """判断文件是否位于无需触发热重载的目录。"""
        try:
            relative_parts = path.relative_to(root).parts
        except ValueError:
            return True
        return (
            relative_parts[-1] in IGNORED_FILE_NAMES
            or any(part in IGNORED_DIR_NAMES for part in relative_parts[:-1])
            or (
                len(relative_parts) > 1
                and relative_parts[0] == "frontend"
                and path.suffix.lower() in FRONTEND_ASSET_SUFFIXES
            )
        )

    def _can_reload(self, plugin_id: str) -> bool:
        """按最小间隔对单插件热重载做防抖。"""
        now = time.monotonic()
        minimum_gap = _setting_float("plugin.hot_reload_debounce_seconds", 1.0, 0.2, 30.0)
        last = self._last_reload_at.get(plugin_id, 0.0)
        if now - last < minimum_gap:
            return False
        self._last_reload_at[plugin_id] = now
        return True

    def _reload_plugin(self, plugin_id: str) -> bool:
        """执行单插件热重载。"""
        from .manager import PermissionNotApprovedError
        Log.info(f"[PluginHotReload] 检测到插件 {plugin_id} 文件变化，开始热重载")
        try:
            self._plugin_manager.reload_plugin(plugin_id, confirm_sandbox_disable=True, operation="hot_reload")
            Log.success(f"[PluginHotReload] 插件 {plugin_id} 热重载完成")
            return True
        except Exception as exc:
            if isinstance(exc, PermissionNotApprovedError):
                Log.warning(f"[PluginHotReload] 插件 {plugin_id} 等待权限审批")
                raise
            Log.error(f"[PluginHotReload] 插件 {plugin_id} 热重载失败: {exc}")
            return False
