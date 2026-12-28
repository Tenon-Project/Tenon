import threading

from src.util.logger import Log
from src.apps.plugin.core.hot_reload import PluginHotReloadMonitor
from src.apps.plugin.core.manager import plugin_manager


_startup_lock = threading.Lock()
_plugins_loaded = False
plugin_hot_reload_monitor = PluginHotReloadMonitor(plugin_manager)


def plugins_loaded() -> bool:
    """Whether this process crossed the plugin startup fence."""
    return _plugins_loaded


def load_plugins_once() -> None:
    global _plugins_loaded

    if _plugins_loaded:
        return

    with _startup_lock:
        if _plugins_loaded:
            return

        try:
            plugin_manager.load_all_plugins()
            plugin_hot_reload_monitor.start()
        except Exception as exc:
            Log.error(f"[PluginStartup] 插件系统启动失败: {exc}")
            raise

        _plugins_loaded = True
