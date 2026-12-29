"""插件系统启动入口：进程内一次性加载全部插件并启动热重载监视器。"""

import threading

from src.util.logger import Log
from src.apps.plugin.core.hot_reload import PluginHotReloadMonitor
from src.apps.plugin.core.manager import plugin_manager


_startup_lock = threading.Lock()
_plugins_loaded = False
plugin_hot_reload_monitor = PluginHotReloadMonitor(plugin_manager)


def plugins_loaded() -> bool:
    """返回当前进程是否已越过插件启动栅栏。"""
    return _plugins_loaded


def load_plugins_once() -> None:
    """幂等加载全部插件并启动热重载监视器（双重检查锁定）。"""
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
