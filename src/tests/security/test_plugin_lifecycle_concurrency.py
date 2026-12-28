"""插件生命周期并发测试：惰性加载必须等待生命周期锁释放。"""

from concurrent.futures import ThreadPoolExecutor
from threading import Event, RLock
from types import SimpleNamespace

from src.apps.plugin.core.manager import PluginManager


def test_lazy_loading_waits_for_the_lifecycle_lock():
    """锁被占用时惰性加载阻塞等待，锁释放后完成加载。"""
    lock = RLock()
    entered = Event()
    started = Event()
    instance = object()
    def get_plugin(plugin_id):
        entered.set()
        return instance
    manager = SimpleNamespace(_lifecycle_lock=lock, _registry=SimpleNamespace(get_plugin=get_plugin))
    def load():
        started.set()
        return PluginManager.ensure_plugin_runtime_loaded(manager, "sample-provider")
    with ThreadPoolExecutor(max_workers=1) as executor:
        with lock:
            future = executor.submit(load)
            assert started.wait(1)
            assert not entered.wait(0.05)
        assert future.result(timeout=1) is instance
    assert entered.is_set()
