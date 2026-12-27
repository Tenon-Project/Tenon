import time
from typing import Optional


class ScreenHookRegistry:
    """大屏 Hook 注册中心（单例）"""
    _instance = None

    def __new__(cls):
        """创建或返回单例注册中心实例。

        Returns:
            全局唯一的 ``ScreenHookRegistry`` 实例。
        """
        if cls._instance is None:
            cls._instance = super().__new__(cls)
            cls._instance._hooks: dict[str, dict[str, list[dict]]] = {}
        return cls._instance

    def register_hook(self, plugin_id: str, hook_type: str, config) -> None:
        """注册 Hook。

        Args:
            plugin_id: 注册 Hook 的插件 ID。
            hook_type: Hook 类型名称。
            config: Hook 配置对象或数据转换回调。
        """
        if plugin_id not in self._hooks:
            self._hooks[plugin_id] = {}
        if hook_type not in self._hooks[plugin_id]:
            self._hooks[plugin_id][hook_type] = []
        self._hooks[plugin_id][hook_type].append({
            'config': config,
            'enabled_at': time.time(),
        })

    def get_hooks_by_type(self, hook_type: str) -> list[dict]:
        """获取某类型的所有 Hook，按 enabled_at 排序。

        Args:
            hook_type: Hook 类型名称。

        Returns:
            包含 ``plugin_id`` 与启用时间的 Hook 记录列表。
        """
        result = []
        for plugin_id, hooks_by_type in self._hooks.items():
            for hook in hooks_by_type.get(hook_type, []):
                result.append({'plugin_id': plugin_id, **hook})
        result.sort(key=lambda h: h['enabled_at'])
        return result

    def get_hooks_by_plugin(self, plugin_id: str) -> dict:
        """获取某插件的所有 Hook。

        Args:
            plugin_id: 插件 ID。

        Returns:
            按 Hook 类型分组的记录字典；不存在时返回空字典。
        """
        return self._hooks.get(plugin_id, {})

    def unregister_plugin(self, plugin_id: str) -> None:
        """插件卸载或禁用时清理其注册的 Hook。

        Args:
            plugin_id: 待清理的插件 ID。
        """
        self._hooks.pop(plugin_id, None)

    def clear(self) -> None:
        """清空所有 Hook（测试用）"""
        self._hooks.clear()
