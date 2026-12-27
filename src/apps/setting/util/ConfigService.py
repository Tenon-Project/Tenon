import re
import threading
from copy import deepcopy, copy
from typing import Callable, Dict, List, Optional, Tuple

from src.apps.setting.entity.Base import SingletonMeta
from src.apps.setting.entity.Config import Config, ConfigItem, ConfigVerifyError, _BaseConfigGroup
from src.apps.setting.models import Settings as SettingsModel
from src.util.logger import Log


def _new_config() -> Config:
    """创建全新的运行时 ``Config`` 实例。

    Returns:
        填充了默认值的 ``Config`` 实例。
    """
    from src.apps.setting.entity.Config import Config as RuntimeConfig
    return RuntimeConfig()


def _current_config_class():
    """返回当前导入的运行时 ``Config`` 类。

    Returns:
        ``Config`` 类对象。
    """
    from src.apps.setting.entity.Config import Config as RuntimeConfig
    return RuntimeConfig


class _ConfigValueGroupProxy:
    """将分组内的 ``ConfigItem`` 值直接暴露为属性的代理对象。"""

    def __init__(self, group: _BaseConfigGroup):
        """包装配置分组或根 ``Config`` 对象。

        Args:
            group: 底层配置分组或根配置对象。
        """
        object.__setattr__(self, "_group", group)

    def __getattr__(self, item):
        """对配置项返回解包值，对子分组返回嵌套代理。

        Args:
            item: 要解析的属性名。

        Returns:
            配置项值、嵌套代理或原始底层属性。
        """
        attr = getattr(object.__getattribute__(self, "_group"), item)
        if isinstance(attr, ConfigItem):
            return attr.value
        if isinstance(attr, _BaseConfigGroup):
            return _ConfigValueGroupProxy(attr)
        return attr

    def __setattr__(self, key, value):
        """写入底层 ``ConfigItem`` 值，并禁止直接替换配置分组。

        Args:
            key: 要赋值的属性名。
            value: 新值。

        Raises:
            AttributeError: ``key`` 指向嵌套配置分组时抛出。
        """
        group = object.__getattribute__(self, "_group")
        attr = getattr(group, key, None)
        if isinstance(attr, ConfigItem):
            attr.set(value)
            return
        if isinstance(attr, _BaseConfigGroup):
            raise AttributeError(f"Cannot replace config group '{key}' directly")
        setattr(group, key, value)

    def __dir__(self):
        """合并被包装配置分组的属性名列表。

        Returns:
            排序后的属性名列表。
        """
        group = object.__getattribute__(self, "_group")
        return sorted(set(object.__dir__(self) + dir(group)))

    def __repr__(self):
        """返回被包装配置分组的字符串表示。

        Returns:
            底层分组的 ``repr()`` 字符串。
        """
        return repr(object.__getattribute__(self, "_group"))


class ConfigLoader(metaclass=SingletonMeta):
    """负责配置读取、保存与重置的单例加载器。"""

    _instance: 'ConfigLoader' = None
    _lock = threading.Lock()
    _last_save_config: Config = None

    def __init__(self):
        """初始化加载器实例。"""
        pass

    def load(self) -> Config:
        """从数据库加载配置到新的 ``Config`` 实体。

        Returns:
            已加载的 ``Config`` 实例（数据库异常时回退默认值）。
        """
        config = _new_config()
        try:
            SettingsModel.load_config(config)
        except Exception as e:
            Log.warning(f"加载配置失败（表可能不存在）: {e}")
        if self._last_save_config is None:
            self._last_save_config = self._copy_config(config)
        return config

    def save(self, config: Config):
        """将 ``config`` 保存到数据库并记录最近快照。

        Args:
            config: 待写入的 ``Config`` 实例。

        Raises:
            Exception: 透传数据库持久化异常。
        """
        try:
            SettingsModel.save_config(config)
        except Exception as e:
            Log.error(f"保存配置失败: {e}")
            raise
        self._last_save_config = self._copy_config(config)

    def reset(self):
        """删除已存配置行并写入全新默认 ``Config`` 实例。

        Raises:
            Exception: 写入默认配置失败时透传异常。
        """
        try:
            SettingsModel.objects.all().delete()
        except Exception as e:
            Log.warning(f"清理旧配置记录失败，将继续尝试写入默认配置: {e}")
        default_config = _new_config()
        try:
            SettingsModel.save_config(default_config)
        except Exception as e:
            Log.error(f"重置配置失败: {e}")
            raise
        self._last_save_config = self._copy_config(default_config)

    def _copy_config(self, config: Config) -> Config:
        """深拷贝 ``Config`` 对象用于变更追踪。

        Args:
            config: 源 ``Config`` 实例。

        Returns:
            ``config`` 的深拷贝。
        """
        return deepcopy(config)

    @property
    def last_save(self):
        """返回最近一次保存的 ``Config`` 快照浅拷贝。

        Returns:
            ``_last_save_config`` 的浅拷贝；尚未加载时返回 ``None``。
        """
        return copy(self._last_save_config)


class ConfigService(metaclass=SingletonMeta):
    """提供线程安全配置访问、校验与变更监听的单例服务。"""

    def __init__(self):
        """初始化加载器、互斥锁、缓存引用及监听器注册表。"""
        self._loader = ConfigLoader()
        self._config: Optional[Config] = None
        self._lock = threading.Lock()
        self._listeners: Dict[str, List[Callable[[str, object, object], None]]] = {}

    def get_config(self) -> Config:
        """返回当前生效配置的值代理视图，必要时先加载。

        Returns:
            包装活跃 ``Config`` 的 ``_ConfigValueGroupProxy``。
        """
        with self._lock:
            if self._config is None or not isinstance(self._config, _current_config_class()):
                self._config = self._loader.load()
            return _ConfigValueGroupProxy(self._config)

    def get_config_entity(self) -> Config:
        """返回原始 ``Config`` 实体，必要时从数据库加载。

        Returns:
            当前生效的 ``Config`` 实例。
        """
        with self._lock:
            if self._config is None or not isinstance(self._config, _current_config_class()):
                self._config = self._loader.load()
            return self._config

    @property
    def items(self) -> Config:
        """返回当前生效配置值代理视图的便捷属性。

        Returns:
            包装活跃 ``Config`` 的 ``_ConfigValueGroupProxy``。
        """
        return self.get_config()

    def item(self, path: str) -> ConfigItem:
        """按点分路径查找单个配置项。

        Args:
            path: 点分 ``section.field`` 路径。

        Returns:
            当前配置中匹配的配置项。
        """
        return self.get_config().get_item(path)

    def validate_config(self, config: Config) -> List[ConfigVerifyError]:
        """校验全部 ``use_verify=True`` 的配置项是否匹配其正则规则。

        Args:
            config: 待检查的 ``Config`` 实例。

        Returns:
            校验失败项对应的 ``ConfigVerifyError`` 列表。
        """
        errors = []
        for section_name in dir(config):
            if section_name.startswith("_"):
                continue
            section = getattr(config, section_name)
            if not isinstance(section, _BaseConfigGroup):
                continue
            for attr_name in dir(section):
                if attr_name.startswith("_"):
                    continue
                item = getattr(section, attr_name)
                if not isinstance(item, ConfigItem):
                    continue
                if item.use_verify and item.verify:
                    value_str = str(item.value)
                    if not re.fullmatch(item.verify, value_str):
                        errors.append(ConfigVerifyError(
                            section=section_name,
                            field=attr_name,
                            message=f"值 '{value_str}' 不符合验证规则: {item.verify}"
                        ))
        return errors

    def save_config(self, new_config: Config = None):
        """校验并保存配置，提交后向监听器通知变更项。

        Args:
            new_config: 可选的新 ``Config`` 实例；省略时保存当前缓存实例。

        Raises:
            ValueError: ``new_config`` 中存在正则校验失败项时抛出。
        """
        with self._lock:
            old_config = self._loader.last_save
            if new_config is not None:
                errors = self.validate_config(new_config)
                if errors:
                    error_msgs = [str(e) for e in errors]
                    raise ValueError(f"配置验证失败: {'; '.join(error_msgs)}")
                self._config = new_config
            self._loader.save(self._config)
        self._notify_diff(old_config, self._config)

    def reset_config(self):
        """将持久化配置重置为默认值并发送变更通知。"""
        with self._lock:
            old_config = self._loader.last_save
            self._loader.reset()
            self._config = self._loader.load()
        self._notify_diff(old_config, self._config)

    def add_listener(self, keys: str | list[str], callback: Callable[[str, object, object], None]):
        """为指定键、分组或通配符 ``*`` 注册变更回调。

        Args:
            keys: 单个键/分组模式或模式列表。
            callback: 回调函数，签名 ``(key, old_val, new_val)``。
        """
        if isinstance(keys, str):
            keys = [keys]
        for key in keys:
            if key not in self._listeners:
                self._listeners[key] = []
            self._listeners[key].append(callback)
            Log.debug(f"Added config listener for {key}")

    def remove_listener(self, key: str, callback: Callable):
        """若存在则移除已注册的监听回调。

        Args:
            key: 监听的键、分组或通配符模式。
            callback: 要移除的回调函数。
        """
        if key in self._listeners and callback in self._listeners[key]:
            self._listeners[key].remove(callback)

    def _notify_diff(self, old_config, new_config):
        """计算配置差异、分发事件并在需要时使节点初始化缓存失效。

        Args:
            old_config: 旧 ``Config`` 快照。
            new_config: 新 ``Config`` 快照。
        """
        diff_items = self._find_diff_items(old_config, new_config)
        for key, (old_val, new_val) in diff_items.items():
            self._dispatch_event(key, old_val, new_val)
        _INIT_CONFIG_KEYS = {
            "node.heartbeat_time",
            "node_usage.upload_data_interval",
            "terminal_audit.disable_command_list",
            "terminal_audit.warn_command_list",
        }
        if _INIT_CONFIG_KEYS & set(diff_items.keys()):
            try:
                from src.apps.node_manager.utils.node_cache import sync_all_nodes_init_config
                sync_all_nodes_init_config(mark_stale=True)
            except Exception as exc:
                Log.warning(f"同步节点 init_config 缓存失败: {exc}")

    @staticmethod
    def _find_diff_items(old: Config, new: Config) -> Dict[str, tuple]:
        """对比两个 ``Config`` 实例并返回发生变化的项。

        Args:
            old: 基线 ``Config`` 实例。
            new: 更新后的 ``Config`` 实例。

        Returns:
            点分 ``section.field`` 键到 ``(old_value, new_value)`` 元组的映射。
        """
        diffs = {}
        for section_name in dir(old):
            if section_name.startswith("__"):
                continue
            section_old = getattr(old, section_name)
            section_new = getattr(new, section_name)
            if not (section_new and section_old):
                Log.debug(f"{'New' if section_new is None else 'Old'} Config obj Section {section_name} not found")
                continue
            for attr_name in dir(section_old):
                if attr_name.startswith("_"):
                    continue
                item_old = getattr(section_old, attr_name)
                item_new = getattr(section_new, attr_name)
                if hasattr(item_old, "value") and hasattr(item_new, "value"):
                    old_value = SettingsModel.cast_to_type(str(item_old.value), item_old.data_type)
                    if item_old.data_type == list:
                        if set(item_old.value) != set(item_new.value):
                            key = f"{section_name}.{attr_name}"
                            diffs[key] = (item_old.value, item_new.value)
                        continue
                    if old_value != item_new.value:
                        key = f"{section_name}.{attr_name}"
                        diffs[key] = (item_old.value, item_new.value)
        return diffs

    def _dispatch_event(self, key: str, old_val, new_val):
        """向精确键、分组及全局监听器分发配置变更事件。

        Args:
            key: 变更的点分 ``section.field`` 键。
            old_val: 旧设置值。
            new_val: 新设置值。
        """
        # 只记录变更的配置项名称，不打配置值本身（可能包含密码/密钥段）
        Log.info(f"配置项已变更: {key}")

        if key in self._listeners:
            for cb in self._listeners[key]:
                try:
                    cb(key, old_val, new_val)
                except Exception as e:
                    Log.error(f"Listener for {key} failed: {e}")

        section = key.split(".")[0]
        if section in self._listeners:
            for cb in self._listeners[section]:
                try:
                    cb(key, old_val, new_val)
                except Exception as e:
                    Log.error(f"Section listener {section} failed: {e}")

        if "*" in self._listeners:
            for cb in self._listeners["*"]:
                try:
                    cb(key, old_val, new_val)
                except Exception as e:
                    Log.error(f"Global listener failed: {e}")

    def __call__(self):
        """将服务实例作为可调用对象调用时返回配置值代理。

        Returns:
            包装活跃 ``Config`` 的 ``_ConfigValueGroupProxy``。
        """
        return self.get_config()

    def __getattr__(self, item):
        """将未知属性访问委托给当前生效的配置代理。

        Args:
            item: 属性或分组名称。

        Returns:
            解析后的配置值或嵌套 ``_ConfigValueGroupProxy``。

        Raises:
            AttributeError: 当前配置未定义 ``item`` 时抛出。
        """
        config = self.get_config()
        if not hasattr(config, item):
            raise AttributeError(f"'{type(self).__name__}' object has no attribute '{item}'")
        attr = getattr(config, item)
        if isinstance(attr, ConfigItem):
            return attr.value
        if isinstance(attr, _BaseConfigGroup):
            return _ConfigValueGroupProxy(attr)
        return attr

    def __dir__(self):
        """在服务方法之外合并当前配置的属性名列表。

        Returns:
            排序后的属性名列表。
        """
        return sorted(set(object.__dir__(self) + dir(self.get_config())))
