import re
import threading
from copy import deepcopy, copy
from typing import Callable, Dict, List, Optional, Tuple

from src.apps.setting.entity.Base import SingletonMeta
from src.apps.setting.entity.Config import Config, ConfigItem, ConfigVerifyError, _BaseConfigGroup
from src.apps.setting.models import Settings as SettingsModel
from src.util.logger import Log


def _new_config() -> Config:
    from src.apps.setting.entity.Config import Config as RuntimeConfig
    return RuntimeConfig()


def _current_config_class():
    from src.apps.setting.entity.Config import Config as RuntimeConfig
    return RuntimeConfig


class _ConfigValueGroupProxy:
    def __init__(self, group: _BaseConfigGroup):
        object.__setattr__(self, "_group", group)

    def __getattr__(self, item):
        attr = getattr(object.__getattribute__(self, "_group"), item)
        if isinstance(attr, ConfigItem):
            return attr.value
        if isinstance(attr, _BaseConfigGroup):
            return _ConfigValueGroupProxy(attr)
        return attr

    def __setattr__(self, key, value):
        group = object.__getattribute__(self, "_group")
        attr = getattr(group, key, None)
        if isinstance(attr, ConfigItem):
            attr.set(value)
            return
        if isinstance(attr, _BaseConfigGroup):
            raise AttributeError(f"Cannot replace config group '{key}' directly")
        setattr(group, key, value)

    def __dir__(self):
        group = object.__getattribute__(self, "_group")
        return sorted(set(object.__dir__(self) + dir(group)))

    def __repr__(self):
        return repr(object.__getattribute__(self, "_group"))


class ConfigLoader(metaclass=SingletonMeta):
    _instance: 'ConfigLoader' = None
    _lock = threading.Lock()
    _last_save_config: Config = None

    def __init__(self):
        pass

    def load(self) -> Config:
        config = _new_config()
        try:
            SettingsModel.load_config(config)
        except Exception as e:
            Log.warning(f"加载配置失败（表可能不存在）: {e}")
        if self._last_save_config is None:
            self._last_save_config = self._copy_config(config)
        return config

    def save(self, config: Config):
        try:
            SettingsModel.save_config(config)
        except Exception as e:
            Log.error(f"保存配置失败: {e}")
            raise
        self._last_save_config = self._copy_config(config)

    def reset(self):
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
        return deepcopy(config)

    @property
    def last_save(self):
        return copy(self._last_save_config)


class ConfigService(metaclass=SingletonMeta):
    def __init__(self):
        self._loader = ConfigLoader()
        self._config: Optional[Config] = None
        self._lock = threading.Lock()
        self._listeners: Dict[str, List[Callable[[str, object, object], None]]] = {}

    def get_config(self) -> Config:
        with self._lock:
            if self._config is None or not isinstance(self._config, _current_config_class()):
                self._config = self._loader.load()
            return _ConfigValueGroupProxy(self._config)

    def get_config_entity(self) -> Config:
        with self._lock:
            if self._config is None or not isinstance(self._config, _current_config_class()):
                self._config = self._loader.load()
            return self._config

    @property
    def items(self) -> Config:
        return self.get_config()

    def item(self, path: str) -> ConfigItem:
        return self.get_config().get_item(path)

    def validate_config(self, config: Config) -> List[ConfigVerifyError]:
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
        with self._lock:
            old_config = self._loader.last_save
            self._loader.reset()
            self._config = self._loader.load()
        self._notify_diff(old_config, self._config)

    def add_listener(self, keys: str | list[str], callback: Callable[[str, object, object], None]):
        if isinstance(keys, str):
            keys = [keys]
        for key in keys:
            if key not in self._listeners:
                self._listeners[key] = []
            self._listeners[key].append(callback)
            Log.debug(f"Added config listener for {key}")

    def remove_listener(self, key: str, callback: Callable):
        if key in self._listeners and callback in self._listeners[key]:
            self._listeners[key].remove(callback)

    def _notify_diff(self, old_config, new_config):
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
        return self.get_config()

    def __getattr__(self, item):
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
        return sorted(set(object.__dir__(self) + dir(self.get_config())))
