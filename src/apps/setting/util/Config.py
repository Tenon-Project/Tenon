import re
from typing import Tuple, List

from src.apps.setting.entity.Config import Config, ConfigItem, ConfigVerifyError
from src.apps.setting.models import Settings as SettingsModel
from src.apps.setting.util.ConfigService import ConfigService
from src.util.logger import Log
from src.apps.core.audit.publisher import default_audit_publisher


def loadConfig(config: Config = None) -> Config:
    """将数据库设置加载到 ``Config`` 实例。

    Args:
        config: 可选的目标 ``Config`` 实例；省略时新建实例。

    Returns:
        已填充的 ``Config`` 实例。
    """
    if config is None:
        config = Config()
    return SettingsModel.load_config(config)


def saveConfig(obj: Config) -> Config:
    """将 ``Config`` 实例持久化到数据库。

    Args:
        obj: 待保存的 ``Config`` 实例。

    Returns:
        保存后重新加载的 ``Config`` 实例。
    """
    return SettingsModel.save_config(obj)


def _cast_value(value, expected_type):
    """按期望类型转换设置值，失败时抛出异常。

    Args:
        value: 原始输入值。
        expected_type: 配置项声明的目标 Python 类型。

    Returns:
        转换后的值。

    Raises:
        ValueError: 转换失败时抛出。
        TypeError: 无法传递给 ``expected_type`` 时抛出。
    """
    if expected_type == bool:
        return SettingsModel.cast_to_type(value, bool)
    elif expected_type == list:
        if isinstance(value, str):
            return SettingsModel.cast_to_type(value, list)
        elif isinstance(value, list):
            return value
        return [value]
    elif expected_type == dict:
        if isinstance(value, str):
            return SettingsModel.cast_to_type(value, dict)
        elif isinstance(value, dict):
            return value
        return {}
    elif expected_type == int:
        return int(value)
    elif expected_type == float:
        return float(value)
    else:
        return expected_type(value)


def _is_visible_if_met(visible_if: dict, data: dict) -> bool:
    """判断 ``ui.visible_if`` 条件在当前提交数据中是否成立（未提交的依赖段按当前配置兜底）。

    Args:
        visible_if: 依赖路径 ``section.field`` 到期望值的映射。
        data: 本次提交的配置更新字典。

    Returns:
        全部可见性条件满足时返回 ``True``。
    """
    if not visible_if:
        return True
    fallback_config = None
    for path, expected in visible_if.items():
        if "." not in str(path):
            continue
        dep_section, dep_field = str(path).split(".", 1)
        dep_data = data.get(dep_section)
        if isinstance(dep_data, dict) and dep_field in dep_data:
            current = dep_data[dep_field]
        else:
            if fallback_config is None:
                fallback_config = loadConfig()
            dep_group = getattr(fallback_config, dep_section, None)
            dep_item = getattr(dep_group, dep_field, None)
            current = dep_item.value if isinstance(dep_item, ConfigItem) else None
        if isinstance(expected, (list, tuple, set)):
            if current not in expected:
                return False
        elif isinstance(current, list):
            if expected not in current:
                return False
        elif current != expected:
            return False
    return True


def dictToConfig(data: dict, strict: bool = False) -> Tuple[Config, List[ConfigVerifyError]]:
    """将字典数据应用到 ``Config`` 实例。

    Args:
        data: 分组名到字段值字典的嵌套映射。
        strict: 预留严格校验模式标记（调用方检查返回的 ``errors``）。

    Returns:
        ``(config, errors)`` 元组，包含已填充的 ``Config`` 与校验错误列表。
    """
    temp_config = Config()
    errors: List[ConfigVerifyError] = []

    for section_key, section_data in data.items():
        if not hasattr(temp_config, section_key):
            continue
        section = getattr(temp_config, section_key)
        if not isinstance(section_data, dict):
            continue
        for key, value in section_data.items():
            if not hasattr(section, key):
                Log.warning(f"{key} Does not exist")
                continue
            config_item = getattr(section, key)
            if not isinstance(config_item, ConfigItem):
                continue

            try:
                if section_key == "message" and key == "message_send_type":
                    from src.apps.message.channels import normalize_message_channel_ids

                    cast_value = normalize_message_channel_ids(value)
                else:
                    cast_value = _cast_value(value, config_item.data_type)
            except (ValueError, TypeError) as e:
                errors.append(ConfigVerifyError(
                    section=section_key,
                    field=key,
                    message=f"类型错误，应为 {config_item.data_type.__name__}，实际为 {type(value).__name__}",
                ))
                Log.warning(f"{section_key}.{key} Value Type Error! {type(value)} != {config_item.data_type}: {e}")
                default_audit_publisher.write_system_log(3, "系统设置",
                                 f"保存设置{section_key}.{key}数据类型错误，应为{config_item.data_type}实为{type(value)}")
                continue

            if config_item.use_verify and config_item.verify:
                value_str = str(cast_value)
                if not re.fullmatch(config_item.verify, value_str):
                    errors.append(ConfigVerifyError(
                        section=section_key,
                        field=key,
                        message=f"值 '{value_str}' 不符合规则: {config_item.verify}",
                    ))
                    Log.warning(f"{section_key}.{key} Value validation failed: {value_str}")
                    default_audit_publisher.write_system_log(3, "系统设置",
                                     f"保存设置{section_key}.{key}验证失败，值: {value_str}")
                    continue

            props = config_item.ui.component_props if config_item.ui else {}
            if config_item.data_type in (int, float) and props:
                if "min" in props and cast_value < props["min"]:
                    errors.append(ConfigVerifyError(
                        section=section_key,
                        field=key,
                        message=f"值不能小于 {props['min']}",
                    ))
                    continue
                if "max" in props and cast_value > props["max"]:
                    errors.append(ConfigVerifyError(
                        section=section_key,
                        field=key,
                        message=f"值不能大于 {props['max']}",
                    ))
                    continue

            ui = config_item.ui
            if ui and ui.required and _is_visible_if_met(ui.visible_if, data):
                is_empty = (
                    cast_value is None
                    or (isinstance(cast_value, str) and cast_value.strip() == "")
                    or (isinstance(cast_value, (list, dict)) and len(cast_value) == 0)
                )
                if is_empty:
                    errors.append(ConfigVerifyError(
                        section=section_key,
                        field=key,
                        message="此配置项不能为空",
                    ))
                    continue

            skip_static_option_validation = False
            if section_key == "message" and key == "message_send_type":
                try:
                    from src.apps.message.channels import get_available_message_channel_ids

                    allowed_channels = get_available_message_channel_ids()
                except Exception as e:
                    Log.warning(f"读取消息渠道选项失败，使用默认站内信/邮件: {e}")
                    allowed_channels = {"site", "email"}
                skip_static_option_validation = True
                selected_channels = cast_value if isinstance(cast_value, list) else [cast_value]
                invalid_channels = [
                    channel
                    for channel in selected_channels
                    if str(channel or "").strip() and str(channel) not in allowed_channels
                ]
                if invalid_channels:
                    errors.append(ConfigVerifyError(
                        section=section_key,
                        field=key,
                        message=f"未注册或不可用的消息渠道: {', '.join(map(str, invalid_channels))}",
                    ))
                    continue

            if ui and ui.options and not skip_static_option_validation:
                allowed_values = [opt.get("value") for opt in ui.options if "value" in opt]
                if allowed_values and isinstance(cast_value, list):
                    invalid_values = [
                        item
                        for item in cast_value
                        if item not in allowed_values
                    ]
                    if invalid_values:
                        errors.append(ConfigVerifyError(
                            section=section_key,
                            field=key,
                            message=f"值 '{invalid_values}' 不在允许范围内",
                        ))
                        continue
                elif allowed_values and cast_value not in allowed_values:
                    errors.append(ConfigVerifyError(
                        section=section_key,
                        field=key,
                        message=f"值 '{cast_value}' 不在允许范围内",
                    ))
                    continue

            config_item.set(cast_value)

    return temp_config, errors


def get_config_service() -> ConfigService:
    """返回 ``ConfigService`` 单例实例。

    Returns:
        ``ConfigService`` 单例。
    """
    return ConfigService()
