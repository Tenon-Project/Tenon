import ast

from django.db import models, transaction
from django.utils import timezone

from src.util.logger import Log


class Settings(models.Model):
    """支撑宿主与插件系统设置的键值持久化模型。"""

    id = models.AutoField(primary_key=True, unique=True)
    key = models.CharField("设置项名", max_length=120, unique=True, db_column="Settings")
    value = models.CharField("值", max_length=4096)
    verify = models.CharField("验证规则", max_length=512, default="", blank=True)
    use_verify = models.BooleanField("启用验证", default=False)
    lastModifiedTime = models.DateTimeField("上次修改时间", null=True, auto_now=True)
    lastModifiedUser = models.ForeignKey(
        "user_manager.User",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
    )

    class Meta:
        """``setting`` 数据表的 Django 模型元数据。"""

        db_table = 'setting'
        db_table_comment = "设置"

    @classmethod
    def cast_to_type(cls, value: str, target_type: type):
        """将序列化的设置值字符串转换为目标 Python 类型。

        Args:
            value: 待转换的原始设置值。
            target_type: 目标类型（``bool``、``int``、``float``、``dict``、``list``、``tuple`` 或 ``str``）。

        Returns:
            转换后的值。

        Raises:
            ValueError: 目标类型不支持或数值解析失败时抛出。
        """
        value = str(value)
        if target_type == bool:
            return value.lower() in ("true", "1", "yes", "on")
        elif target_type == int:
            return int(value)
        elif target_type == float:
            return float(value)
        elif target_type in (dict, list, tuple):
            try:
                return ast.literal_eval(value)
            except (ValueError, SyntaxError) as e:
                # 不打印原始值：容器类配置值可能包含敏感内容
                Log.warning(f"Failed to cast value to {target_type.__name__}: {e}")
                return [] if target_type != dict else {}
        elif target_type == str:
            return value
        else:
            raise ValueError(f"Unsupported cast type: {target_type}")

    @staticmethod
    def _parse_collection_setting(value: object) -> object:
        """把数据库中的集合序列化值还原为 list，非集合字面量原样返回。

        ``message.message_send_type`` 需要先归一化再赋值。历史实现直接把数据库
        原始字符串交给 ``normalize_message_channel_ids``，于是序列化值
        ``"['site', 'email']"`` 被当成单个渠道 ID（结果为
        ``["['site', 'email']"]``）：设置页因此显示为空，必填校验又拒绝保存，
        最终导致初始安装后无法保存任何系统设置。这里先按字面量解析，解析失败
        时保留原始字符串，继续兼容旧版单值（``email``/``sms``）写法。

        Args:
            value: 从数据库读取的原始值。

        Returns:
            解析成功时返回 ``list``、``tuple`` 或 ``set``，否则返回原始字符串。
        """
        text = str(value)
        try:
            parsed = ast.literal_eval(text)
        except (ValueError, SyntaxError):
            return text
        return parsed if isinstance(parsed, (list, tuple, set)) else text

    @classmethod
    def load_config(cls, config_entity) -> object:
        """从持久化的 ``Settings`` 行加载值并填充 ``Config`` 实体。

        Args:
            config_entity: 待填充的目标 ``Config`` 实例。

        Returns:
            填充完成后的 ``config_entity``。
        """
        from src.apps.setting.entity.Config import ConfigItem
        unknown_sections: dict = {}
        for row in cls.objects.all():
            # system.* 与 authz.* 是宿主内部状态/迁移标记，不属于用户配置实体。
            if row.key.startswith(("system.", "authz.")):
                continue
            keys = row.key.split(".")
            if len(keys) != 2:
                if row.key.startswith("plugin."):
                    continue
                Log.warning(f"Skip load config invalid key: {row.key}")
                continue

            section_name, item_name = keys
            section = getattr(config_entity, section_name, None)
            if section is None:
                unknown_sections[section_name] = unknown_sections.get(section_name, 0) + 1
                continue

            config_item = getattr(section, item_name, None)
            if not isinstance(config_item, ConfigItem):
                continue
            try:
                if row.key == "message.message_send_type" and config_item.data_type == list:
                    from src.apps.message.channels import normalize_message_channel_ids

                    cast_value = normalize_message_channel_ids(cls._parse_collection_setting(row.value))
                else:
                    cast_value = cls.cast_to_type(row.value, config_item.data_type)
            except Exception as e:
                # 不打印配置值本身（可能含密码/密钥），仅记录配置项名称
                Log.warning(f"Failed to cast value for {row.key}, 已使用默认值: {e}")
                cast_value = config_item.default_value

            config_item.value = cast_value
            if row.lastModifiedTime:
                config_item.last_modified_time = row.lastModifiedTime

        # 实体上不存在的 section 可能属于某个插件：插件停用时其配置行保留
        # （重新启用后继续生效），这类 section 静默跳过；真正无主的行聚合
        # 成一条告警，避免每个进程每次加载都逐行刷屏。
        orphaned = cls._filter_plugin_owned_sections(unknown_sections)
        for section_name, count in orphaned.items():
            Log.warning(f"Config entity section not found: {section_name} ({count} rows)")
        return config_entity

    @staticmethod
    def _filter_plugin_owned_sections(unknown_sections: dict) -> dict:
        """从未知 section 中剔除属于已安装插件的 section。

        Args:
            unknown_sections: section 名到命中行数的映射。

        Returns:
            去除插件自有 section 后仍然无主的 section 计数。
        """
        if not unknown_sections:
            return {}
        try:
            from src.apps.plugin.models import Plugin

            plugin_names = set(
                Plugin.objects.filter(name__in=tuple(unknown_sections)).values_list("name", flat=True)
            )
        except Exception:
            # 宿主插件框架不可用时按原样返回，保持告警可见性。
            return dict(unknown_sections)
        return {
            section_name: count
            for section_name, count in unknown_sections.items()
            if section_name not in plugin_names
        }

    @classmethod
    def save_config(cls, config_entity) -> object:
        """原子持久化 ``config_entity`` 中的全部 ``ConfigItem`` 值。

        Args:
            config_entity: 待保存的源 ``Config`` 实例。

        Returns:
            保存后重新加载的 ``config_entity``。
        """
        from src.apps.setting.entity.Config import ConfigItem, _BaseConfigGroup
        with transaction.atomic():
            for section_name in dir(config_entity):
                if section_name.startswith("_"):
                    continue
                section = getattr(config_entity, section_name)
                if not isinstance(section, _BaseConfigGroup):
                    continue
                for attr_name in dir(section):
                    if attr_name.startswith("_"):
                        continue
                    config_item = getattr(section, attr_name)
                    if not isinstance(config_item, ConfigItem):
                        continue
                    key = f"{section_name}.{attr_name}"
                    if config_item.data_type == list:
                        deduped = []
                        for item in config_item.value:
                            if item not in deduped:
                                deduped.append(item)
                        config_item.value = deduped
                    value_str = str(config_item.value)

                    settings_row, created = cls.objects.get_or_create(
                        key=key,
                        defaults={
                            'value': value_str,
                            'verify': config_item.verify or "",
                            'use_verify': config_item.use_verify,
                            'lastModifiedTime': timezone.now(),
                        }
                    )
                    metadata_changed = (
                        settings_row.verify != (config_item.verify or "")
                        or settings_row.use_verify != bool(config_item.use_verify)
                    )
                    if not created and (settings_row.value != value_str or metadata_changed):
                        settings_row.value = value_str
                        settings_row.verify = config_item.verify or ""
                        settings_row.use_verify = config_item.use_verify
                        settings_row.lastModifiedTime = timezone.now()
                        settings_row.save()

        Log.success("配置已写入至数据库")
        return cls.load_config(config_entity)

    @classmethod
    def update_database_schema(cls):
        """确保 ``Config`` 中声明的每个配置项都以最新元数据存在于数据库。"""
        from src.apps.setting.entity.Config import ConfigItem, _BaseConfigGroup, Config
        config = Config()
        for section_name in dir(config):
            if section_name.startswith("_"):
                continue
            section = getattr(config, section_name)
            if not isinstance(section, _BaseConfigGroup):
                continue
            for attr_name in dir(section):
                if attr_name.startswith("_"):
                    continue
                config_item = getattr(section, attr_name)
                if not isinstance(config_item, ConfigItem):
                    continue
                key = f"{section_name}.{attr_name}"
                row = cls.objects.filter(key=key).first()
                if row is None:
                    cls.objects.create(
                        key=key,
                        value=str(config_item.default_value),
                        verify=config_item.verify or "",
                        use_verify=config_item.use_verify,
                        lastModifiedTime=timezone.now(),
                    )
                    Log.info(f"Created config key: {key}")
                    continue

                verify_value = config_item.verify or ""
                if row.verify != verify_value or row.use_verify != bool(config_item.use_verify):
                    row.verify = verify_value
                    row.use_verify = config_item.use_verify
                    row.save()
                    Log.info(f"Updated config schema metadata: {key}")
