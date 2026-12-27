"""单个宿主设置的校验和原子更新。"""
from __future__ import annotations

from django.apps import apps
from django.db import transaction

from src.apps.setting.entity.Config import Config
from src.apps.setting.models import Settings
from src.apps.setting.util.Config import dictToConfig, loadConfig
from src.apps.user_manager.models import User


def update_setting_value(user: User, path: str, value: str) -> None:
    """复用字段规则，只提交目标键，失败时保留现有内存配置。

    Args:
        user: 执行更新的用户。
        path: 点分 ``section.field`` 配置路径。
        value: 待校验并持久化的原始字符串值。

    Raises:
        ValueError: 字段只读、长度超过 4096 或校验失败时抛出。
    """
    item = Config().get_item(path)
    if item.ui.readonly or len(value) > 4096:
        raise ValueError("配置值无效或字段不可修改")
    section, name = path.split(".")
    validated, errors = dictToConfig({section: {name: value}}, strict=True)
    if errors:
        raise ValueError("配置值不符合字段规则")
    target = validated.get_item(path)
    converted = target.unwrap()

    def refresh() -> None:
        """数据库提交后加载最新设置。"""
        apps.get_app_config("setting").update_config(loadConfig())

    with transaction.atomic():
        Settings.objects.update_or_create(key=path, defaults={"value": str(converted), "verify": target.verify or "", "use_verify": target.use_verify, "lastModifiedUser": user})
        transaction.on_commit(refresh)
