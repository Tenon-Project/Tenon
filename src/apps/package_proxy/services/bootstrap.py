"""pip 中央代理公共组初始化：安装向导/升级同步调用的幂等引导。

按任务单 T02：无配置时显式显示未配置，安装向导提供公共组初始化，
不导入主机私有凭证。重复执行幂等；默认组唯一性由数据库约束保护。
"""

from __future__ import annotations

import logging

from django.db import transaction

from src.apps.package_proxy.models import Mirror, SourceGroup

logger = logging.getLogger(__name__)

PUBLIC_GROUP_ID = "public"
PUBLIC_MIRROR_INDEX = "https://pypi.org/simple"


@transaction.atomic
def bootstrap_public_group() -> SourceGroup:
    """幂等创建公共源组及其 PyPI 官方镜像。

    并发语义：同 ``group_id`` 并发初始化经 ``get_or_create`` 内部捕获
    唯一约束冲突后重查，静默收敛为一次创建；只有当库中已存在*另一个*
    不同 group_id 的默认组时（重查按 group_id 找不到），唯一约束错误
    才会向上抛出，由调用方显式处理。

    已存在的组只补齐缺失的官方镜像，不改现有配置、不覆盖凭证。

    Returns:
        公共源组实体。
    """
    group, created = SourceGroup.objects.get_or_create(
        group_id=PUBLIC_GROUP_ID,
        defaults={
            "name": "公共源",
            "description": "PyPI 官方公共镜像源组",
            "is_default": True,
            "index_hosts": ["https://pypi.org"],
            "file_hosts": ["https://files.pythonhosted.org"],
        },
    )
    if created:
        logger.info("pip 公共源组已初始化: %s", PUBLIC_GROUP_ID)
    Mirror.objects.get_or_create(
        group=group,
        index_url=PUBLIC_MIRROR_INDEX,
        defaults={"enabled": True},
    )
    return group
