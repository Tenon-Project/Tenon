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

    组不存在时以默认组身份创建（全局唯一默认组由
    ``uniq_pip_source_group_single_default`` 约束保护）；已存在时
    只补齐缺失的官方镜像，不改动现有配置、不覆盖凭证。

    Returns:
        公共源组实体。

    Raises:
        IntegrityError: 并发初始化撞默认组唯一约束时向上抛出，
        由调用方（重试一次）收敛——不静默吞掉并发冲突。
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
