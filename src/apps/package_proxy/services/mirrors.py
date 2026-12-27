"""镜像写入服务：乐观版本控制下保存镜像并加密落库凭证。"""

from django.db import transaction
from django.db.models import F

from ..models import Mirror, SourceGroup
from ..utils.crypto import encrypt_mirror_credentials


class StaleRevision(Exception):
    """配置版本过期：乐观并发比对失败。"""

    pass


def save_mirror(group_id, index_url, credentials, *, revision=None, enabled=True):
    """保存镜像并写入加密凭证（按组配置版本做乐观并发控制）。

    revision 为空时新建镜像；非空时要求组版本匹配，并复位健康
    事实等待重新检测。凭证只存密文，任何返回值不含明文。

    Args:
        group_id: 所属源组标识。
        index_url: 镜像索引地址。
        credentials: （用户名, 密码/token）凭证元组。
        revision: 期望的组配置版本（乐观锁）。
        enabled: 是否启用该镜像。

    Returns:
        保存后的镜像对象。

    Raises:
        StaleRevision: 组配置版本已过期（并发写入冲突）。
    """
    encrypted = encrypt_mirror_credentials(*credentials)
    with transaction.atomic():
        group = SourceGroup.objects.select_for_update().get(group_id=group_id)
        query = SourceGroup.objects.filter(pk=group.pk)
        if revision is not None:
            query = query.filter(policy_revision=revision)
        if not query.update(policy_revision=F("policy_revision") + 1):
            raise StaleRevision
        if revision is None:
            mirror = Mirror(group=group, index_url=index_url, enabled=enabled)
        else:
            mirror = Mirror.objects.select_for_update().get(group=group, index_url=index_url)
        mirror.encrypted_credentials = encrypted
        mirror.has_credentials = bool(encrypted)
        mirror.health_status = "unknown"
        mirror.health_checked_at = mirror.retry_at = mirror.download_bps = mirror.latency_ms = None
        mirror.health_note = ""
        mirror.save()
        return mirror
