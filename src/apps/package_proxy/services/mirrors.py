"""镜像写入服务：乐观版本控制下保存镜像并加密落库凭证。"""

from django.db import transaction
from django.db.models import F

from ..models import Mirror, SourceGroup
from ..utils.crypto import encrypt_mirror_credentials
from src.apps.core.outbound.credentials import encrypt_pair
from src.apps.core.outbound.proxy import proxy_endpoint
from .outbound import PROXY_SECRET_DOMAIN


class StaleRevision(Exception):
    """配置版本过期：乐观并发比对失败。"""

    pass


def save_mirror(group_id, index_url, credentials, *, revision=None, enabled=True,
                proxy_url: str | None=None, proxy_credentials: tuple[str,str] | None=None):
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
    if proxy_url:
        proxy_endpoint(proxy_url)
    encrypted = encrypt_mirror_credentials(*credentials) if credentials is not None else None
    encrypted_proxy = encrypt_pair(PROXY_SECRET_DOMAIN, proxy_credentials) if proxy_credentials is not None else None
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
        if encrypted is not None:
            mirror.encrypted_credentials = encrypted
            mirror.has_credentials = bool(encrypted)
        if proxy_url is not None and mirror.proxy_url != proxy_url:
            mirror.proxy_url = proxy_url
            mirror.encrypted_proxy_credentials = ""
            mirror.has_proxy_credentials = False
        if encrypted_proxy is not None:
            if encrypted_proxy and not mirror.proxy_url:
                raise ValueError("请先配置代理端点")
            mirror.encrypted_proxy_credentials = encrypted_proxy
            mirror.has_proxy_credentials = bool(encrypted_proxy)
        mirror.health_status = "unknown"
        mirror.health_checked_at = mirror.retry_at = mirror.download_bps = mirror.latency_ms = None
        mirror.health_note = ""
        mirror.save()
        return mirror
