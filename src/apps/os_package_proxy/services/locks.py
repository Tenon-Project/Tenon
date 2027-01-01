"""按拥有者保护缓存；用户解锁不能删除其他用户、插件或冻结代次的锁。"""
from django.db import transaction
from src.apps.os_package_proxy.models import OsArtifact,OsArtifactLock

@transaction.atomic
def manual(artifact_id, actor: str, locked: bool) -> bool:
    artifact=OsArtifact.objects.select_for_update().get(pk=artifact_id)
    if artifact.status=="deleting":raise ValueError("制品正在清理")
    scope={"artifact":artifact,"owner_kind":"admin","owner_id":actor}
    if locked:
        return OsArtifactLock.objects.get_or_create(**scope)[1]
    count,_=OsArtifactLock.objects.filter(**scope).delete()
    return bool(count)
