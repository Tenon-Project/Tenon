from django.db import transaction
from django.db.models import F

from ..models import Mirror, SourceGroup
from ..utils.crypto import encrypt_mirror_credentials


class StaleRevision(Exception):
    pass


def save_mirror(group_id, index_url, credentials, *, revision=None, enabled=True):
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
