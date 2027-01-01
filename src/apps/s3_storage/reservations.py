from concurrent.futures import Future
from contextlib import contextmanager
from threading import Lock
from datetime import timedelta
from hashlib import sha256

from django.db import transaction
from django.db.models import Sum
from django.utils import timezone

from .models import StorageQuotaScope, StorageUploadReservation


_scans = {}
_scan_lock = Lock()


def measure_once(identity, measure):
    with _scan_lock:
        pending = _scans.get(identity)
        leader = pending is None
        if leader:
            pending = _scans[identity] = Future()
    if not leader:
        return pending.result(timeout=25)
    try:
        result = (timezone.now(), measure())
    except BaseException as exc:
        pending.set_exception(exc)
        raise
    else:
        pending.set_result(result)
        return result
    finally:
        with _scan_lock:
            del _scans[identity]


class AdmissionDenied(PermissionError):
    pass


def scope_id(bucket: str, namespace: str) -> str:
    return sha256(f"{bucket}\0{namespace}".encode()).hexdigest()


def outstanding(scope: str, observed_at) -> int:
    return StorageUploadReservation.objects.filter(
        scope_id=scope, expires_at__gt=observed_at,
    ).aggregate(total=Sum("size"))["total"] or 0


@transaction.atomic
def reserve_uploads(*, scope: str, entries: tuple[tuple[str, int], ...], observed_at,
                    used: int, limit: int, lifetime: int):
    if not entries or len(entries) > 128 or used < 0 or lifetime <= 0:
        raise ValueError("无效的上传预留")
    requested = {sha256(key.encode()).hexdigest(): size for key, size in entries if key and type(size) is int and size > 0}
    if len(requested) != len(entries):
        raise ValueError("上传预留对象重复或大小无效")
    owner, _ = StorageQuotaScope.objects.select_for_update().get_or_create(scope=scope)
    if owner.swept_through and owner.swept_through > observed_at:
        raise AdmissionDenied("存储用量已过期，请重试")
    rows = StorageUploadReservation.objects.filter(scope=owner)
    if rows.filter(expires_at__lte=observed_at).delete()[0]:
        owner.swept_through = observed_at
        owner.save(update_fields=["swept_through"])
    previous = {item.binding: item for item in rows.filter(binding__in=requested)}
    additional = sum(max(0, size - (previous[k].size if k in previous else 0)) for k, size in requested.items())
    if used + outstanding(scope, observed_at) + additional > limit:
        raise AdmissionDenied("插件存储配额不足")
    deadline = timezone.now() + timedelta(seconds=60)
    expiry = deadline + timedelta(seconds=lifetime)
    create = []
    for key, size in requested.items():
        if key in previous:
            item = previous[key]
            item.size = max(item.size, size)
            item.expires_at = max(item.expires_at, expiry)
        else:
            create.append(StorageUploadReservation(scope=owner, binding=key, size=size, expires_at=expiry))
    rows.bulk_create(create)
    rows.bulk_update(list(previous.values()), ["size", "expires_at"])
    return deadline

@contextmanager
def admit_synchronous_write(*, scope: str, binding: str, observed_at,
                            used: int, previous_size: int, size: int, limit: int):
    """Serialize finite-quota writes against upload grants and fence stale scans."""
    if not binding or min(used, previous_size, size) < 0 or previous_size > used:
        raise AdmissionDenied("插件存储用量不可用")
    error = None
    with transaction.atomic():
        owner, _ = StorageQuotaScope.objects.select_for_update().get_or_create(scope=scope)
        if owner.swept_through and owner.swept_through > observed_at:
            raise AdmissionDenied("存储用量已过期，请重试")
        active = StorageUploadReservation.objects.filter(scope=owner, expires_at__gt=observed_at)
        total_reserved = active.aggregate(total=Sum("size"))["total"] or 0
        target_binding = sha256(binding.encode()).hexdigest()
        target_reserved = active.filter(binding=target_binding).values_list("size", flat=True).first() or 0
        # A live upload URL could overwrite the target during this scan. Do not
        # credit the observed size in that case; reserve the larger possible write.
        credited_size = previous_size if not target_reserved else 0
        if used - credited_size + total_reserved - target_reserved + max(size, target_reserved) > limit:
            raise AdmissionDenied("插件存储配额不足")
        try:
            # Keep the reservation/fence transaction recoverable if the storage
            # fallback raises a database error after changing the physical object.
            with transaction.atomic():
                yield
        except BaseException as exc:
            error = exc
            # An object store timeout is not proof that a write did not happen.
            # Keep the declared size reserved for the maximum signed URL lifetime.
            lease, _ = StorageUploadReservation.objects.get_or_create(
                scope=owner, binding=target_binding,
                defaults={"size": size, "expires_at": timezone.now() + timedelta(days=7)},
            )
            lease.size = max(size, lease.size)
            lease.expires_at = max(lease.expires_at, timezone.now() + timedelta(days=7))
            lease.save(update_fields=["size", "expires_at"])
        finally:
            owner.swept_through = timezone.now()
            owner.save(update_fields=["swept_through"])
    if error is not None:
        raise error
