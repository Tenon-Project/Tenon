"""Durable quota and audit for the host guarded object primitive.

Review-only until registered model migrations, explicit guarded-storage
capabilities and a production bucket identity/policy are approved.
"""

from django.db import connection, models, transaction
from django.utils import timezone
from .guarded_object_storage import GuardedStorageConflict, GuardedStorageUnavailable


class GuardedStorageOwnerQuota(models.Model):
    owner = models.CharField(primary_key=True, max_length=100)
    used_bytes = models.BigIntegerField(default=0)
    key_count = models.BigIntegerField(default=0)

    class Meta:
        app_label = "plugin"
        db_table = "plugin_guarded_storage_owner_quota"


class GuardedStorageReservation(models.Model):
    owner = models.ForeignKey(GuardedStorageOwnerQuota, on_delete=models.PROTECT)
    key = models.CharField(max_length=620)
    digest = models.CharField(max_length=64)
    size = models.BigIntegerField()
    state = models.CharField(
        max_length=20, default="reserved"
    )  # reserved,committed,tombstoned
    charged = models.BooleanField(default=True)
    created_at = models.DateTimeField(default=timezone.now)
    updated_at = models.DateTimeField(default=timezone.now)

    class Meta:
        app_label = "plugin"
        db_table = "plugin_guarded_storage_reservation"
        constraints = [
            models.UniqueConstraint(
                fields=("owner", "key"), name="guarded_storage_owner_key_unique"
            )
        ]


class GuardedStorageAudit(models.Model):
    owner = models.ForeignKey(GuardedStorageOwnerQuota, on_delete=models.PROTECT)
    reservation = models.ForeignKey(GuardedStorageReservation, on_delete=models.PROTECT)
    operation = models.CharField(max_length=20)
    status = models.CharField(max_length=30)
    observed_at = models.DateTimeField(default=timezone.now)

    class Meta:
        app_label = "plugin"
        db_table = "plugin_guarded_storage_audit"


class DurableGuardedAdmission:
    def __init__(self, *, owner, max_bytes, max_keys):
        self.owner = owner
        if (
            type(max_bytes) is not int
            or max_bytes <= 0
            or type(max_keys) is not int
            or max_keys <= 0
        ):
            raise GuardedStorageUnavailable("guarded owner quota not configured")
        self.max_bytes = max_bytes
        self.max_keys = max_keys

    def _scope(self, owner, key):
        if owner != self.owner or not key.startswith(f"plugin/{owner}/guarded/"):
            raise GuardedStorageConflict("guarded admission owner mismatch")
        if connection.in_atomic_block or not connection.get_autocommit():
            raise GuardedStorageUnavailable(
                "guarded admission requires durable top-level transaction"
            )

    def _locked_quota(self, owner):
        GuardedStorageOwnerQuota.objects.get_or_create(owner=owner)
        return GuardedStorageOwnerQuota.objects.select_for_update().get(owner=owner)

    @staticmethod
    def _validate(row, digest, size):
        if row.digest != digest or row.size != size:
            raise GuardedStorageConflict("immutable reservation identity mismatch")

    def admit(self, owner, key, digest, size, operation):
        self._scope(owner, key)
        if operation not in ("write", "tombstone"):
            raise GuardedStorageConflict("invalid guarded admission operation")
        with transaction.atomic(durable=True):
            quota = self._locked_quota(owner)
            row = GuardedStorageReservation.objects.filter(owner=quota, key=key).first()
            if row is not None:
                self._validate(row, digest, size)
                if operation == "write" and row.state in (
                    "tombstone_pending",
                    "tombstoned",
                ):
                    raise GuardedStorageConflict("immutable key cleanup pending")
                if operation == "tombstone" and row.state != "tombstoned":
                    row.state = "tombstone_pending"
                    row.updated_at = timezone.now()
                    row.save(update_fields=("state", "updated_at"))
                return
            # Tombstoning a not-yet-admitted object reserves a permanent key
            # even if no payload can ever be written. Charge potential bytes
            # until the storage proof is observed; on quota exhaustion a
            # tombstone-only reservation is allowed only if no writer reserved
            # this exact key, and no write can start until it is finalized.
            if quota.key_count >= self.max_keys:
                raise GuardedStorageUnavailable("guarded permanent key quota exceeded")
            charged = operation == "write"
            if charged and quota.used_bytes + size > self.max_bytes:
                raise GuardedStorageUnavailable("guarded byte quota exceeded")
            GuardedStorageReservation.objects.create(
                owner=quota,
                key=key,
                digest=digest,
                size=size,
                state="reserved" if charged else "tombstone_pending",
                charged=charged,
            )
            quota.key_count += 1
            if charged:
                quota.used_bytes += size
            quota.save(update_fields=("used_bytes", "key_count"))

    def observed(self, owner, key, digest, size, operation, status):
        self._scope(owner, key)
        if operation == "read":
            # Reader must already have exact durable reservation; no unbounded
            # per-refresh audit row. Read proof checked inside primitive.
            row = GuardedStorageReservation.objects.filter(
                owner_id=owner, key=key
            ).first()
            if row is None:
                raise GuardedStorageConflict("immutable read without admission")
            self._validate(row, digest, size)
            if row.state in ("tombstone_pending", "tombstoned"):
                raise GuardedStorageConflict("immutable read after purge")
            return
        with transaction.atomic(durable=True):
            quota = self._locked_quota(owner)
            row = GuardedStorageReservation.objects.filter(owner=quota, key=key).first()
            if row is None:
                raise GuardedStorageConflict(
                    "immutable storage operation without admission"
                )
            self._validate(row, digest, size)
            if (
                status == "tombstoned"
                or operation == "tombstone"
                and status == "verified"
            ):
                if row.charged:
                    if quota.used_bytes < size:
                        raise GuardedStorageConflict(
                            "guarded quota accounting corrupted"
                        )
                    quota.used_bytes -= size
                    quota.save(update_fields=("used_bytes",))
                row.charged = False
                row.state = "tombstoned"
            elif operation == "write" and status in ("committed", "exists_same"):
                if row.state in ("tombstone_pending", "tombstoned"):
                    raise GuardedStorageConflict("late immutable receipt after purge")
                row.state = "committed"
            else:
                raise GuardedStorageConflict("invalid guarded observation")
            row.updated_at = timezone.now()
            row.save(update_fields=("charged", "state", "updated_at"))
            # Audit one durable change per operation/state, not every replay.
            if not GuardedStorageAudit.objects.filter(
                reservation=row, operation=operation, status=status
            ).exists():
                GuardedStorageAudit.objects.create(
                    owner=quota, reservation=row, operation=operation, status=status
                )
