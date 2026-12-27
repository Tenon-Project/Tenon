"""宿主受守护存储原语的持久化配额与审计。

在注册模型迁移、显式受守护存储能力与生产桶身份/策略获批前仅供评审。
"""

from django.db import connection, models, transaction
from django.utils import timezone
from .guarded_object_storage import GuardedStorageConflict, GuardedStorageUnavailable


class GuardedStorageOwnerQuota(models.Model):
    """受守护存储按 owner 维度的持久化配额计数。"""

    owner = models.CharField(primary_key=True, max_length=100)
    used_bytes = models.BigIntegerField(default=0)
    key_count = models.BigIntegerField(default=0)

    class Meta:
        app_label = "plugin"
        db_table = "plugin_guarded_storage_owner_quota"


class GuardedStorageReservation(models.Model):
    """单个对象的受守护存储准入预留记录。"""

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
    """受守护存储操作的持久化审计记录。"""

    owner = models.ForeignKey(GuardedStorageOwnerQuota, on_delete=models.PROTECT)
    reservation = models.ForeignKey(GuardedStorageReservation, on_delete=models.PROTECT)
    operation = models.CharField(max_length=20)
    status = models.CharField(max_length=30)
    observed_at = models.DateTimeField(default=timezone.now)

    class Meta:
        app_label = "plugin"
        db_table = "plugin_guarded_storage_audit"


class DurableGuardedAdmission:
    """基于数据库事务的受守护存储准入控制器：配额、预留与审计。"""

    def __init__(self, *, owner, max_bytes, max_keys):
        """校验并保存 owner、字节配额与键配额。

        Args:
            owner: 配额归属的插件 owner 标识。
            max_bytes: 允许占用的最大字节数，必须为正整数。
            max_keys: 允许预留的最大对象键数，必须为正整数。

        Raises:
            GuardedStorageUnavailable: 配额未配置或非法。
        """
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
        """校验 owner 与对象键归属一致，且处于可持久化的顶层事务。

        Args:
            owner: 本次操作的 owner 标识。
            key: 待校验的对象键。

        Raises:
            GuardedStorageConflict: owner 不匹配或键不在受守护命名空间。
            GuardedStorageUnavailable: 处于嵌套事务或非自动提交模式。
        """
        if owner != self.owner or not key.startswith(f"plugin/{owner}/guarded/"):
            raise GuardedStorageConflict("guarded admission owner mismatch")
        if connection.in_atomic_block or not connection.get_autocommit():
            raise GuardedStorageUnavailable(
                "guarded admission requires durable top-level transaction"
            )

    def _locked_quota(self, owner):
        """获取（必要时创建）owner 配额行并加行锁返回。"""
        GuardedStorageOwnerQuota.objects.get_or_create(owner=owner)
        return GuardedStorageOwnerQuota.objects.select_for_update().get(owner=owner)

    @staticmethod
    def _validate(row, digest, size):
        """校验预留记录的摘要与大小未变（不可变身份约束）。

        Args:
            row: 既有预留记录。
            digest: 本次观测到的内容摘要。
            size: 本次观测到的字节大小。

        Raises:
            GuardedStorageConflict: 摘要或大小与预留记录不一致。
        """
        if row.digest != digest or row.size != size:
            raise GuardedStorageConflict("immutable reservation identity mismatch")

    def admit(self, owner, key, digest, size, operation):
        """登记一次准入：新建预留、推进墓碑状态或校验既有预留。

        Args:
            owner: 配额归属的插件 owner 标识。
            key: 待准入的对象键。
            digest: 对象内容的 SHA-256 摘要。
            size: 对象字节大小。
            operation: 操作类型，仅允许 ``write`` 或 ``tombstone``。

        Raises:
            GuardedStorageConflict: 操作非法、身份不匹配或墓碑清理未完成。
            GuardedStorageUnavailable: 键配额或字节配额耗尽。
        """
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
            # 对尚未准入的对象打墓碑，即使载荷永远不会写入也会永久占用键。
            # 在观测到存储证明前按潜在字节计费；配额耗尽时，仅当没有写方
            # 预留过该键才允许墓碑专用预留，且在敲定前不得开始写入。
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
        """登记一次存储观测结果：结算计费、推进状态并落审计。

        Args:
            owner: 配额归属的插件 owner 标识。
            key: 被观测的对象键。
            digest: 观测到的内容摘要。
            size: 观测到的字节大小。
            operation: 操作类型（read/write/tombstone）。
            status: 观测状态（如 committed/exists_same/verified/tombstoned）。

        Raises:
            GuardedStorageConflict: 无准入记录、身份不匹配、墓碑后迟到回执或非法观测组合。
        """
        self._scope(owner, key)
        if operation == "read":
            # 读方必须已持有精确的持久化预留；不产生无界的逐次刷新审计行。
            # 读证明在原语内部校验。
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
            # 每种操作/状态只审计一次持久化变更，重放不重复落审计。
            if not GuardedStorageAudit.objects.filter(
                reservation=row, operation=operation, status=status
            ).exists():
                GuardedStorageAudit.objects.create(
                    owner=quota, reservation=row, operation=operation, status=status
                )
