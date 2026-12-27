"""Runtime 控制面数据模型：Host、Pool、Placement、Lease 及注册/恢复/证书相关表。"""

from __future__ import annotations

import uuid

from django.core.exceptions import ValidationError
from django.core.validators import MinValueValidator, RegexValidator
from django.db import models
from django.db.models import F, Q

from .contracts import (
    ContractValidationError,
    parse_runtime_host_capability,
)


SHA256_DIGEST_PATTERN = r"^sha256:[0-9a-f]{64}$"
SHA256_HEX_PATTERN = r"^[0-9a-f]{64}$"
RUNTIME_OWNER_PLUGIN_ID_PATTERN = r"^[a-z0-9][a-z0-9._-]{0,99}$"
SUPPORTED_ARCHITECTURES = {"x86_64", "amd64", "arm64", "aarch64", "loongarch64", "loong64"}
digest_validator = RegexValidator(SHA256_DIGEST_PATTERN, "必须是固定 sha256 digest")
sha256_hex_validator = RegexValidator(SHA256_HEX_PATTERN, "必须是 64 位小写 SHA-256")
runtime_owner_plugin_id_validator = RegexValidator(
    RUNTIME_OWNER_PLUGIN_ID_PATTERN,
    "必须是规范的插件 ID",
)


class RuntimePoolTargetKind(models.TextChoices):
    """资源池目标类型枚举：决定 Pool 如何选取宿主。"""

    PANEL_LOCAL = "panel_local", "Panel 本机"
    DEDICATED_HOSTS = "dedicated_hosts", "专用主机"
    NODE_GROUP = "node_group", "节点组"
    FIXED_NODE = "fixed_node", "固定节点"


class RuntimeSecurityMode(models.TextChoices):
    """运行时安全模式枚举：受信单租户与恶意多租户。"""

    TRUSTED_SINGLE_TENANT = "trusted_single_tenant", "受信单租户"
    HOSTILE_MULTI_TENANT = "hostile_multi_tenant", "恶意多租户"


class RuntimeStorageMode(models.TextChoices):
    """运行时存储模式枚举：节点本地与共享存储。"""

    NODE_LOCAL = "node_local", "节点本地"
    SHARED = "shared", "共享存储"


class RuntimePoolHealth(models.TextChoices):
    """资源池健康状态枚举。"""

    HEALTHY = "healthy", "健康"
    DEGRADED = "degraded", "降级"
    UNAVAILABLE = "unavailable", "不可用"


class RuntimeHostKind(models.TextChoices):
    """宿主类型枚举：Panel 本机、专用主机与受管节点。"""

    PANEL_LOCAL = "panel_local", "Panel 本机"
    DEDICATED = "dedicated", "专用主机"
    NODE = "node", "受管节点"


class RuntimeHostStatus(models.TextChoices):
    """宿主生命周期状态枚举：从待注册到撤销。"""

    PENDING_ENROLLMENT = "pending_enrollment", "待注册"
    VERIFYING = "verifying", "验证中"
    READY = "ready", "就绪"
    DRAINING = "draining", "排空中"
    OFFLINE = "offline", "离线"
    QUARANTINED = "quarantined", "隔离"
    REVOKED = "revoked", "已撤销"


class RuntimeLeaseState(models.TextChoices):
    """租约状态枚举：从获取中到过期/失败。"""

    ACQUIRING = "acquiring", "获取中"
    ACTIVE = "active", "活动"
    REVOKING = "revoking", "撤销中"
    RELEASED = "released", "已释放"
    EXPIRED = "expired", "已过期"
    FAILED = "failed", "失败"


ACTIVE_LEASE_STATES = (
    RuntimeLeaseState.ACQUIRING,
    RuntimeLeaseState.ACTIVE,
    RuntimeLeaseState.REVOKING,
)


def _validate_reference(value: str, *, field: str, schemes: tuple[str, ...]) -> None:
    """校验宿主托管的 opaque reference 字符串（scheme 白名单 + 无路径穿越 + 无非法字符）。

    Args:
        value: 待校验的 reference 字符串；为空时直接放行。
        field: 报错时使用的字段名。
        schemes: 允许的 scheme 元组。

    Raises:
        ValidationError: 值非字符串、含首尾空白、缺 scheme 分隔符、scheme 不在白名单、
            路径片段含空串或 ``.``/``..``、或包含 ``?``/``#``/回车/换行/空格时。
    """
    if not value:
        return
    if not isinstance(value, str) or value != value.strip() or "://" not in value:
        raise ValidationError({field: "必须是宿主管理的 opaque reference"})
    scheme, remainder = value.split("://", 1)
    if scheme not in schemes or not remainder or "//" in remainder:
        raise ValidationError({field: "reference scheme 非法"})
    if any(segment in {"", ".", ".."} for segment in remainder.split("/")):
        raise ValidationError({field: "reference 包含非法路径片段"})
    if any(char in value for char in ("?", "#", "\r", "\n", " ")):
        raise ValidationError({field: "reference 包含非法字符"})


def _validate_string_list(value: object, *, field: str, allowed: set[str] | None = None) -> None:
    """校验非空字符串数组字段：类型、去重与可选白名单。

    Args:
        value: 待校验的值，必须是字符串列表。
        field: 报错时使用的字段名。
        allowed: 可选的允许值集合；提供时列表元素必须全部在其中。

    Raises:
        ValidationError: 值不是字符串列表、元素为空串、含重复值或不在白名单内时。
    """
    if not isinstance(value, list) or any(not isinstance(item, str) or not item for item in value):
        raise ValidationError({field: "必须是非空字符串数组"})
    if len(set(value)) != len(value):
        raise ValidationError({field: "不能包含重复值"})
    if allowed is not None and any(item not in allowed for item in value):
        raise ValidationError({field: "包含不支持的值"})


class RuntimePool(models.Model):
    """资源池：定义一批宿主的目标类型、容量、安全模式与调度策略。"""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField(max_length=100, unique=True)
    enabled = models.BooleanField(default=True, db_index=True)
    priority = models.IntegerField(default=100, db_index=True)
    target_kind = models.CharField(max_length=24, choices=RuntimePoolTargetKind.choices)
    node_group = models.ForeignKey(
        "manager.Node_Group",
        null=True,
        blank=True,
        on_delete=models.PROTECT,
        related_name="runtime_pools",
    )
    fixed_node = models.ForeignKey(
        "node_manager.Node",
        null=True,
        blank=True,
        on_delete=models.PROTECT,
        related_name="fixed_runtime_pools",
    )
    architectures = models.JSONField(default=list, blank=True)
    label_selector = models.JSONField(default=dict, blank=True)
    security_mode = models.CharField(max_length=32, choices=RuntimeSecurityMode.choices)
    security_profile_version = models.PositiveBigIntegerField(default=1)
    storage_mode = models.CharField(max_length=16, choices=RuntimeStorageMode.choices)
    allowed_image_digests = models.JSONField(default=list, blank=True)
    pre_pull_images = models.BooleanField(default=True)
    cpu_capacity_millicores = models.PositiveBigIntegerField(default=0)
    memory_capacity_bytes = models.PositiveBigIntegerField(default=0)
    disk_capacity_bytes = models.PositiveBigIntegerField(default=0)
    max_running = models.PositiveIntegerField(default=0)
    max_starting = models.PositiveIntegerField(default=0)
    network_policy = models.JSONField(default=dict, blank=True)
    health = models.CharField(max_length=16, choices=RuntimePoolHealth.choices, default=RuntimePoolHealth.HEALTHY, db_index=True)
    draining = models.BooleanField(default=False, db_index=True)
    drain_reason = models.CharField(max_length=255, blank=True, default="")
    fallback_pool = models.ForeignKey(
        "self",
        null=True,
        blank=True,
        on_delete=models.PROTECT,
        related_name="fallback_sources",
    )
    allow_fallback = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        app_label = "runtime"
        db_table = "runtime_pool"
        constraints = [
            models.CheckConstraint(
                name="resource_pool_target_ref_ck",
                condition=(
                    Q(target_kind=RuntimePoolTargetKind.NODE_GROUP, node_group__isnull=False, fixed_node__isnull=True)
                    | Q(target_kind=RuntimePoolTargetKind.FIXED_NODE, node_group__isnull=True, fixed_node__isnull=False)
                    | Q(target_kind__in=(RuntimePoolTargetKind.PANEL_LOCAL, RuntimePoolTargetKind.DEDICATED_HOSTS), node_group__isnull=True, fixed_node__isnull=True)
                ),
            ),
            models.CheckConstraint(
                name="resource_pool_security_version_ck",
                condition=Q(security_profile_version__gte=1),
            ),
        ]
        indexes = [
            models.Index(fields=["enabled", "health", "draining", "priority"], name="runtime_pool_sched_idx"),
        ]

    def clean(self) -> None:
        """校验资源池字段一致性：目标类型、架构白名单、镜像摘要、selector 与回退配置。

        Raises:
            ValidationError: target_kind 与 node_group/fixed_node 绑定不匹配、架构不在支持集合、
                镜像摘要非固定 digest、label_selector/network_policy 非 object、selector
                key/value 超长、fallback 开关与 fallback_pool 不一致或回退到自身时。
        """
        super().clean()
        if self.target_kind == RuntimePoolTargetKind.NODE_GROUP:
            if self.node_group_id is None or self.fixed_node_id is not None:
                raise ValidationError({"node_group": "node_group target 必须且只能指定 node_group"})
        elif self.target_kind == RuntimePoolTargetKind.FIXED_NODE:
            if self.fixed_node_id is None or self.node_group_id is not None:
                raise ValidationError({"fixed_node": "fixed_node target 必须且只能指定 fixed_node"})
        elif self.node_group_id is not None or self.fixed_node_id is not None:
            raise ValidationError({"node_group": "非节点 target 禁止指定 node_group/fixed_node"})
        _validate_string_list(self.architectures, field="architectures", allowed=SUPPORTED_ARCHITECTURES)
        _validate_string_list(self.allowed_image_digests, field="allowed_image_digests")
        if any(not digest_validator.regex.fullmatch(item) for item in self.allowed_image_digests):
            raise ValidationError({"allowed_image_digests": "必须全部是固定 sha256 digest"})
        if not isinstance(self.label_selector, dict) or not isinstance(self.network_policy, dict):
            raise ValidationError("label_selector/network_policy 必须是 object")
        if any(
            not isinstance(key, str)
            or not isinstance(value, str)
            or not key
            or not value
            or len(key) > 64
            or len(value) > 128
            for key, value in self.label_selector.items()
        ):
            raise ValidationError({"label_selector": "selector key/value 必须是有界字符串"})
        if self.allow_fallback != bool(self.fallback_pool_id):
            raise ValidationError({"fallback_pool": "fallback 开关与 fallback_pool 必须一致"})
        if self.fallback_pool_id and self.fallback_pool_id == self.id:
            raise ValidationError({"fallback_pool": "Pool 不能回退到自身"})


class RuntimeManagedImageAdmission(models.Model):
    """宿主核验的构建产物；授权范围限定在 owner、仓库与架构。"""

    owner_plugin_id = models.CharField(max_length=100, validators=[runtime_owner_plugin_id_validator])
    architecture = models.CharField(max_length=32)
    repository = models.CharField(max_length=255)
    builder_origin = models.CharField(max_length=255)
    image_digest = models.CharField(max_length=71, validators=[digest_validator])
    builder_job_id = models.CharField(max_length=160)
    builder_finished_at = models.DateTimeField()
    recipe_hash = models.CharField(max_length=64, validators=[sha256_hex_validator])
    admitted_at = models.DateTimeField(auto_now_add=True)
    revoked_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        app_label = "runtime"
        db_table = "runtime_managed_image_admission"
        constraints = [
            models.UniqueConstraint(
                fields=["owner_plugin_id", "builder_origin", "repository", "architecture", "image_digest"],
                name="runtime_managed_image_scope_uq",
            ),
        ]
        indexes = [
            models.Index(fields=["owner_plugin_id", "architecture", "image_digest"], name="runtime_managed_image_lookup"),
        ]


class RuntimeHost(models.Model):
    """运行时宿主：Panel 本机、专用主机或受管节点，承载容量、状态与端点信息。"""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    display_name = models.CharField(max_length=100)
    host_kind = models.CharField(max_length=16, choices=RuntimeHostKind.choices)
    node = models.OneToOneField(
        "node_manager.Node",
        null=True,
        blank=True,
        on_delete=models.PROTECT,
        related_name="runtime_host",
    )
    host_instance_id = models.UUIDField(unique=True)
    status = models.CharField(max_length=24, choices=RuntimeHostStatus.choices, default=RuntimeHostStatus.PENDING_ENROLLMENT, db_index=True)
    architecture = models.CharField(max_length=32, db_index=True)
    labels = models.JSONField(default=dict, blank=True)
    capabilities = models.JSONField(default=dict, blank=True)
    storage_modes = models.JSONField(default=list, blank=True)
    agent_version = models.CharField(max_length=64, blank=True, default="")
    agent_digest = models.CharField(max_length=71, blank=True, default="", validators=[digest_validator])
    control_endpoint_ref = models.CharField(max_length=500, blank=True, default="")
    tunnel_endpoint_ref = models.CharField(max_length=500, blank=True, default="")
    client_cert_sha256 = models.CharField(max_length=64, blank=True, default="", validators=[sha256_hex_validator])
    certificate_serial = models.CharField(max_length=128, blank=True, default="")
    capability_verified_at = models.DateTimeField(null=True, blank=True, db_index=True)
    probe_expires_at = models.DateTimeField(null=True, blank=True, db_index=True)
    last_seen_at = models.DateTimeField(null=True, blank=True, db_index=True)
    cpu_capacity_millicores = models.PositiveBigIntegerField(default=0)
    memory_capacity_bytes = models.PositiveBigIntegerField(default=0)
    disk_capacity_bytes = models.PositiveBigIntegerField(default=0)
    allocated_cpu_millicores = models.PositiveBigIntegerField(default=0)
    allocated_memory_bytes = models.PositiveBigIntegerField(default=0)
    allocated_disk_bytes = models.PositiveBigIntegerField(default=0)
    max_running = models.PositiveIntegerField(default=0)
    max_starting = models.PositiveIntegerField(default=0)
    running_count = models.PositiveIntegerField(default=0)
    starting_count = models.PositiveIntegerField(default=0)
    draining = models.BooleanField(default=False, db_index=True)
    drain_reason = models.CharField(max_length=255, blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        app_label = "runtime"
        db_table = "runtime_host"
        constraints = [
            models.CheckConstraint(
                name="resource_host_node_kind_ck",
                condition=(
                    Q(host_kind=RuntimeHostKind.NODE, node__isnull=False)
                    | Q(host_kind__in=(RuntimeHostKind.PANEL_LOCAL, RuntimeHostKind.DEDICATED), node__isnull=True)
                ),
            ),
            models.UniqueConstraint(
                fields=["host_kind"],
                condition=Q(host_kind=RuntimeHostKind.PANEL_LOCAL),
                name="uniq_resource_panel_local_host",
            ),
            models.CheckConstraint(
                name="resource_host_cpu_capacity_ck",
                condition=Q(allocated_cpu_millicores__lte=F("cpu_capacity_millicores")),
            ),
            models.CheckConstraint(
                name="resource_host_memory_capacity_ck",
                condition=Q(allocated_memory_bytes__lte=F("memory_capacity_bytes")),
            ),
            models.CheckConstraint(
                name="resource_host_disk_capacity_ck",
                condition=Q(allocated_disk_bytes__lte=F("disk_capacity_bytes")),
            ),
            models.CheckConstraint(
                name="resource_host_running_capacity_ck",
                condition=Q(running_count__lte=F("max_running")),
            ),
            models.CheckConstraint(
                name="resource_host_starting_capacity_ck",
                condition=Q(starting_count__lte=F("max_starting")),
            ),
        ]
        indexes = [
            models.Index(fields=["status", "draining", "architecture"], name="runtime_host_sched_idx"),
        ]

    def clean(self) -> None:
        """校验宿主字段：host_kind 与 Node 绑定、endpoint reference 合法性、labels、storage_modes 与 capabilities 一致性。

        Raises:
            ValidationError: node host 未绑定 Node、非 node host 绑定了 Node、endpoint
                reference 非法、labels 非 object、storage_modes 非法、或 capabilities
                解析失败及其 host_id/host_instance_id/architecture 与宿主不一致时。
        """
        super().clean()
        if self.host_kind == RuntimeHostKind.NODE and self.node_id is None:
            raise ValidationError({"node": "node host 必须绑定 Node"})
        if self.host_kind != RuntimeHostKind.NODE and self.node_id is not None:
            raise ValidationError({"node": "非 node host 禁止绑定 Node"})
        _validate_reference(self.control_endpoint_ref, field="control_endpoint_ref", schemes=("runtime-control",))
        _validate_reference(self.tunnel_endpoint_ref, field="tunnel_endpoint_ref", schemes=("runtime-tunnel",))
        if not isinstance(self.labels, dict):
            raise ValidationError({"labels": "必须是 object"})
        _validate_string_list(self.storage_modes, field="storage_modes", allowed=set(RuntimeStorageMode.values))
        if self.capabilities:
            try:
                capability = parse_runtime_host_capability(self.capabilities)
            except ContractValidationError as exc:
                raise ValidationError({"capabilities": str(exc)}) from exc
            if str(capability.host_id) != str(self.id):
                raise ValidationError({"capabilities": "host_id 与 Host 不一致"})
            if str(capability.host_instance_id) != str(self.host_instance_id):
                raise ValidationError({"capabilities": "host_instance_id 与 Host 不一致"})
            if capability.architecture != self.architecture:
                raise ValidationError({"capabilities": "architecture 与 Host 不一致"})


class RuntimePoolHostMembership(models.Model):
    """资源池与专用宿主的显式绑定关系（含启用开关与调度权重）。"""

    pool = models.ForeignKey(RuntimePool, on_delete=models.CASCADE, related_name="host_memberships")
    host = models.ForeignKey(RuntimeHost, on_delete=models.CASCADE, related_name="pool_memberships")
    enabled = models.BooleanField(default=True)
    weight = models.PositiveIntegerField(default=100)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        app_label = "runtime"
        db_table = "runtime_pool_host"
        constraints = [
            models.UniqueConstraint(fields=["pool", "host"], name="uniq_resource_pool_host"),
        ]

    def clean(self) -> None:
        """校验绑定双方类型：仅 dedicated_hosts Pool 可绑定 dedicated Host。

        Raises:
            ValidationError: Pool 非 dedicated_hosts 类型或 Host 非 dedicated 类型时。
        """
        super().clean()
        if self.pool_id and self.pool.target_kind != RuntimePoolTargetKind.DEDICATED_HOSTS:
            raise ValidationError({"pool": "只有 dedicated_hosts Pool 可显式绑定 Host"})
        if self.host_id and self.host.host_kind != RuntimeHostKind.DEDICATED:
            raise ValidationError({"host": "dedicated_hosts Pool 只能绑定 dedicated Host"})


class RuntimePlacement(models.Model):
    """资源放置记录：某资源被分配到某宿主上的当前/历史版本快照。"""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    resource_id = models.UUIDField(db_index=True)
    owner_plugin_id = models.CharField(
        max_length=100,
        db_index=True,
        validators=[runtime_owner_plugin_id_validator],
    )
    pool = models.ForeignKey(RuntimePool, on_delete=models.PROTECT, related_name="placements")
    host = models.ForeignKey(RuntimeHost, on_delete=models.PROTECT, related_name="placements")
    target_kind = models.CharField(max_length=24, choices=RuntimePoolTargetKind.choices)
    node_uuid = models.UUIDField(null=True, blank=True)
    host_instance_id = models.UUIDField()
    architecture = models.CharField(max_length=32)
    storage_mode = models.CharField(max_length=16, choices=RuntimeStorageMode.choices)
    storage_location_ref = models.CharField(max_length=500)
    image_digest = models.CharField(max_length=71, validators=[digest_validator])
    security_profile_version = models.PositiveBigIntegerField(default=1)
    proxy_endpoint_ref = models.CharField(max_length=500)
    version = models.PositiveBigIntegerField(validators=[MinValueValidator(1)])
    is_current = models.BooleanField(default=True, db_index=True)
    allocated_at = models.DateTimeField(auto_now_add=True)
    released_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        app_label = "runtime"
        db_table = "runtime_placement"
        constraints = [
            models.UniqueConstraint(fields=["resource_id", "version"], name="uniq_resource_placement_version"),
            models.UniqueConstraint(
                fields=["resource_id"],
                condition=Q(is_current=True),
                name="uniq_current_resource_placement",
            ),
            models.CheckConstraint(name="resource_placement_version_ck", condition=Q(version__gte=1)),
            models.CheckConstraint(
                name="resource_placement_node_ck",
                condition=(
                    Q(target_kind__in=(RuntimePoolTargetKind.NODE_GROUP, RuntimePoolTargetKind.FIXED_NODE), node_uuid__isnull=False)
                    | Q(target_kind__in=(RuntimePoolTargetKind.PANEL_LOCAL, RuntimePoolTargetKind.DEDICATED_HOSTS), node_uuid__isnull=True)
                ),
            ),
        ]
        indexes = [
            models.Index(fields=["resource_id", "is_current"], name="runtime_place_current_idx"),
            models.Index(fields=["pool", "host", "is_current"], name="runtime_place_target_idx"),
        ]

    def clean(self) -> None:
        """校验放置记录与 Pool/Host 的一致性，并校验 storage/proxy reference 合法性。

        Raises:
            ValidationError: target_kind 与 Pool 不一致、host_instance_id 漂移、architecture
                与 Host 不一致、storage_mode 与 Pool 不一致、节点绑定关系错误、或
                storage_location_ref/proxy_endpoint_ref 非法时。
        """
        super().clean()
        if self.target_kind != self.pool.target_kind:
            raise ValidationError({"target_kind": "Placement target_kind 与 Pool 不一致"})
        if self.host_instance_id != self.host.host_instance_id:
            raise ValidationError({"host_instance_id": "Placement host instance 已漂移"})
        if self.architecture != self.host.architecture:
            raise ValidationError({"architecture": "Placement architecture 与 Host 不一致"})
        if self.storage_mode != self.pool.storage_mode:
            raise ValidationError({"storage_mode": "Placement storage_mode 与 Pool 不一致"})
        if self.target_kind in (RuntimePoolTargetKind.NODE_GROUP, RuntimePoolTargetKind.FIXED_NODE):
            if self.node_uuid is None or self.host.node_id != self.node_uuid:
                raise ValidationError({"node_uuid": "节点 Placement 必须绑定 Host 的 Node"})
        elif self.node_uuid is not None:
            raise ValidationError({"node_uuid": "非节点 Placement 禁止 node_uuid"})
        _validate_reference(self.storage_location_ref, field="storage_location_ref", schemes=("resource-volume", "shared-volume"))
        _validate_reference(self.proxy_endpoint_ref, field="proxy_endpoint_ref", schemes=("runtime-endpoint",))


class RuntimeStartFence(models.Model):
    """按插件与原始请求身份持久化启动取消和派发围栏。"""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    owner_plugin_id = models.CharField(max_length=100, validators=[runtime_owner_plugin_id_validator])
    request_id = models.UUIDField()
    resource_id = models.UUIDField(db_index=True)
    idempotency_key = models.CharField(max_length=128)
    cancelled = models.BooleanField(default=False)
    start_dispatched = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = 'runtime_start_fence'
        constraints = [
            models.UniqueConstraint(fields=['owner_plugin_id', 'request_id'], name='runtime_start_owner_request_uq'),
            models.UniqueConstraint(fields=['owner_plugin_id', 'idempotency_key'], name='runtime_start_owner_key_uq'),
        ]


class RuntimeEpochCounter(models.Model):
    """资源 fencing epoch 计数器：单调递增，用于隔离过期租约的写入。"""

    resource_id = models.UUIDField(primary_key=True)
    last_epoch = models.PositiveBigIntegerField(default=0)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        app_label = "runtime"
        db_table = "runtime_epoch_counter"
        constraints = [
            models.CheckConstraint(name="resource_epoch_nonnegative_ck", condition=Q(last_epoch__gte=0)),
        ]


class RuntimeLease(models.Model):
    """租约：绑定资源与 Placement/Host 的持有凭证，含 fencing epoch、容量配额与时间线。"""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    resource_id = models.UUIDField(db_index=True)
    placement = models.ForeignKey(RuntimePlacement, on_delete=models.PROTECT, related_name="leases")
    placement_version = models.PositiveBigIntegerField(validators=[MinValueValidator(1)])
    host = models.ForeignKey(RuntimeHost, on_delete=models.PROTECT, related_name="leases")
    runtime_id = models.CharField(max_length=128, blank=True, default="")
    holder_gateway_id = models.CharField(max_length=128)
    fencing_epoch = models.PositiveBigIntegerField(validators=[MinValueValidator(1)])
    state = models.CharField(max_length=16, choices=RuntimeLeaseState.choices, db_index=True)
    idempotency_key = models.CharField(max_length=128, unique=True)
    spec_sha256 = models.CharField(max_length=64, validators=[sha256_hex_validator])
    config_version = models.PositiveBigIntegerField(default=1)
    allocated_cpu_millicores = models.PositiveBigIntegerField(default=0)
    allocated_memory_bytes = models.PositiveBigIntegerField(default=0)
    allocated_disk_bytes = models.PositiveBigIntegerField(default=0)
    capacity_running = models.BooleanField(default=False)
    issued_at = models.DateTimeField()
    renewed_at = models.DateTimeField()
    expires_at = models.DateTimeField(db_index=True)
    released_at = models.DateTimeField(null=True, blank=True)
    release_reason = models.CharField(max_length=128, blank=True, default="")
    forced_with_unsaved_risk = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        app_label = "runtime"
        db_table = "runtime_lease"
        constraints = [
            models.UniqueConstraint(
                fields=["resource_id"],
                condition=Q(state__in=ACTIVE_LEASE_STATES),
                name="uniq_active_resource_lease",
            ),
            models.UniqueConstraint(fields=["resource_id", "fencing_epoch"], name="uniq_resource_fencing_epoch"),
            models.CheckConstraint(name="resource_lease_epoch_ck", condition=Q(fencing_epoch__gte=1)),
            models.CheckConstraint(name="resource_lease_placement_version_ck", condition=Q(placement_version__gte=1)),
            models.CheckConstraint(name="resource_lease_expiry_ck", condition=Q(expires_at__gt=F("renewed_at"))),
        ]
        indexes = [
            models.Index(fields=["resource_id", "state", "expires_at"], name="runtime_lease_active_idx"),
            models.Index(fields=["host", "state"], name="runtime_lease_host_idx"),
        ]

    def clean(self) -> None:
        """校验租约与 Placement 的一致性及时间线合法性。

        Raises:
            ValidationError: resource_id/placement_version/host 与 Placement 不一致、
                issued/renewed/expires 时间线非法、或活动 Lease 绑定了非 current Placement 时。
        """
        super().clean()
        if self.resource_id != self.placement.resource_id:
            raise ValidationError({"resource_id": "Lease resource 与 Placement 不一致"})
        if self.placement_version != self.placement.version:
            raise ValidationError({"placement_version": "Lease placement_version 已过期"})
        if self.host_id != self.placement.host_id:
            raise ValidationError({"host": "Lease host 与 Placement 不一致"})
        if self.renewed_at < self.issued_at or self.expires_at <= self.renewed_at:
            raise ValidationError({"expires_at": "Lease 时间线非法"})
        if self.state in ACTIVE_LEASE_STATES and not self.placement.is_current:
            raise ValidationError({"placement": "活动 Lease 只能绑定 current Placement"})


class RuntimeHostRecoveryOperation(models.Model):
    """宿主恢复操作：记录一次强制释放宿主上租约的请求、审批与执行状态。"""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    host = models.ForeignKey(
        RuntimeHost,
        on_delete=models.PROTECT,
        related_name="recovery_operations",
    )
    host_instance_id = models.UUIDField()
    requested_by_user_id = models.PositiveBigIntegerField(db_index=True)
    executed_by_user_id = models.PositiveBigIntegerField(null=True, blank=True)
    state = models.CharField(max_length=24, default="requested", db_index=True)
    idempotency_key = models.CharField(max_length=128, unique=True)
    reason = models.CharField(max_length=500)
    evidence_json = models.JSONField(default=dict)
    approval_request_uuid = models.UUIDField(null=True, blank=True, unique=True)
    released_lease_count = models.PositiveIntegerField(default=0)
    error_code = models.CharField(max_length=64, blank=True, default="")
    quarantined_at = models.DateTimeField(null=True, blank=True)
    completed_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        app_label = "runtime"
        db_table = "runtime_host_recovery_operation"
        indexes = [
            models.Index(fields=["host", "state"], name="rt_host_recover_idx"),
        ]


class RuntimeEnrollmentToken(models.Model):
    """宿主注册令牌：一次性凭证（含哈希与前缀），用于宿主注册时验证身份。"""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    host = models.ForeignKey(
        RuntimeHost,
        on_delete=models.CASCADE,
        related_name="enrollment_tokens",
    )
    host_instance_id = models.UUIDField()
    token_hash = models.CharField(max_length=64, unique=True, validators=[sha256_hex_validator])
    token_hash_prefix = models.CharField(max_length=16, db_index=True)
    challenge_hash = models.CharField(max_length=64, validators=[sha256_hex_validator])
    issued_by_user_id = models.PositiveBigIntegerField(db_index=True)
    expires_at = models.DateTimeField(db_index=True)
    consumed_at = models.DateTimeField(null=True, blank=True)
    revoked_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        app_label = "runtime"
        db_table = "runtime_enrollment_token"
        constraints = [
            models.UniqueConstraint(
                fields=["host"],
                condition=Q(consumed_at__isnull=True, revoked_at__isnull=True),
                name="uniq_active_resource_enrollment",
            ),
        ]
        indexes = [
            models.Index(fields=["host", "expires_at"], name="runtime_enroll_host_expiry_idx"),
        ]


class RuntimeHostCertificate(models.Model):
    """宿主客户端证书：记录指纹、序列号、有效状态与签发/撤销时间线。"""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    host = models.ForeignKey(
        RuntimeHost,
        on_delete=models.PROTECT,
        related_name="runtime_certificates",
    )
    host_instance_id = models.UUIDField()
    fingerprint_sha256 = models.CharField(
        max_length=64,
        unique=True,
        validators=[sha256_hex_validator],
    )
    certificate_serial = models.CharField(max_length=128, unique=True)
    state = models.CharField(max_length=16, default="active", db_index=True)
    issued_at = models.DateTimeField()
    expires_at = models.DateTimeField(db_index=True)
    revoked_at = models.DateTimeField(null=True, blank=True)
    revoke_reason = models.CharField(max_length=120, blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        app_label = "runtime"
        db_table = "runtime_host_certificate"
        constraints = [
            models.UniqueConstraint(
                fields=["host"],
                condition=Q(state="active"),
                name="uniq_active_resource_host_certificate",
            ),
            models.CheckConstraint(
                name="resource_host_cert_state_ck",
                condition=Q(state__in=("active", "revoked")),
            ),
        ]
        indexes = [
            models.Index(fields=["host", "state"], name="runtime_host_cert_state_idx"),
        ]


__all__ = [
    "ACTIVE_LEASE_STATES",
    "RuntimeHostKind",
    "RuntimeHostStatus",
    "RuntimeLeaseState",
    "RuntimePoolHealth",
    "RuntimePoolTargetKind",
    "RuntimeSecurityMode",
    "RuntimeStorageMode",
    "RuntimePlacement",
    "RuntimeEpochCounter",
    "RuntimeHost",
    "RuntimeHostCertificate",
    "RuntimeHostRecoveryOperation",
    "RuntimeEnrollmentToken",
    "RuntimeLease",
    "RuntimePool",
    "RuntimePoolHostMembership",
]


RUNTIME_MODEL_ORDER = (
    RuntimeEpochCounter,
    RuntimeHost,
    RuntimePool,
    RuntimePoolHostMembership,
    RuntimePlacement,
    RuntimeLease,
    RuntimeHostRecoveryOperation,
    RuntimeEnrollmentToken,
    RuntimeHostCertificate,
)
