"""Runtime 资源放置注册表：宿主能力筛选、放置决策与容量诊断。"""

from __future__ import annotations

import re
import uuid
from contextlib import nullcontext
from dataclasses import dataclass, replace
from datetime import datetime
from threading import Lock
from typing import Protocol

from django.db import connection, transaction
from django.db.models import Max
from django.db.models import QuerySet
from django.utils import timezone

from .contracts import ContractValidationError, parse_runtime_host_capability
from .managed_images import managed_image_allowed
from .models import (
    RuntimeLeaseState,
    RuntimeHostKind,
    RuntimeHostStatus,
    RuntimePoolHealth,
    RuntimePoolTargetKind,
    RuntimeSecurityMode,
    RuntimeStorageMode,
    RuntimeHost,
    RuntimeLease,
    RuntimePool,
    RuntimePlacement,
    RuntimeEpochCounter,
)


class RuntimePoolUnavailable(RuntimeError):
    """运行时资源池不可用（不存在、未启用、排空或健康异常）。"""
    pass


class NoEligibleRuntimeHost(RuntimeError):
    """运行时资源池中没有符合要求的宿主。"""
    pass


_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
_OWNER_PLUGIN_ID = re.compile(r"^[a-z0-9][a-z0-9._-]{0,99}$")
_ARCHITECTURE_ALIASES = {
    "amd64": "x86_64",
    "x86_64": "x86_64",
    "aarch64": "arm64",
    "arm64": "arm64",
    "loong64": "loongarch64",
    "loongarch64": "loongarch64",
}
_SQLITE_PLACEMENT_LOCK = Lock()


def _uuid_string(value: object, field: str) -> str:
    """校验并返回规范化的小写 UUID 字符串。"""
    if not isinstance(value, str):
        raise ValueError(f"{field} must be a UUID string")
    try:
        parsed = uuid.UUID(value)
    except ValueError as exc:
        raise ValueError(f"{field} must be a UUID string") from exc
    if str(parsed) != value.lower():
        raise ValueError(f"{field} must use canonical UUID form")
    return str(parsed)


def _positive(value: object, field: str) -> int:
    """校验值为正整数（排除 bool）并原样返回。"""
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"{field} must be a positive integer")
    return value


def _owner_plugin_id(value: object) -> str:
    """校验插件 ID 符合命名规则并原样返回。"""
    if not isinstance(value, str) or not _OWNER_PLUGIN_ID.fullmatch(value):
        raise ValueError("owner_plugin_id is invalid")
    return value


def _canonical_architecture(value: object) -> str:
    """将 CPU 架构别名归一化为规范名称（如 amd64 -> x86_64）。"""
    text = str(value or "").strip().lower()
    normalized = _ARCHITECTURE_ALIASES.get(text)
    if normalized is None:
        raise ValueError("architecture is unsupported")
    return normalized


@dataclass(slots=True)
class RuntimePlacementRequirement:
    """一次运行时放置请求的资源与资源需求描述。"""

    resource_id: str
    image_digest: str
    architecture: str
    storage_mode: str
    cpu_millicores: int
    memory_bytes: int
    disk_bytes: int
    owner_plugin_id: str | None = None

    def __post_init__(self) -> None:
        """校验并归一化字段：UUID、插件 ID、镜像摘要、架构与存储模式。"""
        self.resource_id = _uuid_string(self.resource_id, "resource_id")
        if self.owner_plugin_id is not None:
            self.owner_plugin_id = _owner_plugin_id(self.owner_plugin_id)
        if not isinstance(self.image_digest, str) or not _DIGEST.fullmatch(self.image_digest):
            raise ValueError("image_digest must be an immutable sha256 digest")
        self.architecture = _canonical_architecture(self.architecture)
        if self.storage_mode not in RuntimeStorageMode.values:
            raise ValueError("storage_mode is unsupported")
        _positive(self.cpu_millicores, "cpu_millicores")
        _positive(self.memory_bytes, "memory_bytes")
        _positive(self.disk_bytes, "disk_bytes")


@dataclass(frozen=True)
class RuntimeHostCandidate:
    """通过能力与容量筛选的候选宿主快照。"""

    host_id: str
    node_uuid: str | None
    host_instance_id: str
    architecture: str
    storage_mode: str
    available_cpu_millicores: int
    available_memory_bytes: int
    available_disk_bytes: int
    running_count: int
    starting_count: int
    max_running: int
    max_starting: int
    supports_hostile_multitenant: bool


@dataclass(frozen=True)
class RuntimePlacementResult:
    """放置决策结果：当前放置记录及本次是否新建。"""

    placement: RuntimePlacement
    created: bool


class RuntimeHostProvider(Protocol):
    """运行时宿主候选提供者协议。"""

    def eligible_hosts(
        self,
        *,
        pool: RuntimePool,
        requirement: RuntimePlacementRequirement,
        now: datetime,
    ) -> tuple[RuntimeHostCandidate, ...]:
        """返回指定资源池下满足放置需求的候选宿主列表。"""
        ...


class RuntimeHostProviderRegistry:
    """运行时宿主提供者注册表，支持冻结防止运行期替换。"""

    def __init__(self) -> None:
        """初始化空注册表与未冻结状态。"""
        self._providers: dict[str, RuntimeHostProvider] = {}
        self._frozen = False

    def register(self, name: str, provider: RuntimeHostProvider) -> None:
        """注册指定名称的宿主提供者，注册表冻结后拒绝。"""
        normalized = str(name or "").strip()
        if self._frozen:
            raise RuntimeError("resource runtime host provider registry is frozen")
        if not normalized or normalized in self._providers:
            raise ValueError(f"resource runtime host provider already registered: {normalized}")
        self._providers[normalized] = provider

    def get(self, name: str) -> RuntimeHostProvider:
        """按名称获取宿主提供者，不存在时抛出 KeyError。"""
        try:
            return self._providers[str(name)]
        except KeyError as exc:
            raise KeyError(f"resource runtime host provider is unavailable: {name}") from exc

    def freeze(self) -> None:
        """冻结注册表，之后禁止再注册新提供者。"""
        self._frozen = True


class OrmRuntimeHostProvider:
    """基于 ORM 查询的运行时宿主候选提供者实现。"""

    def eligible_hosts(
        self,
        *,
        pool: RuntimePool,
        requirement: RuntimePlacementRequirement,
        now: datetime,
    ) -> tuple[RuntimeHostCandidate, ...]:
        """筛选满足镜像、架构、存储与容量约束的候选宿主并排序返回。"""
        if requirement.image_digest not in pool.allowed_image_digests and not managed_image_allowed(
            owner=requirement.owner_plugin_id, pool_id=pool.id,
            architecture=requirement.architecture, image_digest=requirement.image_digest,
        ):
            return ()
        target_queryset = self._filter_target(RuntimeHost.objects.all(), pool)
        queryset = target_queryset.filter(
            status=RuntimeHostStatus.READY,
            draining=False,
            probe_expires_at__gt=now,
            capability_verified_at__isnull=False,
        ).select_related("node", "node__node_baseinfo")
        if pool.target_kind in {RuntimePoolTargetKind.NODE_GROUP, RuntimePoolTargetKind.FIXED_NODE}:
            queryset = queryset.filter(node__node_baseinfo__online=True)
        candidates: list[RuntimeHostCandidate] = []
        for host in queryset.order_by("id"):
            candidate = self._candidate(host=host, pool=pool, requirement=requirement)
            if candidate is not None:
                candidates.append(candidate)

        if not self._pool_has_capacity(pool, target_queryset, candidates, requirement):
            return ()
        candidates.sort(key=self._sort_key)
        return tuple(candidates)

    @staticmethod
    def _filter_target(queryset: QuerySet, pool: RuntimePool) -> QuerySet:
        """按资源池目标类型过滤目标宿主查询集。"""
        if pool.target_kind == RuntimePoolTargetKind.PANEL_LOCAL:
            return queryset.filter(host_kind=RuntimeHostKind.PANEL_LOCAL, node__isnull=True)
        if pool.target_kind == RuntimePoolTargetKind.DEDICATED_HOSTS:
            # runtime_pool_host 对 (pool, host) 有唯一约束；这里不会
            # 产生重复 Host。保留 DISTINCT 会让 PostgreSQL 拒绝调用方的
            # SELECT ... FOR UPDATE 容量预留查询。
            return queryset.filter(
                host_kind=RuntimeHostKind.DEDICATED,
                pool_memberships__pool=pool,
                pool_memberships__enabled=True,
            )
        if pool.target_kind == RuntimePoolTargetKind.FIXED_NODE:
            return queryset.filter(
                host_kind=RuntimeHostKind.NODE,
                node_id=pool.fixed_node_id,
            )
        if pool.target_kind == RuntimePoolTargetKind.NODE_GROUP:
            return queryset.filter(
                host_kind=RuntimeHostKind.NODE,
                node_id__in=OrmRuntimeHostProvider._resolved_group_node_ids(pool),
            )
        return queryset.none()

    @staticmethod
    def _resolved_group_node_ids(pool: RuntimePool):
        """解析节点组规则对应的节点 ID 集合（动态组用解析结果，静态组用成员）。"""
        from src.apps.group.manager.models import NodeGroupMembership, NodeGroupResolution, NodeGroupRule

        if pool.node_group_id is None:
            return NodeGroupMembership.objects.none().values_list("node_id", flat=True)
        rule = NodeGroupRule.objects.filter(group_id=pool.node_group_id).only("kind").first()
        if rule is not None and rule.kind == "dynamic":
            return NodeGroupResolution.objects.filter(
                group_id=pool.node_group_id,
                source="rule",
            ).values_list("node_id", flat=True)
        return NodeGroupMembership.objects.filter(
            group_id=pool.node_group_id,
        ).values_list("node_id", flat=True)

    @staticmethod
    def _candidate(
        *,
        host: RuntimeHost,
        pool: RuntimePool,
        requirement: RuntimePlacementRequirement,
        ignore_capacity: bool = False,
    ) -> RuntimeHostCandidate | None:
        """校验单个宿主是否满足放置需求，满足则返回候选快照。"""
        try:
            host_architecture = _canonical_architecture(host.architecture)
            pool_architectures = {_canonical_architecture(item) for item in pool.architectures}
            capability = parse_runtime_host_capability(host.capabilities)
        except (ValueError, ContractValidationError):
            return None
        if not pool_architectures or requirement.architecture not in pool_architectures:
            return None
        if host_architecture != requirement.architecture:
            return None
        if capability.host_id != str(host.id) or capability.host_instance_id != str(host.host_instance_id):
            return None
        if _canonical_architecture(capability.architecture) != host_architecture:
            return None
        if requirement.storage_mode != pool.storage_mode:
            return None
        if requirement.storage_mode not in capability.storage_modes or requirement.storage_mode not in host.storage_modes:
            return None
        if not isinstance(pool.label_selector, dict) or not isinstance(host.labels, dict):
            return None
        if any(host.labels.get(str(key)) != value for key, value in pool.label_selector.items()):
            return None
        if not (capability.container and capability.non_root and capability.cgroup_v2 and capability.reverse_proxy):
            return None
        if pool.security_mode == RuntimeSecurityMode.HOSTILE_MULTI_TENANT and not capability.supports_hostile_multitenant:
            return None

        available_cpu = max(0, host.cpu_capacity_millicores - host.allocated_cpu_millicores)
        available_memory = max(0, host.memory_capacity_bytes - host.allocated_memory_bytes)
        available_disk = max(0, host.disk_capacity_bytes - host.allocated_disk_bytes)
        if not ignore_capacity and (
            host.max_running <= 0
            or host.max_starting <= 0
            or host.running_count >= host.max_running
            or host.starting_count >= host.max_starting
            or available_cpu < requirement.cpu_millicores
            or available_memory < requirement.memory_bytes
            or available_disk < requirement.disk_bytes
        ):
            return None
        return RuntimeHostCandidate(
            host_id=str(host.id),
            node_uuid=str(host.node_id) if host.node_id else None,
            host_instance_id=str(host.host_instance_id),
            architecture=host_architecture,
            storage_mode=requirement.storage_mode,
            available_cpu_millicores=available_cpu,
            available_memory_bytes=available_memory,
            available_disk_bytes=available_disk,
            running_count=host.running_count,
            starting_count=host.starting_count,
            max_running=host.max_running,
            max_starting=host.max_starting,
            supports_hostile_multitenant=capability.supports_hostile_multitenant,
        )

    @staticmethod
    def _pool_has_capacity(
        pool: RuntimePool,
        target_hosts: QuerySet,
        candidates: list[RuntimeHostCandidate],
        requirement: RuntimePlacementRequirement,
    ) -> bool:
        """基于目标宿主分配事实校验资源池硬上限是否仍有余量。"""
        if not candidates or min(
            pool.cpu_capacity_millicores,
            pool.memory_capacity_bytes,
            pool.disk_capacity_bytes,
            pool.max_running,
            pool.max_starting,
        ) <= 0:
            return False
        # 资源池硬上限基于目标宿主的分配事实校验，而非空闲容量求和。
        allocations = list(target_hosts.values_list(
            "allocated_cpu_millicores",
            "allocated_memory_bytes",
            "allocated_disk_bytes",
            "running_count",
            "starting_count",
        ))
        used_cpu = sum(item[0] for item in allocations)
        used_memory = sum(item[1] for item in allocations)
        used_disk = sum(item[2] for item in allocations)
        running = sum(item[3] for item in allocations)
        starting = sum(item[4] for item in allocations)
        return (
            used_cpu + requirement.cpu_millicores <= pool.cpu_capacity_millicores
            and used_memory + requirement.memory_bytes <= pool.memory_capacity_bytes
            and used_disk + requirement.disk_bytes <= pool.disk_capacity_bytes
            and running < pool.max_running
            and starting < pool.max_starting
        )

    @staticmethod
    def _sort_key(candidate: RuntimeHostCandidate) -> tuple[float, float, int, str]:
        """候选宿主排序键：启动占比、运行占比、可用内存与宿主 ID。"""
        return (
            candidate.starting_count / candidate.max_starting,
            candidate.running_count / candidate.max_running,
            -candidate.available_memory_bytes,
            candidate.host_id,
        )


def _default_registry() -> RuntimeHostProviderRegistry:
    """构建默认注册表：注册 ORM 提供者并冻结。"""
    registry = RuntimeHostProviderRegistry()
    registry.register("orm", OrmRuntimeHostProvider())
    registry.freeze()
    return registry


default_runtime_host_registry = _default_registry()


def diagnose_runtime_capacity(*, pool_id: str, requirements: tuple[RuntimePlacementRequirement, ...]) -> dict[str, object]:
    """返回受限的容量诊断快照，不暴露宿主与租户身份信息。"""
    if not requirements:
        raise ValueError('runtime capacity requirements are empty')
    first = requirements[0]
    requested = {'cpu_millicores': first.cpu_millicores, 'memory_bytes': first.memory_bytes, 'disk_bytes': first.disk_bytes}
    if any((item.cpu_millicores, item.memory_bytes, item.disk_bytes) != tuple(requested.values()) for item in requirements):
        raise ValueError('runtime capacity requirements differ')
    def failure(code, *, available=None, scope=None, dimensions=()):
        """组装容量不足的诊断结果字典。"""
        details = {'requested': requested}
        if available is not None and all(0 <= item <= 2**53 - 1 for item in available.values()):
            details.update(available=available, scope=scope, dimensions=list(dimensions))
        return {'code': code, 'details': details}
    with transaction.atomic():
        pool = RuntimePool.objects.select_for_update().filter(pk=pool_id).first()
        if pool is None or not pool.enabled:
            return failure('runtime_pool_missing')
        if pool.draining:
            return failure('runtime_pool_draining')
        if pool.health != RuntimePoolHealth.HEALTHY:
            return failure('runtime_pool_down')
        provider = OrmRuntimeHostProvider()
        targets = provider._filter_target(RuntimeHost.objects.all(), pool)
        # 加锁顺序与 LeaseService._reserve_capacity 一致：先锁资源池，再按 id 锁目标宿主。
        hosts = list(targets.select_for_update().order_by('id'))
        allocation_fields = ('allocated_cpu_millicores', 'allocated_memory_bytes', 'allocated_disk_bytes')
        capacity_fields = ('cpu_capacity_millicores', 'memory_capacity_bytes', 'disk_capacity_bytes')
        dimensions = ('cpu', 'memory', 'disk', 'running_slots', 'starting_slots')
        available_pool = {key: max(0, getattr(pool, cap) - sum(getattr(host, used) for host in hosts))
            for key, cap, used in zip(requested, capacity_fields, allocation_fields)}
        available_pool.update(running_slots=max(0, pool.max_running - sum(host.running_count + host.starting_count for host in hosts)),
                              starting_slots=max(0, pool.max_starting - sum(host.starting_count for host in hosts)))
        required = (*requested.values(), 1, 1)
        shortage = tuple(dim for dim, free, need in zip(dimensions, available_pool.values(), required) if free < need)
        # 不允许的镜像/架构/目标范围不暴露资源池计数。
        ready = targets.filter(status=RuntimeHostStatus.READY, draining=False, probe_expires_at__gt=timezone.now(),
            capability_verified_at__isnull=False)
        if pool.target_kind in {RuntimePoolTargetKind.NODE_GROUP, RuntimePoolTargetKind.FIXED_NODE}:
            ready = ready.filter(node__node_baseinfo__online=True)
        ready_ids = set(ready.values_list('id', flat=True))
        eligible = {}
        for requirement in requirements:
            if requirement.image_digest not in pool.allowed_image_digests and not managed_image_allowed(
                owner=requirement.owner_plugin_id, pool_id=pool.id, architecture=requirement.architecture, image_digest=requirement.image_digest):
                continue
            for host in hosts:
                if host.id not in ready_ids:
                    continue
                if provider._candidate(host=host, pool=pool, requirement=requirement, ignore_capacity=True) is not None:
                    eligible[host.id] = host
        if not eligible:
            return failure('runtime_pool_placement_unavailable')
        if shortage:
            return failure('runtime_pool_capacity_unavailable', available=available_pool, scope='pool', dimensions=shortage)
        host_free = []
        for host in eligible.values():
            free = {key: max(0, getattr(host, cap) - getattr(host, used))
                for key, cap, used in zip(requested, capacity_fields, allocation_fields)}
            free.update(running_slots=max(0, host.max_running - host.running_count - host.starting_count),
                        starting_slots=max(0, host.max_starting - host.starting_count))
            host_free.append(free)
        if any(all(free >= need for free, need in zip(row.values(), required)) for row in host_free):
            # 失败选择之后容量发生变化，或是其他放置条件不满足。
            return failure('runtime_pool_placement_unavailable')
        aggregate = {key: min(available_pool[key], sum(row[key] for row in host_free)) for key in available_pool}
        shortage = tuple(dim for dim, free, need in zip(dimensions, aggregate.values(), required) if free < need)
        if not shortage:
            return failure('runtime_pool_placement_unavailable')
        return failure('runtime_pool_capacity_unavailable', available=aggregate, scope='eligible_hosts', dimensions=shortage)


class RuntimePlacementService:
    """运行时放置服务：候选宿主筛选、宿主选择与放置记录建立。"""

    def __init__(
        self,
        *,
        registry: RuntimeHostProviderRegistry | None = None,
        provider_name: str = "orm",
    ):
        """初始化放置服务，指定宿主提供者注册表与提供者名称。"""
        self._registry = registry or default_runtime_host_registry
        self._provider_name = provider_name

    def eligible_hosts(
        self,
        *,
        pool_id: object,
        requirement: RuntimePlacementRequirement,
        now: datetime | None = None,
    ) -> tuple[RuntimeHostCandidate, ...]:
        """返回指定资源池中满足放置需求的候选宿主列表。"""
        if not isinstance(requirement, RuntimePlacementRequirement):
            raise TypeError("requirement must be RuntimePlacementRequirement")
        try:
            normalized_pool_id = uuid.UUID(str(pool_id))
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("pool_id must be a UUID") from exc
        pool = RuntimePool.objects.filter(pk=normalized_pool_id).first()
        if pool is None:
            raise RuntimePoolUnavailable("runtime pool does not exist")
        if not pool.enabled or pool.draining or pool.health != RuntimePoolHealth.HEALTHY:
            raise RuntimePoolUnavailable("runtime pool is not schedulable")
        effective_now = now if now is not None else timezone.now()
        if not isinstance(effective_now, datetime):
            raise ValueError("now must be a datetime")
        return self._registry.get(self._provider_name).eligible_hosts(
            pool=pool,
            requirement=requirement,
            now=effective_now,
        )

    def select_host(
        self,
        *,
        pool_id: object,
        requirement: RuntimePlacementRequirement,
        now: datetime | None = None,
    ) -> RuntimeHostCandidate:
        """选择排序最前的候选宿主，无候选时抛出异常。"""
        candidates = self.eligible_hosts(pool_id=pool_id, requirement=requirement, now=now)
        if not candidates:
            raise NoEligibleRuntimeHost("runtime pool has no eligible host")
        return candidates[0]

    def ensure_placement(
        self,
        *,
        owner_plugin_id: str,
        pool_id: object,
        requirement: RuntimePlacementRequirement,
        storage_location_ref: str,
        now: datetime | None = None,
    ) -> RuntimePlacementResult:
        """确保资源存在当前放置记录：已有则校验一致，否则在事务内建立新放置。"""
        if not isinstance(requirement, RuntimePlacementRequirement):
            raise TypeError("requirement must be RuntimePlacementRequirement")
        normalized_pool_id = _uuid_string(str(pool_id), "pool_id")
        normalized_owner = _owner_plugin_id(owner_plugin_id)
        if requirement.owner_plugin_id not in (None, normalized_owner):
            raise RuntimePoolUnavailable("runtime image admission owner differs from runtime request")
        # 所有者来自受信宿主 SDK 适配器。绝不能使用不可信请求
        # 声称的所有者来授权镜像。
        requirement = replace(requirement, owner_plugin_id=normalized_owner)
        if not isinstance(storage_location_ref, str) or storage_location_ref not in {
            f"resource-volume://{requirement.resource_id}",
            f"shared-volume://{requirement.resource_id}",
        }:
            raise ValueError("storage_location_ref must bind the resource")
        current = RuntimePlacement.objects.select_related("pool", "host").filter(
            resource_id=requirement.resource_id,
            is_current=True,
        ).first()
        if current is not None:
            try:
                self._assert_placement_matches(
                    current,
                    owner_plugin_id=normalized_owner,
                    pool_id=normalized_pool_id,
                    requirement=requirement,
                    storage_location_ref=storage_location_ref,
                    now=now,
                )
                return RuntimePlacementResult(placement=current, created=False)
            except RuntimePoolUnavailable:
                if not self._is_image_rotation(
                    current,
                    owner_plugin_id=normalized_owner,
                    pool_id=normalized_pool_id,
                    requirement=requirement,
                    storage_location_ref=storage_location_ref,
                ):
                    raise
                return self._rotate_image_placement(
                    owner_plugin_id=normalized_owner,
                    pool_id=normalized_pool_id,
                    requirement=requirement,
                    storage_location_ref=storage_location_ref,
                    now=now,
                )

        candidate = self.select_host(
            pool_id=normalized_pool_id,
            requirement=requirement,
            now=now,
        )
        guard = _SQLITE_PLACEMENT_LOCK if connection.vendor == "sqlite" else nullcontext()
        with guard, transaction.atomic():
            RuntimeEpochCounter.objects.get_or_create(
                resource_id=requirement.resource_id,
                defaults={"last_epoch": 0},
            )
            RuntimeEpochCounter.objects.select_for_update().get(
                resource_id=requirement.resource_id,
            )
            repeated = RuntimePlacement.objects.select_for_update().select_related(
                "pool", "host"
            ).filter(
                resource_id=requirement.resource_id,
                is_current=True,
            ).first()
            if repeated is not None:
                self._assert_placement_matches(
                    repeated,
                    owner_plugin_id=normalized_owner,
                    pool_id=normalized_pool_id,
                    requirement=requirement,
                    storage_location_ref=storage_location_ref,
                    now=now,
                )
                return RuntimePlacementResult(placement=repeated, created=False)
            pool = RuntimePool.objects.select_for_update().get(
                pk=normalized_pool_id
            )
            host = RuntimeHost.objects.select_for_update().get(
                pk=candidate.host_id
            )
            eligible = self.eligible_hosts(
                pool_id=normalized_pool_id,
                requirement=requirement,
                now=now,
            )
            selected = next(
                (item for item in eligible if item.host_id == str(host.id)),
                None,
            )
            if selected is None or selected.host_instance_id != str(host.host_instance_id):
                raise NoEligibleRuntimeHost("selected runtime host changed")
            previous_version = RuntimePlacement.objects.filter(
                resource_id=requirement.resource_id
            ).aggregate(value=Max("version"))["value"] or 0
            placement = RuntimePlacement.objects.create(
                resource_id=requirement.resource_id,
                owner_plugin_id=normalized_owner,
                pool=pool,
                host=host,
                target_kind=pool.target_kind,
                node_uuid=selected.node_uuid,
                host_instance_id=host.host_instance_id,
                architecture=selected.architecture,
                storage_mode=requirement.storage_mode,
                storage_location_ref=storage_location_ref,
                image_digest=requirement.image_digest,
                security_profile_version=pool.security_profile_version,
                proxy_endpoint_ref=(
                    f"runtime-endpoint://{host.id}/{requirement.resource_id}"
                ),
                version=previous_version + 1,
                is_current=True,
            )
            return RuntimePlacementResult(placement=placement, created=True)

    @staticmethod
    def _is_image_rotation(
        placement: RuntimePlacement,
        *,
        owner_plugin_id: str,
        pool_id: str,
        requirement: RuntimePlacementRequirement,
        storage_location_ref: str,
    ) -> bool:
        """判断当前放置与新需求之间是否仅镜像摘要不同（即镜像轮换）。"""
        return (
            placement.owner_plugin_id == owner_plugin_id
            and str(placement.pool_id) == pool_id
            and str(placement.resource_id) == requirement.resource_id
            and placement.image_digest != requirement.image_digest
            and _canonical_architecture(placement.architecture)
            == requirement.architecture
            and placement.storage_mode == requirement.storage_mode
            and placement.storage_location_ref == storage_location_ref
            and placement.host_instance_id == placement.host.host_instance_id
            and placement.security_profile_version
            == placement.pool.security_profile_version
        )

    def _rotate_image_placement(
        self,
        *,
        owner_plugin_id: str,
        pool_id: str,
        requirement: RuntimePlacementRequirement,
        storage_location_ref: str,
        now: datetime | None,
    ) -> RuntimePlacementResult:
        """执行镜像轮换：作废旧放置并在同一宿主上建立新镜像的放置记录。"""
        guard = _SQLITE_PLACEMENT_LOCK if connection.vendor == "sqlite" else nullcontext()
        with guard, transaction.atomic():
            RuntimeEpochCounter.objects.get_or_create(
                resource_id=requirement.resource_id,
                defaults={"last_epoch": 0},
            )
            RuntimeEpochCounter.objects.select_for_update().get(
                resource_id=requirement.resource_id,
            )
            current = (
                RuntimePlacement.objects.select_for_update()
                .select_related("pool", "host")
                .filter(resource_id=requirement.resource_id, is_current=True)
                .first()
            )
            if current is None:
                raise RuntimePoolUnavailable(
                    "current placement changed during image rotation"
                )
            if current.image_digest == requirement.image_digest:
                self._assert_placement_matches(
                    current,
                    owner_plugin_id=owner_plugin_id,
                    pool_id=pool_id,
                    requirement=requirement,
                    storage_location_ref=storage_location_ref,
                    now=now,
                )
                return RuntimePlacementResult(placement=current, created=False)
            if not self._is_image_rotation(
                current,
                owner_plugin_id=owner_plugin_id,
                pool_id=pool_id,
                requirement=requirement,
                storage_location_ref=storage_location_ref,
            ):
                raise RuntimePoolUnavailable(
                    "current placement differs from runtime request"
                )
            if RuntimeLease.objects.select_for_update().filter(
                resource_id=requirement.resource_id,
            ).exclude(state=RuntimeLeaseState.RELEASED).exists():
                raise RuntimePoolUnavailable(
                    "current placement image cannot rotate while a lease is unresolved"
                )
            candidates = self.eligible_hosts(
                pool_id=pool_id,
                requirement=requirement,
                now=now,
            )
            selected = next(
                (
                    item
                    for item in candidates
                    if item.host_id == str(current.host_id)
                    and item.host_instance_id == str(current.host_instance_id)
                ),
                None,
            )
            if selected is None:
                raise NoEligibleRuntimeHost(
                    "current placement host cannot run the replacement image"
                )
            released_at = now if now is not None else timezone.now()
            current.is_current = False
            current.released_at = released_at
            current.save(update_fields=["is_current", "released_at"])
            placement = RuntimePlacement.objects.create(
                resource_id=current.resource_id,
                owner_plugin_id=owner_plugin_id,
                pool=current.pool,
                host=current.host,
                target_kind=current.target_kind,
                node_uuid=current.node_uuid,
                host_instance_id=current.host_instance_id,
                architecture=current.architecture,
                storage_mode=current.storage_mode,
                storage_location_ref=storage_location_ref,
                image_digest=requirement.image_digest,
                security_profile_version=current.security_profile_version,
                proxy_endpoint_ref=current.proxy_endpoint_ref,
                version=current.version + 1,
                is_current=True,
            )
            return RuntimePlacementResult(placement=placement, created=True)

    def _assert_placement_matches(
        self,
        placement: RuntimePlacement,
        *,
        owner_plugin_id: str,
        pool_id: str,
        requirement: RuntimePlacementRequirement,
        storage_location_ref: str,
        now: datetime | None,
    ) -> None:
        """校验当前放置与运行时请求一致，且所在宿主仍可用。"""
        if placement.owner_plugin_id != owner_plugin_id:
            raise RuntimePoolUnavailable("current placement owner differs from runtime request")
        if (
            str(placement.pool_id) != pool_id
            or str(placement.resource_id) != requirement.resource_id
            or placement.image_digest != requirement.image_digest
            or _canonical_architecture(placement.architecture)
            != requirement.architecture
            or placement.storage_mode != requirement.storage_mode
            or placement.storage_location_ref != storage_location_ref
            or placement.host_instance_id != placement.host.host_instance_id
        ):
            raise RuntimePoolUnavailable("current placement differs from runtime request")
        candidates = self.eligible_hosts(
            pool_id=pool_id,
            requirement=requirement,
            now=now,
        )
        if not any(
            item.host_id == str(placement.host_id)
            and item.host_instance_id == str(placement.host_instance_id)
            for item in candidates
        ):
            raise NoEligibleRuntimeHost("current placement host is unavailable")


__all__ = [
    "NoEligibleRuntimeHost",
    "OrmRuntimeHostProvider",
    "RuntimeHostCandidate",
    "RuntimePlacementResult",
    "RuntimePlacementRequirement",
    "RuntimePoolUnavailable",
    "RuntimeHostProvider",
    "RuntimeHostProviderRegistry",
    "RuntimePlacementService",
    "default_runtime_host_registry",
]
