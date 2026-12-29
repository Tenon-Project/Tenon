"""通用 Runtime 控制面：Host/Pool/Placement/Lease 的启动、停止、续租与
取消编排，串联放置服务、租约服务与资源网关，保证幂等、栅栏与崩溃恢复。
"""
from __future__ import annotations

import base64
import hashlib
import json
import math
import re
import time
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta

from django.utils import timezone
from django.db import IntegrityError, transaction

from .contracts import (
    RuntimeLease as RuntimeLeaseContract,
    RuntimeStartCommand,
    RuntimeStopCommand,
    parse_runtime_spec,
    parse_runtime_stop_command,
    parse_runtime_stop_notice_command,
)
from .gateway_client import GatewayControlError
from .models import (
    RuntimeLeaseState,
    RuntimePlacement,
    RuntimeLease,
    RuntimePool,
    RuntimeStartFence,
)
from .registry import (
    NoEligibleRuntimeHost,
    RuntimePlacementRequirement,
    RuntimePlacementService,
)
from .services import (
    LeaseResourceReservation,
    LeaseStateConflict,
    StaleRuntimeCommand,
    RuntimeLeaseService,
)


class RuntimeControlError(RuntimeError):
    """Runtime 控制面操作失败的通用异常。"""

    pass


class RuntimeImagePreparationPending(RuntimeControlError):
    """已准入镜像尚未就绪；此时未获取任何真实资源租约。"""


_OWNER_PLUGIN_ID = re.compile(r"^[a-z0-9][a-z0-9._-]{0,99}$")


@dataclass(frozen=True)
class _StartupObservation:
    """启动阶段观测：记录某一阶段的耗时，供网关侧可观测性使用。"""

    phase: str
    duration_seconds: float

    def __post_init__(self) -> None:
        """校验阶段名与耗时字段的合法性（有限值且处于 0-3600 秒）。"""
        if self.phase not in {"placement", "lease"}:
            raise RuntimeControlError("Runtime startup phase is invalid")
        if (
            isinstance(self.duration_seconds, bool)
            or not isinstance(self.duration_seconds, (int, float))
            or not math.isfinite(float(self.duration_seconds))
            or not 0 <= self.duration_seconds <= 3600
        ):
            raise RuntimeControlError("Runtime startup duration is invalid")

    def to_dict(self) -> dict[str, object]:
        """序列化为可 JSON 传输的字典。"""
        return {
            "phase": self.phase,
            "duration_seconds": float(self.duration_seconds),
        }


@dataclass(frozen=True)
class RuntimeBindingSummary:
    """Runtime 绑定摘要：资源、放置、租约与栅栏绑定的当前状态快照。"""

    resource_id: str
    placement_id: str
    lease_id: str
    fencing_epoch: int
    placement_version: int
    state: str
    expires_at: str

    def to_dict(self) -> dict[str, object]:
        """序列化为可 JSON 传输的字典。"""
        return {
            "resource_id": self.resource_id,
            "placement_id": self.placement_id,
            "lease_id": self.lease_id,
            "fencing_epoch": self.fencing_epoch,
            "placement_version": self.placement_version,
            "state": self.state,
            "expires_at": self.expires_at,
        }


@dataclass(frozen=True)
class RuntimeStopSummary:
    """Runtime 停止结果摘要：包含停止状态、未保存风险与错误码。"""

    resource_id: str
    placement_id: str
    lease_id: str
    fencing_epoch: int
    placement_version: int
    state: str
    expires_at: str
    forced_with_unsaved_risk: bool
    error_code: str | None = None

    def to_dict(self) -> dict[str, object]:
        """序列化为可 JSON 传输的字典；error_code 为空时省略该键。"""
        return {
            "resource_id": self.resource_id,
            "placement_id": self.placement_id,
            "lease_id": self.lease_id,
            "fencing_epoch": self.fencing_epoch,
            "placement_version": self.placement_version,
            "state": self.state,
            "expires_at": self.expires_at,
            "forced_with_unsaved_risk": self.forced_with_unsaved_risk,
            **({"error_code": self.error_code} if self.error_code is not None else {}),
        }


class RuntimeControlService:
    """Runtime 控制服务：编排启动/停止/续租/取消的完整生命周期。

    依赖注入网关客户端、放置服务与租约服务；所有写操作以幂等键、
    启动栅栏与隔离代次保证并发安全与崩溃可恢复。
    """

    def __init__(
        self,
        *,
        gateway_client,
        placement_service: RuntimePlacementService | None = None,
        lease_service: RuntimeLeaseService | None = None,
        clock: Callable[[], datetime] = timezone.now,
        gateway_id: str = "resource-gateway",
        monotonic_clock: Callable[[], float] = time.monotonic,
        image_preparation_enabled: bool = False,
    ) -> None:
        """注入网关客户端、放置/租约服务与时钟；校验可调用性与布尔类型。"""
        if not callable(monotonic_clock):
            raise TypeError("monotonic_clock must be callable")
        self._gateway = gateway_client
        self._placements = placement_service or RuntimePlacementService()
        self._leases = lease_service or RuntimeLeaseService(clock=clock)
        self._clock = clock
        self._gateway_id = gateway_id
        self._monotonic = monotonic_clock
        if type(image_preparation_enabled) is not bool:
            raise TypeError("image preparation enablement must be boolean")
        self._image_preparation_enabled = image_preparation_enabled

    @staticmethod
    def _locked_start_fence(*, owner: str, resource_id: str, request_id: str, idempotency_key: str, cancel: bool = False) -> tuple[RuntimeStartFence, bool, bool]:
        """锁定原始启动请求身份并串行化准备、派发与取消。"""
        if type(idempotency_key) is not str or re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9:._-]{0,127}', idempotency_key) is None:
            raise ValueError('runtime start idempotency key is invalid')
        try:
            with transaction.atomic():
                _, created = RuntimeStartFence.objects.get_or_create(owner_plugin_id=owner, request_id=request_id,
                    defaults={'resource_id': resource_id, 'idempotency_key': idempotency_key, 'start_dispatched': cancel})
        except IntegrityError as exc:
            raise RuntimeControlError('Runtime start fence identity differs') from exc
        fence = RuntimeStartFence.objects.select_for_update().get(owner_plugin_id=owner, request_id=request_id)
        if str(fence.resource_id) != resource_id or fence.idempotency_key != idempotency_key:
            raise RuntimeControlError('Runtime start fence identity differs')
        changed = cancel and not fence.cancelled
        if changed:
            fence.cancelled = True
            fence.save(update_fields=['cancelled', 'updated_at'])
        if not cancel and fence.cancelled:
            raise RuntimeControlError('Runtime start request was cancelled')
        return fence, changed, created

    def cancel_start(self, *, owner_plugin_id: str, resource_id: str, request_id: str,
        idempotency_key: str, actor_user_id: int | None = None) -> dict[str, object]:
        """取消调用方拥有的原启动请求，并保留未证实回收的分配。"""
        owner = _owner_plugin_id(owner_plugin_id)
        resource_id = _uuid(resource_id, 'resource_id')
        request_id = _uuid(request_id, 'request_id')
        if actor_user_id is not None and (type(actor_user_id) is not int or actor_user_id < 1):
            raise ValueError('runtime cancellation actor is invalid')
        with transaction.atomic():
            fence, changed, _ = self._locked_start_fence(owner=owner, resource_id=resource_id, request_id=request_id, idempotency_key=idempotency_key, cancel=True)
            lease = RuntimeLease.objects.select_related('placement', 'host').filter(idempotency_key=idempotency_key).first()
            if lease is not None and (
                lease.placement.owner_plugin_id != owner or str(lease.resource_id) != resource_id
                or lease.runtime_id != f'runtime-{uuid.uuid5(uuid.NAMESPACE_URL, request_id).hex}'
            ):
                raise RuntimeControlError('Runtime cancellation start identity differs')
            if lease is not None and lease.state == RuntimeLeaseState.ACQUIRING and not fence.start_dispatched:
                lease = self._leases.release(lease_id=str(lease.id), fencing_epoch=lease.fencing_epoch,
                    placement_version=lease.placement_version, reason='lease_lost')
            if changed:
                from src.apps.core.audit.actions import write_registered_audit
                from src.apps.audit.repositories.audit_repository import AuditRepository

                record = write_registered_audit(action_id='runtime.start.cancelled', actor=actor_user_id,
                    payload={'owner_plugin_id': owner, 'resource_id': resource_id, 'request_id': request_id},
                    publish=False)
                AuditRepository.create_operation(record)
        if lease is not None and lease.state in {RuntimeLeaseState.ACTIVE, RuntimeLeaseState.REVOKING}:
            self.stop(owner_plugin_id=owner, resource_id=resource_id, request_id=request_id,
                idempotency_key=f'cancel-start:{request_id}', lease_id=str(lease.id),
                fencing_epoch=lease.fencing_epoch, placement_version=lease.placement_version,
                grace_seconds=0, reason=lease.release_reason if lease.state == RuntimeLeaseState.REVOKING else 'lease_lost')
            lease.refresh_from_db()
        return {
            'resource_id': resource_id, 'request_id': request_id,
            'state': 'cancelled' if lease is None or lease.state == RuntimeLeaseState.RELEASED else 'pending',
            'lease_id': str(lease.id) if lease is not None else None,
            'fencing_epoch': lease.fencing_epoch if lease is not None else 0,
            'placement_version': lease.placement_version if lease is not None else 0,
            'forced_with_unsaved_risk': bool(lease.forced_with_unsaved_risk) if lease is not None else False,
        }

    @staticmethod
    def _mark_start_dispatched(*, owner: str, resource_id: str, request_id: str, idempotency_key: str, lease_id: str) -> None:
        """外部派发前持久标记原请求可能已创建运行时。"""
        with transaction.atomic():
            fence, _, _ = RuntimeControlService._locked_start_fence(owner=owner, resource_id=resource_id,
                request_id=request_id, idempotency_key=idempotency_key)
            current = RuntimeLease.objects.select_for_update().get(pk=lease_id)
            if current.state not in {RuntimeLeaseState.ACQUIRING, RuntimeLeaseState.ACTIVE}:
                raise RuntimeControlError('Runtime start lease is terminal')
            if not fence.start_dispatched:
                fence.start_dispatched = True
                fence.save(update_fields=['start_dispatched', 'updated_at'])

    def prepare(
        self,
        *,
        owner_plugin_id: str,
        pool_id: str,
        request_id: str,
        idempotency_key: str,
        spec_value: object,
    ) -> RuntimeBindingSummary:
        """准备运行时绑定（放置 + 租约），仅返回绑定摘要。"""
        summary, _ = self._prepare(
            owner_plugin_id=owner_plugin_id,
            pool_id=pool_id,
            request_id=request_id,
            idempotency_key=idempotency_key,
            spec_value=spec_value,
        )
        return summary

    def _prepare(
        self,
        *,
        owner_plugin_id: str,
        pool_id: str,
        request_id: str,
        idempotency_key: str,
        spec_value: object,
    ) -> tuple[RuntimeBindingSummary, tuple[_StartupObservation, ...]]:
        """幂等准备运行时绑定：复用已有租约或新建放置与租约，
        返回绑定摘要与各启动阶段耗时观测。
        """
        owner = _owner_plugin_id(owner_plugin_id)
        spec = parse_runtime_spec(spec_value)
        normalized_request_id = _uuid(request_id, "request_id")
        normalized_pool_id = _uuid(pool_id, "pool_id")
        spec_payload = spec.to_dict()
        spec_sha256 = _canonical_sha256(spec_payload)
        runtime_id = f"runtime-{uuid.uuid5(uuid.NAMESPACE_URL, normalized_request_id).hex}"
        reservation = LeaseResourceReservation(
            cpu_millicores=spec.resources.cpu_millicores,
            memory_bytes=spec.resources.memory_max_bytes,
            disk_bytes=spec.volume.bytes_logical_limit,
        )

        warmed_placement = self._prepare_image_before_lease(owner=owner, pool_id=normalized_pool_id,
            request_id=normalized_request_id, idempotency_key=idempotency_key, spec=spec, reservation=reservation)
        with transaction.atomic():
            fence, _, fence_created = self._locked_start_fence(owner=owner, resource_id=spec.resource_id,
                request_id=normalized_request_id, idempotency_key=idempotency_key)
            placement_started = float(self._monotonic())
            repeated = RuntimeLease.objects.select_related(
                "placement", "host"
            ).filter(idempotency_key=idempotency_key).first()
            lookup_duration = max(0.0, float(self._monotonic()) - placement_started)
            if repeated is not None:
                if fence_created:
                    fence.start_dispatched = True
                    fence.save(update_fields=['start_dispatched', 'updated_at'])
                self._assert_repeated_start(
                    repeated,
                    owner_plugin_id=owner,
                    resource_id=spec.resource_id,
                    pool_id=normalized_pool_id,
                    spec_sha256=spec_sha256,
                    runtime_id=runtime_id,
                    reservation=reservation,
                )
                if repeated.state == RuntimeLeaseState.ACTIVE:
                    return _summary(repeated), (
                        _StartupObservation("placement", lookup_duration),
                        _StartupObservation("lease", 0.0),
                    )
                if repeated.state != RuntimeLeaseState.ACQUIRING:
                    raise RuntimeControlError(
                        "Runtime start idempotency key is terminal"
                    )
                placement = repeated.placement
                lease = repeated
                observations = (
                    _StartupObservation("placement", lookup_duration),
                    _StartupObservation("lease", 0.0),
                )
            else:
                placement = self._ensure_placement(
                    owner_plugin_id=owner,
                    pool_id=normalized_pool_id,
                    spec=spec,
                    reservation=reservation,
                )
                if self._image_preparation_enabled and placement.pool.pre_pull_images:
                    if warmed_placement != (str(placement.id), str(placement.host_id), str(placement.host_instance_id)):
                        raise RuntimeImagePreparationPending("Runtime image preparation requires the current placement")
                placement_duration = max(
                    0.0,
                    float(self._monotonic()) - placement_started,
                )
                lease_started = float(self._monotonic())
                lease = self._leases.acquire(
                    resource_id=spec.resource_id,
                    placement_id=str(placement.id),
                    holder_gateway_id=self._gateway_id,
                    idempotency_key=idempotency_key,
                    spec_sha256=spec_sha256,
                    reservation=reservation,
                    runtime_id=runtime_id,
                ).lease
                lease_duration = max(0.0, float(self._monotonic()) - lease_started)
                observations = (
                    _StartupObservation("placement", placement_duration),
                    _StartupObservation("lease", lease_duration),
                )

            return _summary(lease), observations

    def _prepare_image_before_lease(self, *, owner: str, pool_id: str, request_id: str,
                                    idempotency_key: str, spec, reservation):
        """在获取租约前预热镜像缓存（仅对开启预拉取的 Pool 生效）。

        Returns:
            预热成功时返回放置身份三元组，否则返回 None。

        Raises:
            RuntimeImagePreparationPending: 镜像准备不可用或尚未完成。
            RuntimeControlError: 镜像准备未通过策略校验。
        """
        if not self._image_preparation_enabled:
            return None
        pool_pre_pull = RuntimePool.objects.filter(pk=pool_id).values_list("pre_pull_images", flat=True).first()
        if pool_pre_pull is not True:
            return None
        # Persist only the existing placement anchor and start fence. Never hold
        # database locks across the remote cache query, or reserve a CPU/GPU/disk
        # lease before a verified image cache result.
        with transaction.atomic():
            self._locked_start_fence(owner=owner, resource_id=spec.resource_id,
                request_id=request_id, idempotency_key=idempotency_key)
            if RuntimeLease.objects.filter(idempotency_key=idempotency_key).exists():
                return None  # Existing acquiring/active lease is revalidated below.
            placement = self._ensure_placement(owner_plugin_id=owner, pool_id=pool_id, spec=spec, reservation=reservation)
            if not placement.pool.pre_pull_images:
                return None
            from .registry import _canonical_architecture
            identity = (str(placement.id), str(placement.host_id), str(placement.host_instance_id))
            payload = {"host_id": identity[1], "host_instance_id": identity[2], "request_id": str(uuid.uuid4()),
                "image_digest": spec.image_digest, "architecture": _canonical_architecture(placement.architecture)}
        try:
            result = self._gateway.prepare_image(payload)
        except GatewayControlError as error:
            raise RuntimeImagePreparationPending("Runtime image preparation is unavailable") from error
        # _ensure_placement already checked exact owner/pool/arch admission;
        # repeat this placement + admission check in the lease transaction.
        if result.get("state") == "ready" and all(result.get(key) == val for key, val in payload.items()):
            return identity
        if result.get("state") == "failed" and result.get("error_code") in {
                "image_prepare_architecture_mismatch", "image_prepare_digest_mismatch", "image_prepare_reference_denied",
                "image_prepare_digest_invalid", "image_prepare_inspect_invalid"}:
            raise RuntimeControlError("Runtime image preparation failed policy verification")
        raise RuntimeImagePreparationPending("Runtime image preparation has not completed")

    def start(
        self,
        *,
        owner_plugin_id: str,
        pool_id: str,
        request_id: str,
        idempotency_key: str,
        spec_value: object,
        resolve_secret: Callable[[str], bytes],
    ) -> RuntimeBindingSummary:
        """启动运行时：准备绑定、解析密钥、派发网关启动命令并激活租约。

        密钥解析失败时释放租约后重新抛出；派发前先持久标记启动栅栏。
        """
        panel_start_started = float(self._monotonic())
        spec = parse_runtime_spec(spec_value)
        prepared, startup_observations = self._prepare(
            owner_plugin_id=owner_plugin_id,
            pool_id=pool_id,
            request_id=request_id,
            idempotency_key=idempotency_key,
            spec_value=spec.to_dict(),
        )
        if prepared.state == RuntimeLeaseState.ACTIVE:
            lease = RuntimeLease.objects.filter(pk=prepared.lease_id).first()
            if lease is None:
                raise RuntimeControlError("Runtime lease is unavailable")
            return _summary(lease)
        lease = RuntimeLease.objects.select_related(
            "placement", "host"
        ).filter(pk=prepared.lease_id).first()
        if lease is None or lease.state != RuntimeLeaseState.ACQUIRING:
            raise RuntimeControlError("Prepared Runtime lease is unavailable")
        placement = lease.placement
        normalized_request_id = _uuid(request_id, "request_id")
        spec_payload = spec.to_dict()
        spec_sha256 = _canonical_sha256(spec_payload)
        runtime_id = f"runtime-{uuid.uuid5(uuid.NAMESPACE_URL, normalized_request_id).hex}"

        command = self._start_command(
            request_id=normalized_request_id,
            idempotency_key=idempotency_key,
            lease=lease,
            spec=spec,
            spec_sha256=spec_sha256,
            require_cached_image=self._image_preparation_enabled and placement.pool.pre_pull_images,
        )
        try:
            secret_values = {}
            for item in spec.secret_files:
                if item.secret_ref.startswith("resource-secret://package-proxy/"):
                    from src.apps.package_proxy.services.runtime_sessions import resolve_runtime_pip_netrc
                    value = resolve_runtime_pip_netrc(item=item, lease=lease, spec=spec,
                        owner=owner_plugin_id, request_id=normalized_request_id)
                else:
                    value = resolve_secret(item.secret_ref)
                secret_values[item.secret_ref] = _secret_value(value)
            if sum(len(value) for value in secret_values.values()) > 32 * 1024:
                raise ValueError("Runtime secret values exceed total size")
        except Exception:
            with transaction.atomic():
                fence = RuntimeStartFence.objects.select_for_update().get(owner_plugin_id=owner_plugin_id, request_id=normalized_request_id)
                current = RuntimeLease.objects.select_for_update().get(pk=lease.id)
                if not fence.start_dispatched and current.state == RuntimeLeaseState.ACQUIRING:
                    self._leases.release(
                        lease_id=str(lease.id), fencing_epoch=lease.fencing_epoch,
                        placement_version=lease.placement_version, reason="secret_resolution_failed",
                    )
            raise
        self._mark_start_dispatched(owner=owner_plugin_id, resource_id=spec.resource_id,
            request_id=normalized_request_id, idempotency_key=idempotency_key, lease_id=str(lease.id))
        self._gateway.start(
            {
                "command": _start_command_payload(command),
                "route": _route_publish_payload(command, placement),
                "secret_values_base64": {
                    key: base64.b64encode(value).decode("ascii")
                    for key, value in secret_values.items()
                },
                "observability": {
                    "startup_phases": [
                        item.to_dict() for item in startup_observations
                    ],
                    "cache": [],
                    "panel_elapsed_seconds": max(
                        0.0,
                        float(self._monotonic()) - panel_start_started,
                    ),
                },
            }
        )
        with transaction.atomic():
            self._locked_start_fence(owner=owner_plugin_id, resource_id=spec.resource_id,
                request_id=normalized_request_id, idempotency_key=idempotency_key)
            activated = self._leases.activate(
                lease_id=str(lease.id),
                fencing_epoch=lease.fencing_epoch,
                placement_version=lease.placement_version,
                runtime_id=runtime_id,
            )
        return _summary(activated)

    def _ensure_placement(
        self, *, owner_plugin_id: str, pool_id: str, spec, reservation
    ):
        """确保资源在 Pool 内存在当前放置；按允许的架构目录逐一尝试。

        Raises:
            RuntimeControlError: Pool 架构目录非法。
            NoEligibleRuntimeHost: 所有架构均无合格宿主。
        """
        current = RuntimePlacement.objects.filter(
            resource_id=spec.resource_id,
            is_current=True,
        ).only("architecture").first()
        if current is not None:
            architectures = (current.architecture,)
        else:
            pool = RuntimePool.objects.filter(pk=pool_id).only(
                "architectures"
            ).first()
            if (
                pool is None
                or not isinstance(pool.architectures, list)
                or not pool.architectures
                or len(pool.architectures) > 8
            ):
                raise RuntimeControlError(
                    "Runtime Pool architecture catalog is invalid"
                )
            architectures = tuple(str(item) for item in pool.architectures)
        last_error = None
        for architecture in architectures:
            requirement = RuntimePlacementRequirement(
                resource_id=spec.resource_id,
                image_digest=spec.image_digest,
                architecture=architecture,
                storage_mode=spec.volume.storage_mode,
                cpu_millicores=reservation.cpu_millicores,
                memory_bytes=reservation.memory_bytes,
                disk_bytes=reservation.disk_bytes,
            )
            try:
                return self._placements.ensure_placement(
                    owner_plugin_id=owner_plugin_id,
                    pool_id=pool_id,
                    requirement=requirement,
                    storage_location_ref=spec.volume.volume_ref,
                    now=self._clock(),
                ).placement
            except NoEligibleRuntimeHost as exc:
                last_error = exc
        raise NoEligibleRuntimeHost(
            "Runtime Pool has no eligible host for any allowed architecture"
        ) from last_error

    def stop(
        self,
        *,
        owner_plugin_id: str,
        request_id: str,
        idempotency_key: str,
        resource_id: str,
        lease_id: str,
        fencing_epoch: int,
        placement_version: int,
        grace_seconds: int,
        reason: str,
    ) -> RuntimeStopSummary:
        """停止运行时：校验租约归属与绑定新鲜度，经网关停止后释放租约。

        网关因保存保护拒绝停止时恢复租约状态并返回错误码摘要。

        Raises:
            RuntimeControlError: 租约不可用、归属不符、绑定过期或结果非法。
            LeaseStateConflict: 租约状态不允许停止。
        """
        owner = _owner_plugin_id(owner_plugin_id)
        command = parse_runtime_stop_command(
            {
                "request_id": request_id,
                "idempotency_key": idempotency_key,
                "resource_id": resource_id,
                "lease_id": lease_id,
                "fencing_epoch": fencing_epoch,
                "placement_version": placement_version,
                "grace_seconds": grace_seconds,
                "reason": reason,
            }
        )
        lease = RuntimeLease.objects.select_related(
            "placement", "host"
        ).filter(pk=command.lease_id).first()
        if lease is None or str(lease.resource_id) != command.resource_id:
            raise RuntimeControlError("Runtime lease is unavailable")
        if lease.placement.owner_plugin_id != owner:
            raise RuntimeControlError("Runtime lease owner differs")
        if (
            lease.fencing_epoch != command.fencing_epoch
            or lease.placement_version != command.placement_version
        ):
            raise RuntimeControlError("Runtime stop binding is stale")
        if lease.state == RuntimeLeaseState.RELEASED:
            if lease.release_reason != reason:
                raise RuntimeControlError(
                    "Runtime stop idempotency reason differs"
                )
            return _stop_summary(
                lease,
                forced_with_unsaved_risk=lease.forced_with_unsaved_risk,
            )
        if lease.state == RuntimeLeaseState.ACTIVE:
            lease = self._leases.begin_revoke(
                lease_id=str(lease.id),
                fencing_epoch=lease.fencing_epoch,
                placement_version=lease.placement_version,
                reason=reason,
            )
        elif lease.state != RuntimeLeaseState.REVOKING:
            raise LeaseStateConflict(f"lease cannot stop from {lease.state}")
        try:
            gateway_result = self._gateway.stop(
                {
                    "command": _stop_command_payload(command),
                    "route": _route_revoke_payload(command),
                }
            )
        except GatewayControlError as error:
            if (
                error.status != 409
                or error.code != "runtime_stop_save_blocked"
                or reason not in {"user_requested", "idle_timeout"}
            ):
                raise
            restored = self._leases.restore_save_blocked_stop(
                lease_id=str(lease.id),
                fencing_epoch=command.fencing_epoch,
                placement_version=command.placement_version,
                reason=reason,
            )
            return _stop_summary(restored, forced_with_unsaved_risk=False, error_code=error.code)
        if (
            not isinstance(gateway_result, Mapping)
            or set(gateway_result) != {"status", "forced_with_unsaved_risk"}
            or gateway_result["status"] != "stopped"
            or not isinstance(gateway_result["forced_with_unsaved_risk"], bool)
        ):
            raise RuntimeControlError("Runtime stop result is invalid")
        released = self._leases.release(
            lease_id=str(lease.id),
            fencing_epoch=lease.fencing_epoch,
            placement_version=lease.placement_version,
            reason=reason,
            forced_with_unsaved_risk=gateway_result[
                "forced_with_unsaved_risk"
            ],
        )
        return _stop_summary(
            released,
            forced_with_unsaved_risk=gateway_result[
                "forced_with_unsaved_risk"
            ],
        )

    def notify_stop_imminent(
        self,
        *,
        owner_plugin_id: str,
        request_id: str,
        idempotency_key: str,
        resource_id: str,
        lease_id: str,
        fencing_epoch: int,
        placement_version: int,
        reason: str,
        countdown_seconds: int = 120,
    ) -> bool:
        """向 Runtime 扩展端推送 120 秒倒计时预警。

        :param owner_plugin_id: 所属插件 ID。
        :param request_id: 请求 ID。
        :param idempotency_key: 幂等键。
        :param resource_id: 资源 UUID。
        :param lease_id: 租约 UUID。
        :param fencing_epoch: 隔离代次。
        :param placement_version: 放置版本号。
        :param reason: 停止原因。
        :param countdown_seconds: 倒计时秒数（默认 120）。
        :returns: 扩展端是否收到预警。best-effort：Gateway / Agent 不可达
            时返回 False，不抛 LeaseStateConflict（不阻塞 reconcile）。
        """
        owner = _owner_plugin_id(owner_plugin_id)
        command = parse_runtime_stop_notice_command(
            {
                "request_id": request_id,
                "idempotency_key": idempotency_key,
                "resource_id": resource_id,
                "lease_id": lease_id,
                "fencing_epoch": fencing_epoch,
                "placement_version": placement_version,
                "countdown_seconds": countdown_seconds,
                "reason": reason,
                "cancellable": reason in {"idle_timeout", "user_requested"},
            }
        )
        lease = RuntimeLease.objects.select_related(
            "placement", "host"
        ).filter(pk=command.lease_id).first()
        if lease is None or str(lease.resource_id) != command.resource_id:
            raise RuntimeControlError("Runtime lease is unavailable")
        if lease.placement.owner_plugin_id != owner:
            raise RuntimeControlError("Runtime lease owner differs")
        if (
            lease.fencing_epoch != command.fencing_epoch
            or lease.placement_version != command.placement_version
        ):
            raise RuntimeControlError(
                "Runtime stop notice binding is stale"
            )
        if lease.state != RuntimeLeaseState.ACTIVE:
            # 已释放或正在撤销的租约：不再预警，返回 False（容错）。
            return False
        try:
            gateway_result = self._gateway.stop_notice(
                {
                    "host_id": str(lease.host_id),
                    "host_instance_id": str(lease.placement.host_instance_id),
                    "command": _stop_notice_command_payload(command),
                }
            )
        except Exception:
            # Gateway 不可达或 Agent 不可达：返回 False，不阻塞 reconcile。
            return False
        if (
            not isinstance(gateway_result, Mapping)
            or gateway_result.get("status") != "notified"
            or not isinstance(gateway_result.get("notified"), bool)
        ):
            return False
        return bool(gateway_result["notified"])

    def renew(
        self,
        *,
        owner_plugin_id: str,
        resource_id: str,
        lease_id: str,
        fencing_epoch: int,
        placement_version: int,
    ) -> RuntimeBindingSummary:
        """续租活跃租约：校验绑定、推进到期时间并经网关与租约服务双侧确认。

        Raises:
            RuntimeControlError: 绑定非法、租约不可用、归属不符或到期未推进。
        """
        owner = _owner_plugin_id(owner_plugin_id)
        normalized_resource_id = _uuid(resource_id, "resource_id")
        normalized_lease_id = _uuid(lease_id, "lease_id")
        if (
            isinstance(fencing_epoch, bool)
            or not isinstance(fencing_epoch, int)
            or fencing_epoch < 1
            or isinstance(placement_version, bool)
            or not isinstance(placement_version, int)
            or placement_version < 1
        ):
            raise RuntimeControlError("Runtime renewal binding is invalid")
        lease = RuntimeLease.objects.select_related("placement").filter(
            pk=normalized_lease_id
        ).first()
        if lease is None or str(lease.resource_id) != normalized_resource_id:
            raise RuntimeControlError("Runtime renewal lease is unavailable")
        if lease.placement.owner_plugin_id != owner:
            raise RuntimeControlError("Runtime renewal owner differs")
        if (
            lease.fencing_epoch != fencing_epoch
            or lease.placement_version != placement_version
        ):
            raise RuntimeControlError("Runtime renewal binding is stale")
        if lease.state != RuntimeLeaseState.ACTIVE:
            raise RuntimeControlError("Runtime renewal lease is not active")
        previous_expires_at = int(lease.expires_at.timestamp())
        renewed_at = max(self._clock(), lease.renewed_at + timedelta(seconds=1))
        proposed_expires_at = self._leases.renewal_expiry(renewed_at)
        expires_at = int(proposed_expires_at.timestamp())
        if expires_at <= previous_expires_at:
            raise RuntimeControlError(
                "Runtime renewal expiry did not advance"
            )
        self._gateway.renew(
            {
                "resource_id": normalized_resource_id,
                "lease_id": normalized_lease_id,
                "fencing_epoch": fencing_epoch,
                "placement_version": placement_version,
                "previous_expires_at": previous_expires_at,
                "expires_at": expires_at,
            }
        )
        try:
            renewed = self._leases.renew(
                lease_id=normalized_lease_id,
                fencing_epoch=fencing_epoch,
                placement_version=placement_version,
                now=renewed_at,
            )
        except (LeaseStateConflict, StaleRuntimeCommand) as error:
            raise RuntimeControlError("Runtime renewal binding is stale") from error
        if renewed.expires_at != proposed_expires_at:
            raise RuntimeControlError(
                "Runtime renewal expiry differs from proposal"
            )
        return _summary(renewed)

    @staticmethod
    def _start_command(
        *,
        request_id: str,
        idempotency_key: str,
        lease: RuntimeLease,
        spec,
        spec_sha256: str,
        require_cached_image: bool = False,
    ) -> RuntimeStartCommand:
        """由租约与规格构造网关启动命令 DTO。"""
        return RuntimeStartCommand(
            request_id=request_id,
            idempotency_key=idempotency_key,
            lease=RuntimeLeaseContract(
                lease_id=str(lease.id),
                resource_id=str(lease.resource_id),
                placement_id=str(lease.placement_id),
                placement_version=int(lease.placement_version),
                host_id=str(lease.host_id),
                runtime_id=str(lease.runtime_id),
                holder_gateway_id=str(lease.holder_gateway_id),
                fencing_epoch=int(lease.fencing_epoch),
                state=str(lease.state),
                issued_at=int(lease.issued_at.timestamp()),
                renewed_at=int(lease.renewed_at.timestamp()),
                expires_at=int(lease.expires_at.timestamp()),
                config_version=int(lease.config_version),
            ),
            spec=spec,
            spec_sha256=spec_sha256,
            require_cached_image=require_cached_image,
        )

    @staticmethod
    def _assert_repeated_start(
        lease: RuntimeLease,
        *,
        owner_plugin_id: str,
        resource_id: str,
        pool_id: str,
        spec_sha256: str,
        runtime_id: str,
        reservation: LeaseResourceReservation,
    ) -> None:
        """断言重复启动请求与原租约的归属、资源、规格摘要及资源预留一致。

        Raises:
            RuntimeControlError: 幂等键对应的输入与已有租约不一致。
        """
        if lease.placement.owner_plugin_id != owner_plugin_id:
            raise RuntimeControlError(
                "Runtime start idempotency owner differs"
            )
        if (
            str(lease.resource_id) != resource_id
            or str(lease.placement.pool_id) != pool_id
            or lease.spec_sha256 != spec_sha256
            or lease.runtime_id != runtime_id
            or lease.allocated_cpu_millicores != reservation.cpu_millicores
            or lease.allocated_memory_bytes != reservation.memory_bytes
            or lease.allocated_disk_bytes != reservation.disk_bytes
        ):
            raise RuntimeControlError(
                "Runtime start idempotency input differs"
            )


def _uuid(value: object, field: str) -> str:
    """校验并规范化 UUID 字符串；非规范形式拒绝。

    Raises:
        ValueError: 值不是 UUID 或非规范化写法。
    """
    try:
        normalized = str(uuid.UUID(str(value)))
    except (AttributeError, TypeError, ValueError) as exc:
        raise ValueError(f"{field} must be a UUID") from exc
    if normalized != value:
        raise ValueError(f"{field} must be canonical")
    return normalized


def _owner_plugin_id(value: object) -> str:
    """校验所属插件 ID 的格式合法性。

    Raises:
        ValueError: 值不是字符串或不匹配命名规则。
    """
    if not isinstance(value, str) or not _OWNER_PLUGIN_ID.fullmatch(value):
        raise ValueError("owner_plugin_id is invalid")
    return value


def _canonical_sha256(value: Mapping[str, object]) -> str:
    """对映射做规范化 JSON 序列化后计算 SHA-256 摘要。"""
    encoded = json.dumps(
        dict(value), ensure_ascii=False, separators=(",", ":"), sort_keys=True
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _secret_value(value: object) -> bytes:
    """校验密钥值为非空 bytes 且不超过 16 KiB。

    Raises:
        ValueError: 值类型、长度不合法。
    """
    if not isinstance(value, bytes) or not value or len(value) > 16 * 1024:
        raise ValueError("Runtime secret value is invalid")
    return value


def _summary(
    lease: RuntimeLease,
    *,
    state: str | None = None,
) -> RuntimeBindingSummary:
    """由租约模型构造绑定摘要；state 参数可覆盖展示状态。"""
    return RuntimeBindingSummary(
        resource_id=str(lease.resource_id),
        placement_id=str(lease.placement_id),
        lease_id=str(lease.id),
        fencing_epoch=int(lease.fencing_epoch),
        placement_version=int(lease.placement_version),
        state=state or str(lease.state),
        expires_at=lease.expires_at.isoformat(),
    )


def _stop_summary(
    lease: RuntimeLease,
    *,
    forced_with_unsaved_risk: bool,
    error_code: str | None = None,
) -> RuntimeStopSummary:
    """由租约模型构造停止摘要；保存保护场景下状态保持 running。"""
    return RuntimeStopSummary(
        resource_id=str(lease.resource_id),
        placement_id=str(lease.placement_id),
        lease_id=str(lease.id),
        fencing_epoch=int(lease.fencing_epoch),
        placement_version=int(lease.placement_version),
        state="running" if error_code == "runtime_stop_save_blocked" else "stopped",
        expires_at=lease.expires_at.isoformat(),
        forced_with_unsaved_risk=forced_with_unsaved_risk,
        error_code=error_code,
    )


def _start_command_payload(command: RuntimeStartCommand) -> dict[str, object]:
    """将启动命令序列化为网关请求 payload。"""
    return {
        "request_id": command.request_id,
        "idempotency_key": command.idempotency_key,
        "lease": command.lease.to_dict(),
        "spec": command.spec.to_dict(),
        "spec_sha256": command.spec_sha256,
        **({"require_cached_image": True} if command.require_cached_image else {}),
    }


def _stop_command_payload(command: RuntimeStopCommand) -> dict[str, object]:
    """将停止命令序列化为网关请求 payload。"""
    return {
        "request_id": command.request_id,
        "idempotency_key": command.idempotency_key,
        "lease_id": command.lease_id,
        "resource_id": command.resource_id,
        "placement_version": command.placement_version,
        "fencing_epoch": command.fencing_epoch,
        "grace_seconds": command.grace_seconds,
        "reason": command.reason,
    }


def _stop_notice_command_payload(command) -> dict[str, object]:
    """将 ``RuntimeStopNoticeCommand`` 序列化为 Gateway 请求 payload。

    :param command: ``RuntimeStopNoticeCommand`` 实例。
    :returns: 可 JSON 序列化的字典。
    """
    return {
        "request_id": command.request_id,
        "idempotency_key": command.idempotency_key,
        "lease_id": command.lease_id,
        "resource_id": command.resource_id,
        "placement_version": command.placement_version,
        "fencing_epoch": command.fencing_epoch,
        "countdown_seconds": command.countdown_seconds,
        "reason": command.reason,
        "cancellable": command.cancellable,
    }


def _route_publish_payload(command, placement) -> dict[str, object]:
    """构造路由发布 payload：由租约与放置信息生成反向隧道路由声明。"""
    digest = hashlib.sha256(command.idempotency_key.encode()).hexdigest()[:32]
    return {
        "schema_version": 1,
        "route_id": str(uuid.uuid5(uuid.NAMESPACE_URL, f"route:{command.lease.lease_id}")),
        "resource_id": command.spec.resource_id,
        "host_id": command.lease.host_id,
        "host_instance_id": str(placement.host_instance_id),
        "lease_id": command.lease.lease_id,
        "fencing_epoch": command.lease.fencing_epoch,
        "placement_id": command.lease.placement_id,
        "placement_version": command.lease.placement_version,
        "route_version": command.lease.fencing_epoch,
        "spec_sha256": command.spec_sha256,
        "endpoint_ref": str(placement.proxy_endpoint_ref),
        "transport": "reverse_tunnel",
        "idempotency_key": f"route-start:{digest}",
    }


def _route_revoke_payload(command: RuntimeStopCommand) -> dict[str, object]:
    """构造路由撤销 payload：安全更新/管理员强制之外统一映射为租约撤销。"""
    digest = hashlib.sha256(command.idempotency_key.encode()).hexdigest()[:32]
    return {
        "schema_version": 1,
        "resource_id": command.resource_id,
        "lease_id": command.lease_id,
        "fencing_epoch": command.fencing_epoch,
        "placement_version": command.placement_version,
        "route_version": command.fencing_epoch,
        "reason": (
            command.reason
            if command.reason in {"security_update", "admin_forced"}
            else "lease_revoked"
        ),
        "idempotency_key": f"route-stop:{digest}",
    }


__all__ = [
    "RuntimeBindingSummary",
    "RuntimeStopSummary",
    "RuntimeControlError",
    "RuntimeControlService",
]
