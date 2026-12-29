"""Runtime Host 心跳服务：校验并吸收主机心跳，刷新存活窗口与能力报告。"""

from __future__ import annotations

import datetime as dt
import re
import uuid
from collections.abc import Mapping

from django.db import transaction

from .contracts import RuntimeHostCapability, parse_runtime_host_capability
from .models import (
    RuntimeHostStatus,
    RuntimeHost,
    RuntimeHostCertificate,
)


_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
_FINGERPRINT = re.compile(r"^[0-9a-f]{64}$")
_FIELDS = frozenset(
    {
        "schema_version",
        "host_id",
        "host_instance_id",
        "agent_version",
        "agent_digest",
        "certificate_fingerprint_sha256",
        "certificate_serial",
        "observed_at",
    }
)


class RuntimeHostCapabilityReportStale(ValueError):
    """已认证但此前未被接受的能力报告超出了新鲜度窗口。"""


class RuntimeHostHeartbeatService:
    """Runtime Host 心跳处理服务。"""

    def __init__(
        self,
        *,
        clock=lambda: dt.datetime.now(dt.UTC),
        liveness_seconds: int = 90,
    ) -> None:
        """保存时钟与存活窗口；存活窗口必须为 30-300 秒的整数。

        Args:
            clock: 返回当前时间的可调用对象。
            liveness_seconds: 心跳存活窗口秒数。

        Raises:
            ValueError: 存活窗口不是 30-300 范围内的整数。
        """
        if (
            isinstance(liveness_seconds, bool)
            or not isinstance(liveness_seconds, int)
            or not 30 <= liveness_seconds <= 300
        ):
            raise ValueError("Runtime Host liveness window is invalid")
        self._clock = clock
        self._liveness_seconds = liveness_seconds

    def touch(self, value: Mapping[str, object]) -> dict[str, object]:
        """处理一次主机心跳：校验身份与证书后刷新存活时间，可选吸收能力报告。

        Args:
            value: 心跳载荷映射。

        Returns:
            接受确认字典（accepted 为 True）。

        Raises:
            ValueError: 时间戳过期、身份未知/不匹配、状态拒绝心跳、证书非活跃、
                能力身份或对抗性多租户能力不足、能力报告过期/来自未来/被取代。
            RuntimeHostCapabilityReportStale: 能力报告超出新鲜度窗口。
        """
        payload = self._parse(value)
        now = self._now()
        if abs(payload["observed_at"] - int(now.timestamp())) > 30:
            raise ValueError("Runtime Host heartbeat timestamp is stale")
        refresh_interval = dt.timedelta(seconds=self._liveness_seconds // 3)
        reserve = dt.timedelta(seconds=self._liveness_seconds) - refresh_interval
        recent = RuntimeHost.objects.filter(
            pk=payload["host_id"],
            last_seen_at__gt=now - refresh_interval,
            probe_expires_at__gt=now + reserve,
            runtime_certificates__host_instance_id=payload["host_instance_id"],
            runtime_certificates__fingerprint_sha256=payload["certificate_fingerprint_sha256"],
            runtime_certificates__certificate_serial=payload["certificate_serial"],
            runtime_certificates__state="active",
            runtime_certificates__expires_at__gt=now,
        ).first()
        if recent is not None and self._validate(recent, payload, now) is None:
            return {"accepted": True}
        with transaction.atomic():
            host = RuntimeHost.objects.select_for_update().filter(pk=payload["host_id"]).first()
            now = self._now()
            if abs(payload["observed_at"] - int(now.timestamp())) > 30:
                raise ValueError("Runtime Host heartbeat timestamp is stale")
            if host is None:
                raise ValueError("Runtime Host heartbeat identity is unknown")
            if not RuntimeHostCertificate.objects.filter(
                host=host,
                host_instance_id=host.host_instance_id,
                fingerprint_sha256=payload["certificate_fingerprint_sha256"],
                certificate_serial=payload["certificate_serial"],
                state="active",
                expires_at__gt=now,
            ).exists():
                raise ValueError("Runtime Host heartbeat certificate is not active")
            capability = self._validate(host, payload, now)
            if capability is None and host.last_seen_at and host.probe_expires_at and (
                host.last_seen_at > now - refresh_interval and host.probe_expires_at > now + reserve
            ):
                return {"accepted": True}
            host.last_seen_at = now
            host.probe_expires_at = now + dt.timedelta(seconds=self._liveness_seconds)
            fields = ["last_seen_at", "probe_expires_at", "updated_at"]
            if capability is not None:
                prior = host.capabilities if isinstance(host.capabilities, dict) else {}
                same_storage_epoch = (
                    prior.get("storage_backend") == capability.storage_backend
                    and prior.get("disk_quota_metric") == capability.disk_quota_metric
                    and prior.get("disk_hard_quota") == capability.disk_hard_quota
                    and prior.get("agent_digest") == capability.agent_digest
                    and host.capability_verified_at is not None)
                host.capabilities = capability.to_dict()
                if not same_storage_epoch:
                    host.capability_verified_at = dt.datetime.fromtimestamp(capability.reported_at, tz=dt.UTC)
                fields += ["capabilities", "capability_verified_at"]
            host.save(update_fields=fields)
        return {"accepted": True}

    @staticmethod
    def _validate(host: RuntimeHost, payload: Mapping[str, object], now: dt.datetime) -> RuntimeHostCapability | None:
        """校验心跳身份与能力声明。

        Args:
            host: 被校验的 Runtime Host。
            payload: 心跳载荷。
            now: 当前时间。

        Returns:
            解析后的能力声明；载荷不含 capability 时返回 None。

        Raises:
            ValueError: Host 状态拒绝心跳、身份元组或能力声明与登记不一致。
        """
        if host.status not in {RuntimeHostStatus.READY, RuntimeHostStatus.DRAINING}:
            raise ValueError("Runtime Host status rejects heartbeat")
        expected = (
            str(host.host_instance_id),
            host.agent_version,
            host.agent_digest,
            host.client_cert_sha256,
            host.certificate_serial,
        )
        supplied = (
            payload["host_instance_id"],
            payload["agent_version"],
            payload["agent_digest"],
            payload["certificate_fingerprint_sha256"],
            payload["certificate_serial"],
        )
        if supplied != expected:
            raise ValueError("Runtime Host heartbeat identity differs")
        if "capability" in payload:
            capability = parse_runtime_host_capability(payload["capability"])
            from .registry import _canonical_architecture
            if (capability.storage_backend is None or capability.host_id != str(host.id) or capability.host_instance_id != str(host.host_instance_id)
                    or capability.agent_digest != host.agent_digest or capability.agent_version != host.agent_version
                    or _canonical_architecture(capability.architecture) != _canonical_architecture(host.architecture)
                    or not set(host.storage_modes).issubset(capability.storage_modes)
                    or not capability.reverse_tunnel):
                raise ValueError("Runtime Host heartbeat capability identity differs")
            from .enrollment import RuntimeEnrollmentService
            if (RuntimeEnrollmentService._requires_hostile_multitenant(host)
                    and not capability.supports_hostile_multitenant):
                raise ValueError("Runtime Host heartbeat capability is insufficient for hostile pool")
            if capability.to_dict() != host.capabilities:
                # TLS Gateway 已认证该一次性 challenge 并在其已认证心跳中转发；
                # 只缓存新鲜报告，绝不把重复心跳变成一次新的探测。
                report_age = int(now.timestamp()) - capability.reported_at
                if report_age > 90:
                    raise RuntimeHostCapabilityReportStale("Runtime Host heartbeat capability report is stale")
                if report_age < -30:
                    raise ValueError("Runtime Host heartbeat capability report is from the future")
                previous = (host.capabilities.get("reported_at") if isinstance(host.capabilities, dict)
                            and host.capabilities.get("challenge") != "panel_local_bootstrap_verified_v1" else None)
                if type(previous) is int and previous > capability.reported_at:
                    raise ValueError("Runtime Host heartbeat capability report is superseded")
                return capability
        return None

    @staticmethod
    def _parse(value: Mapping[str, object]) -> dict[str, object]:
        """严格校验心跳载荷的字段集合、schema 版本与各身份字段格式。

        Args:
            value: 原始心跳载荷。

        Returns:
            校验通过的载荷字典。

        Raises:
            ValueError: 字段集合不合法、schema 版本错误、UUID/版本号/摘要/
                证书指纹/序列号/observed_at 格式非法。
        """
        if not isinstance(value, Mapping) or set(value) not in (_FIELDS, _FIELDS | {"capability"}):
            raise ValueError("Runtime Host heartbeat fields are invalid")
        payload = dict(value)
        if payload["schema_version"] != 1:
            raise ValueError("Runtime Host heartbeat schema is invalid")
        for field in ("host_id", "host_instance_id"):
            if not isinstance(payload[field], str):
                raise ValueError(f"Runtime Host heartbeat {field} is invalid")
            try:
                canonical = str(uuid.UUID(payload[field]))
            except ValueError as error:
                raise ValueError(
                    f"Runtime Host heartbeat {field} is invalid"
                ) from error
            if canonical != payload[field]:
                raise ValueError(f"Runtime Host heartbeat {field} is invalid")
        if (
            not isinstance(payload["agent_version"], str)
            or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", payload["agent_version"])
            or not isinstance(payload["agent_digest"], str)
            or not _DIGEST.fullmatch(payload["agent_digest"])
            or not isinstance(payload["certificate_fingerprint_sha256"], str)
            or not _FINGERPRINT.fullmatch(
                payload["certificate_fingerprint_sha256"]
            )
            or not isinstance(payload["certificate_serial"], str)
            or not re.fullmatch(r"[1-9][0-9]{0,79}", payload["certificate_serial"])
            or isinstance(payload["observed_at"], bool)
            or not isinstance(payload["observed_at"], int)
            or payload["observed_at"] < 1
        ):
            raise ValueError("Runtime Host heartbeat identity is invalid")
        return payload

    def _now(self) -> dt.datetime:
        """读取时钟并返回带时区的 UTC 当前时间。

        Returns:
            转换为 UTC 的当前时间。

        Raises:
            ValueError: 时钟返回值不是带时区的 datetime。
        """
        value = self._clock()
        if not isinstance(value, dt.datetime) or value.tzinfo is None:
            raise ValueError("Runtime Host heartbeat clock must be aware")
        return value.astimezone(dt.UTC)


__all__ = ["RuntimeHostHeartbeatService", "RuntimeHostCapabilityReportStale"]
