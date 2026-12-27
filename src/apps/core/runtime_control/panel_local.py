"""Panel 本地 Runtime 引导：校验证书/信任文档/镜像目录文件并持久化 Host、Pool 与证书状态。"""
from __future__ import annotations

import datetime as dt
import json
import re
import uuid
from dataclasses import dataclass
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from .pki import is_allowed_runtime_pki_public_key, verify_x509_certificate_signature
from cryptography.x509.oid import ExtendedKeyUsageOID
from django.core.exceptions import ValidationError
from django.db import transaction

from src.apps.core.audit.actions import write_registered_audit

from .contracts import parse_runtime_host_capability
from .models import (
    ACTIVE_LEASE_STATES,
    RuntimeHostKind,
    RuntimeHostStatus,
    RuntimeLease,
    RuntimePoolHealth,
    RuntimePoolTargetKind,
    RuntimeSecurityMode,
    RuntimeStorageMode,
    RuntimeHost,
    RuntimeHostCertificate,
    RuntimePool,
)


_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
_VERSION = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.-]+)?$")
_ARCHITECTURES = {"x86_64", "amd64", "arm64", "aarch64", "loongarch64", "loong64"}
_PANEL_LOCAL_POOL_NAMESPACE = uuid.UUID("cebc00b5-3bf0-4e52-a4b1-2df546a29870")


@dataclass(slots=True)
class PanelLocalRuntimeBootstrapConfig:
    """Panel 本地 Runtime 引导配置：证书文件、信任文档、镜像目录与容量声明。"""

    ca_certificate_file: Path
    agent_certificate_file: Path
    trusted_hosts_file: Path
    image_catalog_file: Path
    host_id: str
    host_instance_id: str
    architecture: str
    agent_version: str
    agent_digest: str
    allowed_agent_digests: frozenset[str]
    display_name: str
    pool_name: str
    cpu_capacity_millicores: int
    memory_capacity_bytes: int
    disk_capacity_bytes: int
    max_running: int
    max_starting: int

    def __post_init__(self) -> None:
        """校验引导配置各字段并归一化路径类型。

        Raises:
            ValueError: 任一字段校验失败（路径非绝对、UUID 非法、架构不支持、容量非正整数等）。
        """
        for field, value in (
            ("ca_certificate_file", self.ca_certificate_file),
            ("agent_certificate_file", self.agent_certificate_file),
            ("trusted_hosts_file", self.trusted_hosts_file),
            ("image_catalog_file", self.image_catalog_file),
        ):
            path = Path(value)
            if not path.is_absolute():
                raise ValueError(f"{field} must be absolute")
        self.ca_certificate_file = Path(self.ca_certificate_file)
        self.agent_certificate_file = Path(self.agent_certificate_file)
        self.trusted_hosts_file = Path(self.trusted_hosts_file)
        self.image_catalog_file = Path(self.image_catalog_file)
        for field, value in (
            ("host_id", self.host_id),
            ("host_instance_id", self.host_instance_id),
        ):
            try:
                canonical = str(uuid.UUID(value))
            except (AttributeError, TypeError, ValueError) as error:
                raise ValueError(f"{field} is invalid") from error
            if canonical != value:
                raise ValueError(f"{field} is invalid")
        if self.architecture not in _ARCHITECTURES:
            raise ValueError("architecture is unsupported")
        if not _VERSION.fullmatch(self.agent_version):
            raise ValueError("agent_version is invalid")
        if not _DIGEST.fullmatch(self.agent_digest):
            raise ValueError("agent_digest is invalid")
        if (
            not isinstance(self.allowed_agent_digests, frozenset)
            or not self.allowed_agent_digests
            or any(
                not isinstance(value, str) or not _DIGEST.fullmatch(value)
                for value in self.allowed_agent_digests
            )
            or self.agent_digest not in self.allowed_agent_digests
        ):
            raise ValueError("allowed_agent_digests is invalid")
        for field, value in (
            ("display_name", self.display_name),
            ("pool_name", self.pool_name),
        ):
            if not isinstance(value, str) or value != value.strip() or not 1 <= len(value) <= 100:
                raise ValueError(f"{field} is invalid")
        for field, value in (
            ("cpu_capacity_millicores", self.cpu_capacity_millicores),
            ("memory_capacity_bytes", self.memory_capacity_bytes),
            ("disk_capacity_bytes", self.disk_capacity_bytes),
            ("max_running", self.max_running),
            ("max_starting", self.max_starting),
        ):
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError(f"{field} must be positive")


@dataclass(frozen=True)
class _ValidatedPanelLocalIdentity:
    """校验通过的 Panel 本地身份信息：证书指纹、序列号、有效期、镜像摘要与能力声明。"""

    fingerprint_sha256: str
    certificate_serial: str
    certificate_issued_at: dt.datetime
    certificate_expires_at: dt.datetime
    image_digests: tuple[str, ...]
    capability: dict[str, object]


class PanelLocalRuntimeBootstrapService:
    """Panel 本地 Runtime 引导服务：校验静态身份材料并持久化 Host、Pool 与证书记录。"""

    def __init__(self, *, clock=lambda: dt.datetime.now(dt.UTC)) -> None:
        """初始化服务并注入时钟工厂（默认返回当前 UTC 时间）。"""
        self._clock = clock

    def sync(self, config: PanelLocalRuntimeBootstrapConfig) -> dict[str, object]:
        """校验引导配置并持久化 Panel 本地 Runtime 身份。

        Args:
            config: 引导配置。

        Returns:
            持久化结果摘要（host_id、pool_id 与各项创建/轮换标记）。

        Raises:
            TypeError: config 不是 PanelLocalRuntimeBootstrapConfig 类型。
            ValueError: 文件、证书、信任文档或数据库身份校验失败。
        """
        if not isinstance(config, PanelLocalRuntimeBootstrapConfig):
            raise TypeError("Panel-local Runtime bootstrap config is invalid")
        now = self._now()
        identity = self._validate_files(config, now=now)
        return self._persist(config, identity=identity, now=now)

    def _validate_files(
        self,
        config: PanelLocalRuntimeBootstrapConfig,
        *,
        now: dt.datetime,
    ) -> _ValidatedPanelLocalIdentity:
        """校验证书、信任文档与镜像目录文件，提取校验后的身份信息。

        Args:
            config: 引导配置。
            now: 当前时间（时感知）。

        Returns:
            校验通过的身份信息。

        Raises:
            ValueError: 文件不合法，或证书链、SPIFFE 身份、指纹、序列号与信任文档不一致。
        """
        ca_bytes = self._read_regular(config.ca_certificate_file, maximum=64 * 1024)
        agent_bytes = self._read_regular(config.agent_certificate_file, maximum=64 * 1024)
        trust = self._read_json(config.trusted_hosts_file, maximum=64 * 1024)
        catalog = self._read_json(config.image_catalog_file, maximum=1024 * 1024)

        if (
            not isinstance(trust, dict)
            or set(trust) != {"schema_version", "hosts"}
            or trust["schema_version"] != 1
            or not isinstance(trust["hosts"], list)
            or len(trust["hosts"]) != 1
        ):
            raise ValueError("Panel-local Runtime trust document is invalid")
        trusted = trust["hosts"][0]
        trusted_fields = {
            "host_id",
            "host_instance_id",
            "certificate_fingerprint_sha256",
            "certificate_serial",
            "status",
        }
        if not isinstance(trusted, dict) or set(trusted) != trusted_fields:
            raise ValueError("Panel-local Runtime trust entry is invalid")
        if (
            trusted["host_id"] != config.host_id
            or trusted["host_instance_id"] != config.host_instance_id
            or trusted["status"] != "ready"
        ):
            raise ValueError("Panel-local Runtime trust identity differs")

        try:
            ca = x509.load_pem_x509_certificate(ca_bytes)
            certificate = x509.load_pem_x509_certificate(agent_bytes)
        except ValueError as error:
            raise ValueError("Panel-local Runtime certificate is invalid") from error
        if not is_allowed_runtime_pki_public_key(ca.public_key()):
            raise ValueError("Panel-local Runtime CA key type is invalid")
        try:
            ca_constraints = ca.extensions.get_extension_for_class(x509.BasicConstraints).value
        except x509.ExtensionNotFound as error:
            raise ValueError("Panel-local Runtime CA constraints are missing") from error
        if not ca_constraints.ca or certificate.issuer != ca.subject:
            raise ValueError("Panel-local Runtime certificate issuer differs")
        try:
            verify_x509_certificate_signature(ca.public_key(), certificate)
        except Exception as error:
            raise ValueError("Panel-local Runtime certificate signature is invalid") from error
        try:
            eku = certificate.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
            san = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        except x509.ExtensionNotFound as error:
            raise ValueError("Panel-local Runtime certificate extensions are incomplete") from error
        expected_uri = (
            "spiffe://tenon/runtime/host/"
            f"{config.host_id}/instance/{config.host_instance_id}"
        )
        if eku != x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]) or san.get_values_for_type(
            x509.UniformResourceIdentifier
        ) != [expected_uri]:
            raise ValueError("Panel-local Runtime certificate identity differs")
        issued_at = certificate.not_valid_before_utc
        expires_at = certificate.not_valid_after_utc
        if issued_at > now or expires_at <= now:
            raise ValueError("Panel-local Runtime certificate is not currently valid")
        fingerprint = certificate.fingerprint(hashes.SHA256()).hex()
        serial = str(certificate.serial_number)
        if trusted["certificate_fingerprint_sha256"] != fingerprint:
            raise ValueError("Panel-local Runtime certificate fingerprint differs")
        if trusted["certificate_serial"] != serial:
            raise ValueError("Panel-local Runtime certificate serial differs")

        image_digests = self._parse_catalog(catalog)
        capability = parse_runtime_host_capability(
            {
                "schema_version": 1,
                "contract": "runtime.v1",
                "host_id": config.host_id,
                "host_instance_id": config.host_instance_id,
                "agent_version": config.agent_version,
                "agent_digest": config.agent_digest,
                "architecture": config.architecture,
                "challenge": "panel_local_bootstrap_verified_v1",
                "reported_at": int(now.timestamp()),
                "container": True,
                "non_root": True,
                "cgroup_v2": True,
                "disk_hard_quota": False,
                "inode_quota": False,
                "io_limit": False,
                "network_namespace": True,
                "reverse_proxy": True,
                "reverse_tunnel": True,
                "storage_modes": ["node_local"],
            }
        ).to_dict()
        return _ValidatedPanelLocalIdentity(
            fingerprint_sha256=fingerprint,
            certificate_serial=serial,
            certificate_issued_at=issued_at,
            certificate_expires_at=expires_at,
            image_digests=image_digests,
            capability=capability,
        )

    @transaction.atomic
    def _persist(
        self,
        config: PanelLocalRuntimeBootstrapConfig,
        *,
        identity: _ValidatedPanelLocalIdentity,
        now: dt.datetime,
    ) -> dict[str, object]:
        """在事务内持久化 Host、证书与 Pool 并写入审计记录。

        Args:
            config: 引导配置。
            identity: 校验通过的身份信息。
            now: 当前时间（时感知）。

        Returns:
            持久化结果摘要字典。

        Raises:
            ValueError: 数据库身份冲突、资源活跃时轮换 Agent、证书已被使用等。
        """
        existing_panel_host = RuntimeHost.objects.select_for_update().filter(
            host_kind=RuntimeHostKind.PANEL_LOCAL
        ).first()
        if existing_panel_host is not None and str(existing_panel_host.id) != config.host_id:
            raise ValueError("Panel-local Runtime Host identity is already bound")
        host = RuntimeHost.objects.select_for_update().filter(pk=config.host_id).first()
        created_host = host is None
        previous_agent_digest = "" if host is None else host.agent_digest
        rotated_agent = bool(
            previous_agent_digest
            and previous_agent_digest != config.agent_digest
        )
        if host is None:
            host = RuntimeHost(
                id=config.host_id,
                display_name=config.display_name,
                host_kind=RuntimeHostKind.PANEL_LOCAL,
                node=None,
                host_instance_id=config.host_instance_id,
                status=RuntimeHostStatus.READY,
                architecture=config.architecture,
                labels={"resource": "enabled", "placement": "panel_local"},
                storage_modes=[RuntimeStorageMode.NODE_LOCAL],
                cpu_capacity_millicores=config.cpu_capacity_millicores,
                memory_capacity_bytes=config.memory_capacity_bytes,
                disk_capacity_bytes=config.disk_capacity_bytes,
                max_running=config.max_running,
                max_starting=config.max_starting,
            )
        elif (
            host.host_kind != RuntimeHostKind.PANEL_LOCAL
            or host.node_id is not None
            or str(host.host_instance_id) != config.host_instance_id
            or host.architecture != config.architecture
            or host.status
            in {RuntimeHostStatus.QUARANTINED, RuntimeHostStatus.REVOKED}
            or host.storage_modes not in ([], [RuntimeStorageMode.NODE_LOCAL])
        ):
            raise ValueError("Panel-local Runtime Host database identity differs")
        if rotated_agent and (
            host.running_count
            or host.starting_count
            or RuntimeLease.objects.select_for_update()
            .filter(host=host, state__in=ACTIVE_LEASE_STATES)
            .exists()
        ):
            raise ValueError(
                "Panel-local Runtime Agent cannot be rotated while resources are active"
            )
        if host.status != RuntimeHostStatus.DRAINING:
            host.status = RuntimeHostStatus.READY
        active_certificate = (
            RuntimeHostCertificate.objects.select_for_update()
            .filter(host=host, state="active")
            .first()
            if not created_host else None
        )
        # 引导只校验静态身份，不校验 Runtime 当前的存活状态或存储后端。
        # Panel 冷故障恢复后，已认证的 Gateway 会话可能仍存活且 challenge 绑定的
        # 报告完全一致；此时保留该报告及其已过期的存活标记，让下一次真实心跳
        # 确认未变化的报告。新增或变化的报告仍须满足心跳新鲜度检查。
        preserved_probe = self._preserve_attestation(
            config, host=host, identity=identity, active_certificate=active_certificate, now=now,
        )
        if not preserved_probe:
            host.capabilities = dict(identity.capability)
        if not host.storage_modes:
            host.storage_modes = [RuntimeStorageMode.NODE_LOCAL]
        host.agent_version = config.agent_version
        host.agent_digest = config.agent_digest
        host.client_cert_sha256 = identity.fingerprint_sha256
        host.certificate_serial = identity.certificate_serial
        if not preserved_probe:
            host.capability_verified_at = now
            host.probe_expires_at = now + dt.timedelta(seconds=90)
            host.last_seen_at = now
        self._save_validated(host)

        rotated_certificate = False
        if active_certificate is None:
            RuntimeHostCertificate.objects.create(
                host=host,
                host_instance_id=config.host_instance_id,
                fingerprint_sha256=identity.fingerprint_sha256,
                certificate_serial=identity.certificate_serial,
                state="active",
                issued_at=identity.certificate_issued_at,
                expires_at=identity.certificate_expires_at,
            )
        elif str(active_certificate.host_instance_id) != config.host_instance_id:
            raise ValueError("Panel-local Runtime active certificate identity differs")
        elif (
            active_certificate.fingerprint_sha256 != identity.fingerprint_sha256
            or active_certificate.certificate_serial != identity.certificate_serial
            or active_certificate.expires_at != identity.certificate_expires_at
        ):
            fingerprint_used = (
                RuntimeHostCertificate.objects.filter(
                    fingerprint_sha256=identity.fingerprint_sha256
                )
                .exclude(pk=active_certificate.pk)
                .exists()
            )
            serial_used = (
                RuntimeHostCertificate.objects.filter(
                    certificate_serial=identity.certificate_serial
                )
                .exclude(pk=active_certificate.pk)
                .exists()
            )
            if fingerprint_used or serial_used:
                raise ValueError("Panel-local Runtime certificate was already used")
            active_certificate.state = "revoked"
            active_certificate.revoked_at = now
            active_certificate.revoke_reason = "panel_local_static_rotation"
            active_certificate.save(
                update_fields=["state", "revoked_at", "revoke_reason"]
            )
            RuntimeHostCertificate.objects.create(
                host=host,
                host_instance_id=config.host_instance_id,
                fingerprint_sha256=identity.fingerprint_sha256,
                certificate_serial=identity.certificate_serial,
                state="active",
                issued_at=identity.certificate_issued_at,
                expires_at=identity.certificate_expires_at,
            )
            rotated_certificate = True

        pool_id = uuid.uuid5(
            _PANEL_LOCAL_POOL_NAMESPACE,
            f"tenon:runtime:panel-local:{config.host_id}",
        )
        pool = (
            RuntimePool.objects.select_for_update().filter(pk=pool_id).first()
        )
        created_pool = pool is None
        updated_image_catalog = False
        if pool is None:
            if RuntimePool.objects.filter(name=config.pool_name).exists():
                raise ValueError("Panel-local Runtime Pool name is already bound")
            pool = RuntimePool(
                id=pool_id,
                name=config.pool_name,
                enabled=True,
                priority=100,
                target_kind=RuntimePoolTargetKind.PANEL_LOCAL,
                architectures=[config.architecture],
                label_selector={"resource": "enabled", "placement": "panel_local"},
                security_mode=RuntimeSecurityMode.TRUSTED_SINGLE_TENANT,
                security_profile_version=1,
                storage_mode=RuntimeStorageMode.NODE_LOCAL,
                allowed_image_digests=list(identity.image_digests),
                pre_pull_images=True,
                cpu_capacity_millicores=config.cpu_capacity_millicores,
                memory_capacity_bytes=config.memory_capacity_bytes,
                disk_capacity_bytes=config.disk_capacity_bytes,
                max_running=config.max_running,
                max_starting=config.max_starting,
                network_policy={},
                health=RuntimePoolHealth.HEALTHY,
            )
            self._save_validated(pool)
        elif (
            pool.target_kind != RuntimePoolTargetKind.PANEL_LOCAL
            or pool.security_mode != RuntimeSecurityMode.TRUSTED_SINGLE_TENANT
            or pool.storage_mode != RuntimeStorageMode.NODE_LOCAL
        ):
            raise ValueError("Panel-local Runtime Pool database identity differs")
        elif pool.allowed_image_digests != list(identity.image_digests):
            pool.allowed_image_digests = list(identity.image_digests)
            self._save_validated(pool)
            updated_image_catalog = True

        if created_host or created_pool:
            write_registered_audit(
                action_id="runtime.panel_local.bootstrapped",
                actor=None,
                payload={"host_id": str(host.id), "pool_id": str(pool.id)},
                target_type="runtime_host",
                target_id=str(host.id),
            )
        if rotated_certificate:
            write_registered_audit(
                action_id="runtime.panel_local.certificate_rotated",
                actor=None,
                payload={
                    "host_id": str(host.id),
                    "certificate_serial": identity.certificate_serial,
                },
                target_type="runtime_host",
                target_id=str(host.id),
            )
        if rotated_agent:
            write_registered_audit(
                action_id="runtime.panel_local.agent_rotated",
                actor=None,
                payload={
                    "host_id": str(host.id),
                    "previous_agent_digest": previous_agent_digest,
                    "agent_digest": config.agent_digest,
                },
                target_type="runtime_host",
                target_id=str(host.id),
            )
        if updated_image_catalog:
            write_registered_audit(
                action_id="runtime.panel_local.image_catalog_updated",
                actor=None,
                payload={
                    "pool_id": str(pool.id),
                    "image_digest_count": len(identity.image_digests),
                },
                target_type="runtime_pool",
                target_id=str(pool.id),
            )
        return {
            "host_id": str(host.id),
            "pool_id": str(pool.id),
            "created_host": created_host,
            "created_pool": created_pool,
            "rotated_agent": rotated_agent,
            "updated_image_catalog": updated_image_catalog,
        }

    @staticmethod
    def _preserve_attestation(
        config: PanelLocalRuntimeBootstrapConfig,
        *,
        host: RuntimeHost,
        identity: _ValidatedPanelLocalIdentity,
        active_certificate: RuntimeHostCertificate | None,
        now: dt.datetime,
    ) -> bool:
        """判断是否保留既有的能力证明（心跳报告）而跳过重新认证。

        Args:
            config: 引导配置。
            host: 当前 Host 记录。
            identity: 校验通过的身份信息。
            active_certificate: 当前生效证书，可为 None。
            now: 当前时间（时感知）。

        Returns:
            既有证明与当前配置完全一致且仍在有效期内时返回 True，否则 False。
        """
        if (
            active_certificate is None
            or str(active_certificate.host_instance_id) != config.host_instance_id
            or active_certificate.fingerprint_sha256 != identity.fingerprint_sha256
            or active_certificate.certificate_serial != identity.certificate_serial
            or active_certificate.expires_at != identity.certificate_expires_at
            or not active_certificate.issued_at <= now < active_certificate.expires_at
            or host.client_cert_sha256 != identity.fingerprint_sha256
            or host.certificate_serial != identity.certificate_serial
            or host.agent_digest != config.agent_digest
            or host.agent_version != config.agent_version
            or host.capability_verified_at is None
            or host.probe_expires_at is None
            or host.last_seen_at is None
        ):
            return False
        try:
            proof = parse_runtime_host_capability(host.capabilities)
            from .registry import _canonical_architecture

            return (
                proof.to_dict() == host.capabilities
                and proof.storage_backend is not None
                and proof.challenge != "panel_local_bootstrap_verified_v1"
                and proof.host_id == config.host_id
                and proof.host_instance_id == config.host_instance_id
                and proof.agent_digest == config.agent_digest
                and proof.agent_version == config.agent_version
                and _canonical_architecture(proof.architecture) == _canonical_architecture(config.architecture)
                and proof.reverse_tunnel
                and set(host.storage_modes).issubset(proof.storage_modes)
                and int(host.capability_verified_at.timestamp()) <= proof.reported_at <= int(now.timestamp()) + 30
            )
        except (TypeError, ValueError):
            return False

    @staticmethod
    def _parse_catalog(value: object) -> tuple[str, ...]:
        """解析并校验镜像目录文档，返回镜像摘要列表。

        Args:
            value: 解析后的目录 JSON 对象。

        Returns:
            镜像 digest 元组。

        Raises:
            ValueError: 文档结构非法、reference 未以 digest 固定或存在重复 digest。
        """
        if (
            not isinstance(value, dict)
            or set(value) != {"schema_version", "images"}
            or value["schema_version"] != 1
            or not isinstance(value["images"], list)
            or not 1 <= len(value["images"]) <= 128
        ):
            raise ValueError("Panel-local Runtime image catalog is invalid")
        digests: list[str] = []
        for entry in value["images"]:
            if not isinstance(entry, dict) or set(entry) != {"digest", "reference"}:
                raise ValueError("Panel-local Runtime image catalog entry is invalid")
            digest = entry["digest"]
            reference = entry["reference"]
            if (
                not isinstance(digest, str)
                or not _DIGEST.fullmatch(digest)
                or not isinstance(reference, str)
                or not reference.endswith("@" + digest)
            ):
                raise ValueError("Panel-local Runtime image reference is mutable")
            digests.append(digest)
        if len(set(digests)) != len(digests):
            raise ValueError("Panel-local Runtime image catalog contains duplicates")
        return tuple(digests)

    @staticmethod
    def _read_regular(path: Path, *, maximum: int) -> bytes:
        """读取普通文件，拒绝符号链接与超限文件。

        Args:
            path: 文件路径。
            maximum: 允许的最大字节数。

        Returns:
            文件字节内容。

        Raises:
            ValueError: 不是普通文件、为符号链接或大小不在 1 至 maximum 之间。
        """
        if not path.is_file() or path.is_symlink():
            raise ValueError("Panel-local Runtime bootstrap file is invalid")
        size = path.stat().st_size
        if not 1 <= size <= maximum:
            raise ValueError("Panel-local Runtime bootstrap file size is invalid")
        return path.read_bytes()

    @classmethod
    def _read_json(cls, path: Path, *, maximum: int) -> object:
        """读取并解析 JSON 文件。

        Args:
            path: 文件路径。
            maximum: 允许的最大字节数。

        Returns:
            解析后的 JSON 对象。

        Raises:
            ValueError: 文件不合法或 JSON 解析失败。
        """
        try:
            return json.loads(cls._read_regular(path, maximum=maximum))
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise ValueError("Panel-local Runtime bootstrap JSON is invalid") from error

    @staticmethod
    def _save_validated(instance) -> None:
        """对模型实例执行完整校验后保存。

        Args:
            instance: 待保存的模型实例。

        Raises:
            ValueError: 模型校验不通过。
        """
        try:
            instance.full_clean()
            instance.save()
        except ValidationError as error:
            raise ValueError("Panel-local Runtime database record is invalid") from error

    def _now(self) -> dt.datetime:
        """返回当前时间，要求时钟产出时感知 datetime 并转为 UTC。

        Returns:
            时感知的当前时间（UTC）。

        Raises:
            ValueError: 时钟返回非 datetime 或 naive datetime。
        """
        value = self._clock()
        if not isinstance(value, dt.datetime) or value.tzinfo is None:
            raise ValueError("Panel-local Runtime bootstrap clock must be aware")
        return value.astimezone(dt.UTC)


__all__ = [
    "PanelLocalRuntimeBootstrapConfig",
    "PanelLocalRuntimeBootstrapService",
]
