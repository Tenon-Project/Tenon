from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import secrets
from collections.abc import Mapping
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from .pki import (
    is_allowed_runtime_pki_private_key,
    is_allowed_runtime_pki_public_key,
    public_keys_equal,
    signing_hash_algorithm,
)
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from django.db import transaction

from .contracts import (
    ContractValidationError,
    RuntimeHostCapability,
    parse_runtime_host_capability,
)
from .models import (
    RuntimeHostStatus,
    RuntimeSecurityMode,
    RuntimeEnrollmentToken,
    RuntimeHost,
    RuntimeHostCertificate,
    RuntimePool,
)


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _regular_file(path: str | Path, *, maximum: int) -> bytes:
    candidate = Path(path)
    if not candidate.is_file() or candidate.is_symlink():
        raise ValueError("Runtime PKI material must be a regular file")
    if not 1 <= candidate.stat().st_size <= maximum:
        raise ValueError("Runtime PKI material size is invalid")
    return candidate.read_bytes()


def _certificate_pem(certificate: x509.Certificate) -> str:
    return certificate.public_bytes(serialization.Encoding.PEM).decode("ascii")


class RuntimeEnrollmentService:
    def __init__(
        self,
        *,
        gateway_client,
        ca_certificate_file: str | Path,
        ca_private_key_file: str | Path,
        allowed_agent_digests: frozenset[str],
        gateway_server_name: str,
        gateway_certificate_sha256: str,
        gateway_control_port: int = 8443,
        gateway_control_host: str | None = None,
        clock=lambda: dt.datetime.now(dt.UTC),
    ) -> None:
        if not allowed_agent_digests or any(
            not isinstance(value, str)
            or len(value) != 71
            or not value.startswith("sha256:")
            for value in allowed_agent_digests
        ):
            raise ValueError("Runtime Agent digest allowlist is invalid")
        if not gateway_server_name or len(gateway_server_name) > 253:
            raise ValueError("Runtime Gateway server name is invalid")
        if (
            not isinstance(gateway_certificate_sha256, str)
            or len(gateway_certificate_sha256) != 64
            or any(char not in "0123456789abcdef" for char in gateway_certificate_sha256)
        ):
            raise ValueError("Runtime Gateway certificate fingerprint is invalid")
        if (
            isinstance(gateway_control_port, bool)
            or not isinstance(gateway_control_port, int)
            or not 1 <= gateway_control_port <= 65535
        ):
            raise ValueError("Runtime Gateway control port is invalid")
        control_host = gateway_control_host or gateway_server_name
        if (
            not isinstance(control_host, str)
            or not 1 <= len(control_host) <= 253
            or control_host != control_host.strip()
            or any(character in control_host for character in "/?#@ \r\n")
        ):
            raise ValueError("Runtime Gateway control host is invalid")
        self._gateway = gateway_client
        self._ca_certificate_file = Path(ca_certificate_file)
        self._ca_private_key_file = Path(ca_private_key_file)
        self._allowed_agent_digests = allowed_agent_digests
        self._gateway_server_name = gateway_server_name
        self._gateway_fingerprint = gateway_certificate_sha256
        self._gateway_control_port = gateway_control_port
        self._gateway_control_host = control_host
        self._clock = clock

    @transaction.atomic
    def issue_token(
        self,
        *,
        host_id: str,
        actor_user_id: int,
        ttl_seconds: int,
    ) -> dict[str, object]:
        if (
            isinstance(actor_user_id, bool)
            or not isinstance(actor_user_id, int)
            or actor_user_id < 1
        ):
            raise ValueError("enrollment actor is invalid")
        if (
            isinstance(ttl_seconds, bool)
            or not isinstance(ttl_seconds, int)
            or not 60 <= ttl_seconds <= 900
        ):
            raise ValueError("enrollment token TTL is invalid")
        host = RuntimeHost.objects.select_for_update().filter(pk=host_id).first()
        if host is None:
            raise ValueError("Runtime Host does not exist")
        if host.status in {RuntimeHostStatus.QUARANTINED, RuntimeHostStatus.REVOKED}:
            raise RuntimeError("Runtime Host status rejects enrollment")
        now = self._now()
        RuntimeEnrollmentToken.objects.filter(
            host=host,
            consumed_at__isnull=True,
            revoked_at__isnull=True,
        ).update(revoked_at=now)
        token = "wrte_" + secrets.token_urlsafe(32)
        challenge = secrets.token_urlsafe(32)
        digest = _sha256(token)
        expires_at = now + dt.timedelta(seconds=ttl_seconds)
        RuntimeEnrollmentToken.objects.create(
            host=host,
            host_instance_id=host.host_instance_id,
            token_hash=digest,
            token_hash_prefix=digest[:16],
            challenge_hash=_sha256(challenge),
            issued_by_user_id=actor_user_id,
            expires_at=expires_at,
        )
        self._audit(
            "runtime.host.enrollment_issued",
            actor_user_id=actor_user_id,
            host_id=str(host.id),
            payload={
                "host_id": str(host.id),
                "token_hash_prefix": digest[:16],
            },
        )
        return {
            "host_id": str(host.id),
            "host_instance_id": str(host.host_instance_id),
            "architecture": host.architecture,
            "storage_modes": list(host.storage_modes),
            "token": token,
            "challenge": challenge,
            "expires_at": expires_at.isoformat(),
        }

    def enroll(
        self,
        *,
        token: str,
        csr_pem: str,
        capability_value: Mapping[str, object],
    ) -> dict[str, object]:
        now = self._now()
        token_hash = _sha256(token) if isinstance(token, str) else ""
        token_row = RuntimeEnrollmentToken.objects.select_related("host").filter(
            token_hash=token_hash,
            consumed_at__isnull=True,
            revoked_at__isnull=True,
            expires_at__gt=now,
        ).first()
        if token_row is None:
            raise ValueError("enrollment token is invalid or expired")
        host = token_row.host
        capability = self._validate_capability(
            host,
            token_row,
            capability_value,
            now=now,
        )
        csr = self._validate_csr(host, csr_pem)
        certificate, ca_certificate = self._sign(host, csr, now=now)
        fingerprint = certificate.fingerprint(hashes.SHA256()).hex()
        serial = str(certificate.serial_number)

        with transaction.atomic():
            claimed = RuntimeEnrollmentToken.objects.select_for_update().filter(
                pk=token_row.pk,
                consumed_at__isnull=True,
                revoked_at__isnull=True,
                expires_at__gt=now,
            ).first()
            if claimed is None:
                raise ValueError("enrollment token is invalid or expired")
            locked_host = RuntimeHost.objects.select_for_update().get(pk=host.pk)
            if locked_host.host_instance_id != claimed.host_instance_id:
                raise ValueError("enrollment Host instance changed")
            claimed.consumed_at = now
            claimed.save(update_fields=["consumed_at"])
            locked_host.status = RuntimeHostStatus.VERIFYING
            locked_host.save(update_fields=["status", "updated_at"])

        trust_payload = self._trust_payload(
            host,
            fingerprint=fingerprint,
            serial=serial,
            status="verifying",
        )
        previous = RuntimeHostCertificate.objects.filter(
            host=host, state="active"
        ).first()
        try:
            self._gateway.trust_host_certificate(trust_payload)
            if previous is not None:
                self._gateway.trust_host_certificate(
                    self._trust_payload(
                        host,
                        fingerprint=previous.fingerprint_sha256,
                        serial=previous.certificate_serial,
                        status="offline",
                    )
                )
            self._activate_certificate(
                host_id=str(host.id),
                capability=capability,
                certificate=certificate,
                fingerprint=fingerprint,
                serial=serial,
                now=now,
                actor_user_id=int(token_row.issued_by_user_id),
            )
            self._gateway.trust_host_certificate({**trust_payload, "status": "ready"})
            if previous is not None:
                self._gateway.revoke_host_certificate(
                    {
                        "schema_version": 1,
                        "host_id": str(host.id),
                        "host_instance_id": str(host.host_instance_id),
                        "certificate_fingerprint_sha256": previous.fingerprint_sha256,
                        "certificate_serial": previous.certificate_serial,
                    }
                )
        except Exception:
            self._fail_enrollment(host_id=str(host.id), fingerprint=fingerprint, serial=serial)
            raise
        return {
            "host_id": str(host.id),
            "host_instance_id": str(host.host_instance_id),
            "certificate_pem": _certificate_pem(certificate),
            "ca_certificate_pem": _certificate_pem(ca_certificate),
            "certificate_expires_at": certificate.not_valid_after_utc.isoformat(),
            "gateway_server_name": self._gateway_server_name,
            "gateway_control_host": self._gateway_control_host,
            "gateway_certificate_sha256": self._gateway_fingerprint,
            "gateway_control_port": self._gateway_control_port,
        }

    def revoke_host(
        self,
        *,
        host_id: str,
        actor_user_id: int,
        reason: str,
    ) -> dict[str, object]:
        if (
            isinstance(actor_user_id, bool)
            or not isinstance(actor_user_id, int)
            or actor_user_id < 1
        ):
            raise ValueError("revocation actor is invalid")
        if not isinstance(reason, str) or not 10 <= len(reason.strip()) <= 120:
            raise ValueError("revocation reason is invalid")
        host = RuntimeHost.objects.filter(pk=host_id).first()
        if host is None:
            raise ValueError("Runtime Host does not exist")
        if host.status == RuntimeHostStatus.REVOKED:
            return {"host_id": str(host.id), "status": "revoked"}
        certificate = RuntimeHostCertificate.objects.filter(
            host=host, state="active"
        ).first()
        if certificate is not None:
            self._gateway.trust_host_certificate(
                self._trust_payload(
                    host,
                    fingerprint=certificate.fingerprint_sha256,
                    serial=certificate.certificate_serial,
                    status="offline",
                )
            )
        now = self._now()
        with transaction.atomic():
            locked = RuntimeHost.objects.select_for_update().get(pk=host.pk)
            active = RuntimeHostCertificate.objects.select_for_update().filter(
                host=locked, state="active"
            ).first()
            if (active is None) != (certificate is None) or (
                active is not None
                and certificate is not None
                and active.pk != certificate.pk
            ):
                raise RuntimeError("Runtime Host certificate changed during revocation")
            RuntimeEnrollmentToken.objects.filter(
                host=locked,
                consumed_at__isnull=True,
                revoked_at__isnull=True,
            ).update(revoked_at=now)
            if active is not None:
                active.state = "revoked"
                active.revoked_at = now
                active.revoke_reason = reason.strip()
                active.save(
                    update_fields=["state", "revoked_at", "revoke_reason"]
                )
            locked.status = RuntimeHostStatus.REVOKED
            locked.draining = True
            locked.drain_reason = reason.strip()
            locked.probe_expires_at = now
            locked.save(
                update_fields=[
                    "status",
                    "draining",
                    "drain_reason",
                    "probe_expires_at",
                    "updated_at",
                ]
            )
        if certificate is not None:
            self._gateway.revoke_host_certificate(
                {
                    "schema_version": 1,
                    "host_id": str(host.id),
                    "host_instance_id": str(host.host_instance_id),
                    "certificate_fingerprint_sha256": certificate.fingerprint_sha256,
                    "certificate_serial": certificate.certificate_serial,
                }
            )
        self._audit(
            "runtime.host.revoked",
            actor_user_id=actor_user_id,
            host_id=str(host.id),
            payload={"host_id": str(host.id), "reason": reason.strip()},
        )
        return {"host_id": str(host.id), "status": "revoked"}

    def _validate_capability(self, host, token_row, value, *, now):
        try:
            capability = parse_runtime_host_capability(value)
        except ContractValidationError as error:
            raise ValueError(str(error)) from error
        if capability.host_id != str(host.id) or capability.host_instance_id != str(
            host.host_instance_id
        ):
            raise ValueError("capability Host identity differs")
        if capability.architecture != host.architecture:
            raise ValueError("capability architecture differs")
        if capability.agent_digest not in self._allowed_agent_digests:
            raise ValueError("Runtime Agent digest is not allowed")
        if not hmac.compare_digest(_sha256(capability.challenge), token_row.challenge_hash):
            raise ValueError("capability challenge differs")
        if abs(capability.reported_at - int(now.timestamp())) > 120:
            raise ValueError("capability report timestamp is stale")
        if not set(host.storage_modes).issubset(capability.storage_modes):
            raise ValueError("capability storage modes are insufficient")
        if not capability.reverse_tunnel:
            raise ValueError("capability reverse tunnel is required")
        if self._requires_hostile_multitenant(host) and not capability.supports_hostile_multitenant:
            raise ValueError(
                "hostile multi-tenant Pool requires all hard isolation capabilities"
            )
        return capability

    @staticmethod
    def _requires_hostile_multitenant(host: RuntimeHost) -> bool:
        from .registry import OrmRuntimeHostProvider

        host_queryset = RuntimeHost.objects.filter(pk=host.pk)
        for pool in RuntimePool.objects.filter(
            enabled=True,
            security_mode=RuntimeSecurityMode.HOSTILE_MULTI_TENANT,
        ):
            if OrmRuntimeHostProvider._filter_target(
                host_queryset,
                pool,
            ).exists():
                return True
        return False

    @staticmethod
    def _validate_csr(host, csr_pem: str) -> x509.CertificateSigningRequest:
        if not isinstance(csr_pem, str) or not 1 <= len(csr_pem.encode()) <= 16 * 1024:
            raise ValueError("Runtime Agent CSR is invalid")
        try:
            csr = x509.load_pem_x509_csr(csr_pem.encode("ascii"))
        except (UnicodeEncodeError, ValueError) as error:
            raise ValueError("Runtime Agent CSR is invalid") from error
        if not csr.is_signature_valid or not is_allowed_runtime_pki_public_key(csr.public_key()):
            raise ValueError("Runtime Agent CSR signature or key is invalid")
        expected_cn = f"runtime-agent-{host.id}"
        if csr.subject != x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, expected_cn)]):
            raise ValueError("Runtime Agent CSR identity differs")
        if {extension.oid for extension in csr.extensions} != {
            x509.SubjectAlternativeName.oid
        }:
            raise ValueError("Runtime Agent CSR extensions are invalid")
        san = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        expected_uri = (
            "spiffe://tenon/runtime/host/"
            f"{host.id}/instance/{host.host_instance_id}"
        )
        if san.get_values_for_type(x509.UniformResourceIdentifier) != [expected_uri]:
            raise ValueError("Runtime Agent CSR identity differs")
        if san.get_values_for_type(x509.DNSName) or san.get_values_for_type(x509.IPAddress):
            raise ValueError("Runtime Agent CSR identity differs")
        return csr

    def _sign(self, host, csr, *, now):
        ca_certificate = x509.load_pem_x509_certificate(
            _regular_file(self._ca_certificate_file, maximum=64 * 1024)
        )
        ca_key = serialization.load_pem_private_key(
            _regular_file(self._ca_private_key_file, maximum=64 * 1024),
            password=None,
        )
        if not is_allowed_runtime_pki_private_key(ca_key):
            raise ValueError("Runtime CA private key type is invalid")
        if not public_keys_equal(ca_key.public_key(), ca_certificate.public_key()):
            raise ValueError("Runtime CA certificate and key differ")
        constraints = ca_certificate.extensions.get_extension_for_class(
            x509.BasicConstraints
        ).value
        if not constraints.ca or not ca_certificate.not_valid_before_utc <= now <= ca_certificate.not_valid_after_utc:
            raise ValueError("Runtime CA certificate is not active")
        uri = (
            "spiffe://tenon/runtime/host/"
            f"{host.id}/instance/{host.host_instance_id}"
        )
        certificate = (
            x509.CertificateBuilder()
            .subject_name(csr.subject)
            .issuer_name(ca_certificate.subject)
            .public_key(csr.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=2))
            .not_valid_after(now + dt.timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=None,
                    decipher_only=None,
                ),
                critical=True,
            )
            .add_extension(
                x509.SubjectAlternativeName([x509.UniformResourceIdentifier(uri)]),
                critical=False,
            )
            .add_extension(
                x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),
                critical=False,
            )
            .sign(ca_key, algorithm=signing_hash_algorithm(ca_key))
        )
        return certificate, ca_certificate

    @transaction.atomic
    def _activate_certificate(
        self,
        *,
        host_id,
        capability: RuntimeHostCapability,
        certificate,
        fingerprint,
        serial,
        now,
        actor_user_id,
    ) -> None:
        host = RuntimeHost.objects.select_for_update().get(pk=host_id)
        RuntimeHostCertificate.objects.filter(
            host=host, state="active"
        ).update(state="revoked", revoked_at=now, revoke_reason="rotated")
        RuntimeHostCertificate.objects.create(
            host=host,
            host_instance_id=host.host_instance_id,
            fingerprint_sha256=fingerprint,
            certificate_serial=serial,
            state="active",
            issued_at=now,
            expires_at=certificate.not_valid_after_utc,
        )
        host.status = RuntimeHostStatus.READY
        host.capabilities = capability.to_dict()
        host.storage_modes = list(capability.storage_modes)
        host.agent_version = capability.agent_version
        host.agent_digest = capability.agent_digest
        host.client_cert_sha256 = fingerprint
        host.certificate_serial = serial
        host.capability_verified_at = now
        host.probe_expires_at = now + dt.timedelta(minutes=5)
        host.last_seen_at = now
        host.control_endpoint_ref = f"runtime-control://{host.id}"
        host.tunnel_endpoint_ref = f"runtime-tunnel://{host.id}"
        host.full_clean()
        host.save()
        self._audit(
            "runtime.host.enrolled",
            actor_user_id=actor_user_id,
            host_id=str(host.id),
            payload={
                "host_id": str(host.id),
                "certificate_serial": serial,
            },
        )

    def _fail_enrollment(self, *, host_id, fingerprint, serial) -> None:
        with transaction.atomic():
            RuntimeHost.objects.select_for_update().filter(pk=host_id).update(
                status=RuntimeHostStatus.OFFLINE
            )
        try:
            host = RuntimeHost.objects.get(pk=host_id)
            self._gateway.revoke_host_certificate(
                {
                    "schema_version": 1,
                    "host_id": str(host.id),
                    "host_instance_id": str(host.host_instance_id),
                    "certificate_fingerprint_sha256": fingerprint,
                    "certificate_serial": serial,
                }
            )
        except Exception:
            return

    @staticmethod
    def _trust_payload(host, *, fingerprint, serial, status):
        return {
            "schema_version": 1,
            "host_id": str(host.id),
            "host_instance_id": str(host.host_instance_id),
            "certificate_fingerprint_sha256": fingerprint,
            "certificate_serial": serial,
            "status": status,
        }

    def _now(self) -> dt.datetime:
        value = self._clock()
        if not isinstance(value, dt.datetime) or value.tzinfo is None:
            raise ValueError("Runtime enrollment clock must be timezone-aware")
        return value.astimezone(dt.UTC)

    @staticmethod
    def _audit(
        action_id: str,
        *,
        actor_user_id: int,
        host_id: str,
        payload: dict[str, object],
    ) -> None:
        from src.apps.core.audit.publisher import AuditPublisher

        AuditPublisher.write(
            action_id=action_id,
            actor=actor_user_id,
            payload=payload,
            target_type="runtime_host",
            target_id=host_id,
        )


__all__ = ["RuntimeEnrollmentService"]
