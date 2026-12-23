"""Owner-scoped admission of verified managed builder outputs.

Trust is provisioned exclusively by the operator in a host-local policy file.
A plugin can request admission by job identity, but cannot supply credentials,
network destinations, build receipts, repositories, or pool authorization.
Legacy manually allowlisted images do not depend on this optional facility.
"""
from __future__ import annotations

import hashlib
import json
import re
import ssl
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone as utc_timezone
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPSHandler, HTTPRedirectHandler, ProxyHandler, Request, build_opener

from django.conf import settings
from django.db import connection, transaction
from django.utils import timezone

from .models import RuntimeLease, RuntimeLeaseState, RuntimeManagedImageAdmission, RuntimePlacement

_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_HASH = re.compile(r"[0-9a-f]{64}")
_OWNER = re.compile(r"[a-z0-9][a-z0-9._-]{0,99}")
_ARCH = {"x86_64", "arm64", "loongarch64"}
_JOB = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}:(?:x86_64|arm64|loongarch64):[1-9][0-9]{0,2}")
_REPOSITORY = re.compile(r"[a-z0-9][a-z0-9.-]*(?::[0-9]{1,5})?/(?:[a-z0-9]+(?:[._-][a-z0-9]+)*/)*[a-z0-9]+(?:[._-][a-z0-9]+)*")
_OCI_MANIFEST = {"application/vnd.oci.image.manifest.v1+json", "application/vnd.docker.distribution.manifest.v2+json"}


class ManagedImageUnavailable(RuntimeError):
    """The configured source is absent, invalid, or temporarily unreachable."""


@dataclass(frozen=True, slots=True)
class ManagedImagePolicy:
    builder_origin: str
    repository: str
    token_file: str
    ca_file: str | None
    pool_ids: frozenset[str]


def _bounded_read(path: str, limit: int) -> bytes:
    with Path(path).open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("managed image configuration exceeds limit")
    return data


def _policy(owner: str) -> ManagedImagePolicy | None:
    path = settings.RUNTIME_MANAGED_IMAGE_POLICIES_FILE
    if not path:
        return None
    try:
        config = json.loads(_bounded_read(path, 65536))
        if type(config) is not dict:
            raise ValueError("invalid policy mapping")
        # Builder job identity is tenant-less; reject ambiguous trust sources.
        origins: set[tuple[str, int]] = set()
        repositories: set[str] = set()
        for policy_owner, entry in config.items():
            if not _OWNER.fullmatch(policy_owner) or type(entry) is not dict:
                raise ValueError("invalid policy owner")
            origin, repository = entry.get("builder_origin"), entry.get("repository")
            if type(origin) is not str or type(repository) is not str:
                raise ValueError("invalid policy source")
            source = urlsplit(origin)
            if source.scheme != "https" or not source.hostname or source.hostname.endswith(".") or source.username is not None or source.password is not None or source.path or source.query or source.fragment:
                raise ValueError("invalid policy source")
            canonical_origin = (source.hostname, source.port or 443)
            if canonical_origin in origins or repository in repositories:
                raise ValueError("managed image trust source is not owner-exclusive")
            origins.add(canonical_origin)
            repositories.add(repository)
        value = config.get(owner)
        if value is None:
            return None
        if type(value) is not dict or set(value) != {"builder_origin", "repository", "token_file", "ca_file", "pool_ids"}:
            raise ValueError("invalid policy fields")
        origin = value["builder_origin"]
        repository = value["repository"]
        token_file = value["token_file"]
        ca_file = value["ca_file"]
        pools = value["pool_ids"]
        if not isinstance(origin, str) or len(origin) > 255 or origin != origin.strip() or any(c.isspace() for c in origin):
            raise ValueError("invalid origin")
        parsed = urlsplit(origin)
        if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
                or parsed.password is not None or parsed.path or parsed.query or parsed.fragment):
            raise ValueError("invalid origin")
        _ = parsed.port
        if not isinstance(repository, str) or len(repository) > 255 or not _REPOSITORY.fullmatch(repository):
            raise ValueError("invalid repository")
        registry = repository.split("/", 1)[0]
        registry_host, sep, port = registry.partition(":")
        if (not sep and "." not in registry_host and registry_host != "localhost") or (sep and not 1 <= int(port) <= 65535):
            raise ValueError("registry must be explicitly qualified")
        if not isinstance(token_file, str) or not Path(token_file).is_absolute():
            raise ValueError("invalid token file")
        if ca_file is not None and (not isinstance(ca_file, str) or not Path(ca_file).is_absolute()):
            raise ValueError("invalid ca file")
        if type(pools) is not list or not pools or len(pools) > 256 or any(type(p) is not str or str(uuid.UUID(p)) != p for p in pools):
            raise ValueError("invalid allowed pool IDs")
        if len(set(pools)) != len(pools):
            raise ValueError("duplicate allowed pool IDs")
        return ManagedImagePolicy(origin, repository, token_file, ca_file, frozenset(pools))
    except (OSError, ValueError, TypeError, UnicodeError) as exc:
        raise ManagedImageUnavailable("managed image owner policy invalid") from exc


def managed_builder_tls_policy(*, owner: str, url: str) -> ManagedImagePolicy | None:
    """Select private TLS trust only for a configured owner's exact HTTPS origin.

    Used by the existing host-authenticated HTTP adapter. The plugin cannot
    supply a CA path or verifier flags. All other egress uses default trust.
    """
    try:
        policy = _policy(owner)
        if policy is None:
            return None
        parsed = urlsplit(url)
        if f"{parsed.scheme}://{parsed.netloc}" == policy.builder_origin:
            return policy
    except (ManagedImageUnavailable, TypeError, ValueError):
        pass
    return None


class _RejectRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise HTTPError(req.full_url, code, "managed image builder redirect rejected", headers, fp)


def _fetch_builder_result(policy: ManagedImagePolicy, job_id: str, live: bool = False, timeout_seconds: float = 10.0) -> object:
    """Read the authenticated builder's own record, never a plugin receipt."""
    try:
        token = _bounded_read(policy.token_file, 4096).decode("ascii").rstrip("\n")
        if len(token) < 32 or any(not 32 < ord(c) < 127 for c in token):
            raise ValueError("invalid builder credential")
        opener = build_opener(ProxyHandler({}), _RejectRedirect(), HTTPSHandler(context=ssl.create_default_context(cafile=policy.ca_file)))
        request = Request(policy.builder_origin + "/v1/jobs/" + job_id + ("/verify" if live else ""),
                          headers={"Authorization": "Bearer " + token, "Accept": "application/json"}, method="GET")
        with opener.open(request, timeout=timeout_seconds) as response:
            if response.status != 200:
                raise ValueError("builder result not available")
            raw = response.read(1048577)
        if len(raw) > 1048576:
            raise ValueError("builder response exceeds limit")
        return json.loads(raw)
    except (OSError, ValueError, TypeError, URLError) as exc:
        # Do not expose URL/request headers or credential material at the SDK boundary.
        raise ManagedImageUnavailable("managed image builder verification unavailable") from None


def _validated_record(result: object, *, job_id: str, arch: str, digest: str, recipe_hash: str, policy: ManagedImagePolicy) -> datetime:
    if type(result) is not dict or any(result.get(field) != value for field, value in {
        "job_id": job_id, "arch": arch, "recipe_hash": recipe_hash,
        "digest": digest, "state": "succeeded", "scan": "clean",
        "registry_repository": policy.repository, "image_ref": policy.repository + "@" + digest,
    }.items()):
        raise ManagedImageUnavailable("managed image receipt does not match the trusted result")
    try:
        finished_at = datetime.fromisoformat(result["finished_at"])
        if finished_at.tzinfo is None or finished_at.utcoffset() != timedelta(0) or finished_at > datetime.now(utc_timezone.utc) + timedelta(seconds=5):
            raise ValueError("invalid builder time")
    except (KeyError, TypeError, ValueError):
        raise ManagedImageUnavailable("managed image completion time unavailable") from None
    # Builder is independently TLS-authenticated and checks platform from the
    # single-image config pulled by digest. Bind exact bytes again at the host.
    manifest = result.get("manifest")
    if type(manifest) is not str or len(manifest) > 512000:
        raise ManagedImageUnavailable("managed image manifest unavailable")
    raw = manifest.encode("utf-8")
    if hashlib.sha256(raw).hexdigest() != digest[7:]:
        raise ManagedImageUnavailable("managed image manifest digest mismatch")
    try:
        doc = json.loads(raw)
        if (type(doc) is not dict or doc.get("schemaVersion") != 2 or doc.get("mediaType") not in _OCI_MANIFEST
                or type(doc.get("config")) is not dict or not _DIGEST.fullmatch(str(doc["config"].get("digest", "")))
                or type(doc.get("layers")) is not list or not doc["layers"]
                or any(type(layer) is not dict or not _DIGEST.fullmatch(str(layer.get("digest", ""))) for layer in doc["layers"])):
            raise ValueError("not a single image")
    except (TypeError, ValueError):
        raise ManagedImageUnavailable("managed image manifest is not a single verified image") from None
    for name in ("scan_ref", "sbom_ref", "lock_ref"):
        if not isinstance(result.get(name), str) or not result[name].startswith("minio-object://") or len(result[name]) > 512:
            raise ManagedImageUnavailable("managed image evidence missing")
    return finished_at


def admit_managed_image(*, owner: str, value: object) -> dict[str, object]:
    if not isinstance(owner, str) or not _OWNER.fullmatch(owner):
        raise PermissionError("invalid managed image owner")
    if type(value) is not dict or set(value) != {"job_id", "arch", "image_digest", "recipe_hash"}:
        raise ValueError("managed image admission fields invalid")
    job_id = value["job_id"]
    arch = value["arch"]
    digest = value["image_digest"]
    recipe_hash = value["recipe_hash"]
    if (not isinstance(job_id, str) or not _JOB.fullmatch(job_id) or type(arch) is not str or arch not in _ARCH
            or job_id.split(":")[1] != arch or not isinstance(digest, str) or not _DIGEST.fullmatch(digest)
            or not isinstance(recipe_hash, str) or not _HASH.fullmatch(recipe_hash)):
        raise ValueError("managed image admission identity invalid")
    policy = _policy(owner)
    if policy is None:
        raise PermissionError("managed image owner is not enabled")
    result = _fetch_builder_result(policy, job_id, True)
    finished_at = _validated_record(result, job_id=job_id, arch=arch, digest=digest, recipe_hash=recipe_hash, policy=policy)
    if _policy(owner) != policy:
        raise ManagedImageUnavailable("managed image owner policy changed during verification")
    with transaction.atomic():
        admission, _ = RuntimeManagedImageAdmission.objects.get_or_create(
            owner_plugin_id=owner, architecture=arch, image_digest=digest,
            repository=policy.repository, builder_origin=policy.builder_origin,
            defaults={"builder_job_id": job_id, "recipe_hash": recipe_hash, "builder_finished_at": finished_at},
        )
        admission = RuntimeManagedImageAdmission.objects.select_for_update().get(pk=admission.pk)
        # A different verified build can independently authorize the same bytes;
        # rebinding a previously revoked image requires a distinct fresh job.
        if admission.revoked_at is not None:
            if admission.builder_job_id == job_id or finished_at <= admission.revoked_at + timedelta(seconds=5):
                raise PermissionError("managed image admission has been revoked; rebuild required")
            admission.builder_job_id = job_id
            admission.recipe_hash = recipe_hash
            admission.builder_finished_at = finished_at
            admission.revoked_at = None
            admission.save(update_fields=["builder_job_id", "recipe_hash", "builder_finished_at", "revoked_at"])
        elif admission.builder_job_id != job_id and finished_at > admission.builder_finished_at:
            # Identical bytes can result from a newer legitimate build. Keep
            # latest verified provenance for future live registry checks.
            admission.builder_job_id = job_id
            admission.recipe_hash = recipe_hash
            admission.builder_finished_at = finished_at
            admission.save(update_fields=["builder_job_id", "recipe_hash", "builder_finished_at"])
    return {"admitted": True, "repository": policy.repository, "image_digest": digest, "architecture": arch}


def _allowed_admissions(owner: str | None, pool_id: object):
    if not owner:
        return RuntimeManagedImageAdmission.objects.none()
    try:
        policy = _policy(owner)
    except ManagedImageUnavailable:
        return RuntimeManagedImageAdmission.objects.none()
    if policy is None or str(pool_id) not in policy.pool_ids:
        return RuntimeManagedImageAdmission.objects.none()
    return RuntimeManagedImageAdmission.objects.filter(
        owner_plugin_id=owner, repository=policy.repository,
        builder_origin=policy.builder_origin, revoked_at__isnull=True,
    )


def managed_image_allowed(*, owner: str | None, pool_id: object, architecture: str, image_digest: str) -> bool:
    rows = _allowed_admissions(owner, pool_id).filter(architecture=architecture, image_digest=image_digest)
    # Placement creation and rotation repeat this check while holding the
    # transaction. Lock the admission then so retirement cannot race a start.
    if connection.in_atomic_block:
        rows = rows.select_for_update()
    return rows.exists()


def managed_image_candidates(*, owner: str, pool_id: object) -> tuple[tuple[str, str], ...]:
    return tuple(_allowed_admissions(owner, pool_id).order_by("architecture", "image_digest").values_list("architecture", "image_digest")[:256])


def _validate_image_identity(owner: str, value: object) -> tuple[str, str]:
    if not isinstance(owner, str) or not _OWNER.fullmatch(owner):
        raise PermissionError("invalid managed image owner")
    if type(value) is not dict or set(value) != {"architecture", "image_digest"}:
        raise ValueError("managed image fields invalid")
    arch, digest = value["architecture"], value["image_digest"]
    if type(arch) is not str or arch not in _ARCH or not isinstance(digest, str) or not _DIGEST.fullmatch(digest):
        raise ValueError("managed image identity invalid")
    return arch, digest


def _find_current_admission(owner: str, arch: str, digest: str):
    try:
        policy = _policy(owner)
    except ManagedImageUnavailable:
        return None, None
    if policy is None:
        return None, None
    row = RuntimeManagedImageAdmission.objects.filter(
        owner_plugin_id=owner, architecture=arch, image_digest=digest,
        builder_origin=policy.builder_origin, repository=policy.repository, revoked_at__isnull=True,
    ).first()
    return row, policy


def check_managed_image(*, owner: str, value: object) -> dict[str, object]:
    """Read only the current owner's persisted admission and active host policy."""
    arch, digest = _validate_image_identity(owner, value)
    row, _ = _find_current_admission(owner, arch, digest)
    return {"admitted": row is not None, "architecture": arch, "image_digest": digest}


def verify_managed_image(*, owner: str, value: object, timeout_seconds: float = 10.0) -> dict[str, object]:
    """Recheck actual pinned image existence at the fixed trusted builder."""
    arch, digest = _validate_image_identity(owner, value)
    row, policy = _find_current_admission(owner, arch, digest)
    if row is None or policy is None:
        return {"verified": False, "architecture": arch, "image_digest": digest}
    # Only the host-persisted job binding can choose the builder route.
    result = _fetch_builder_result(policy, row.builder_job_id, True, timeout_seconds)
    _validated_record(result, job_id=row.builder_job_id, arch=arch, digest=digest, recipe_hash=row.recipe_hash, policy=policy)
    # Recheck the record after I/O: retirement or config replacement won.
    current, current_policy = _find_current_admission(owner, arch, digest)
    verified = current is not None and current.pk == row.pk and current.builder_job_id == row.builder_job_id and current_policy == policy
    return {"verified": verified, "architecture": arch, "image_digest": digest}


def revoke_managed_image(*, owner: str, value: object) -> dict[str, object]:
    """Retire an owner image after its domain has removed all references.

    Host still checks current placements and unresolved leases; historical
    released placements are preserved, and manual legacy allowlists unchanged.
    """
    arch, digest = _validate_image_identity(owner, value)
    with transaction.atomic():
        rows = RuntimeManagedImageAdmission.objects.select_for_update().filter(
            owner_plugin_id=owner, architecture=arch, image_digest=digest, revoked_at__isnull=True,
        )
        if not list(rows):
            return {"revoked": True}
        placements = RuntimePlacement.objects.filter(owner_plugin_id=owner, architecture=arch, image_digest=digest)
        if placements.filter(is_current=True).exists() or RuntimeLease.objects.filter(placement__in=placements).exclude(state=RuntimeLeaseState.RELEASED).exists():
            raise PermissionError("managed image retained by a placement or lease")
        rows.update(revoked_at=timezone.now())
    return {"revoked": True}
