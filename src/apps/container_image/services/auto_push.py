"""On-demand, single-repository uploader and bounded Registry reconciliation.

An unbound credential can only bind on the first well-formed upload operation.
The Registry remains the authority for which manifest was actually published.
"""
from __future__ import annotations

import json
import hashlib
import re
from datetime import timedelta
from urllib.parse import parse_qs, urlsplit

from django.db import connection, models, transaction
from django.http import HttpResponse
from django.utils import timezone
from django.utils.dateparse import parse_datetime

from src.apps.container_image.models import ContainerImage, ContainerImageArtifact, ContainerImagePushSession
from src.apps.container_image.utils.registry_storage import (
    digest_for_bytes, get_registry_config, get_registry_push_reference,
    manifest_platforms, registry_blob_object, repository_manifest_revision_link,
    repository_manifest_tag_current_link,
)
from src.apps.core.authz.service import default_authorization_service
from src.util.permissions import PERM_MANAGE_CONTAINER_IMAGE
from src.util.s3Utils import get_s3_object_info, open_s3_read_stream, read_s3_object_text

_PART = r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*"
_REPO = rf"{_PART}(?:/{_PART})*"
_DIGEST = r"sha256:[0-9a-f]{64}"
_TAG = r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}"
_MANIFEST = re.compile(rf"^/v2/(?P<repo>{_REPO})/manifests/(?P<ref>{_TAG}|{_DIGEST})$")
_BLOB = re.compile(rf"^/v2/(?P<repo>{_REPO})/blobs/(?P<ref>{_DIGEST})$")
_UPLOAD = re.compile(rf"^/v2/(?P<repo>{_REPO})/blobs/uploads/(?P<ref>[A-Za-z0-9_.-]{{1,128}})?$")
_SHA = re.compile(rf"^{_DIGEST}$")
_MAX_TAGS = 32
_MAX_METADATA = 4 * 1024 * 1024
_MANIFEST_TYPES = {
    "application/vnd.docker.distribution.manifest.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
}
_INDEX_TYPES = {
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.index.v1+json",
}


def _parse_request(request):
    uri = request.META.get("HTTP_X_ORIGINAL_URI", "")
    method = request.META.get("HTTP_X_ORIGINAL_METHOD", "").upper()
    parsed = urlsplit(uri)
    if parsed.scheme or parsed.netloc or "%" in parsed.path or parsed.fragment:
        return None
    if parsed.path == "/v2/" and method in ("GET", "HEAD") and not parsed.query:
        return ("", "ping", "", method)
    for pattern, kind, methods in (
        (_BLOB, "blob", ("HEAD", "GET")),
        (_UPLOAD, "upload", ("POST", "PATCH", "PUT", "GET")),
        (_MANIFEST, "manifest", ("HEAD", "GET", "PUT")),
    ):
        match = pattern.fullmatch(parsed.path)
        if not match or method not in methods:
            continue
        repo, ref = match["repo"], match["ref"] or ""
        if len(repo) > 255:
            return None
        query = parse_qs(parsed.query, keep_blank_values=True)
        # Cross-repository blob mounts must not become a read/existence oracle.
        if query.get("from") and query["from"] != [repo]:
            return None
        if kind == "upload" and ((method == "POST") == bool(ref)):
            return None
        return (repo, kind, ref, method)
    return None


def _authorized_creator(session, repo):
    user = session.creator
    if not user or not default_authorization_service.check_user_permission(user, PERM_MANAGE_CONTAINER_IMAGE):
        return False
    if ContainerImage.objects.filter(repository=repo).exclude(creator_id=user.id).exists():
        from src.apps.container_image.api.image_manager import _user_is_admin
        if not _user_is_admin(user):
            return False
    return True


def _link_snapshot(repo, tag):
    key = repository_manifest_tag_current_link(repo, tag)
    # Unlike the text convenience helper, this distinguishes a confirmed
    # missing object from storage being unavailable.
    try:
        with open_s3_read_stream(key) as stream:
            data = stream.read(129)
    except FileNotFoundError:
        return None
    if len(data) > 128:
        raise ValueError("Invalid Registry tag link")
    digest = data.decode().strip()
    info = get_s3_object_info(key, hash_local=False)
    if not info:
        raise OSError("Registry tag stat unavailable")
    return {
        "digest": digest,
        "modified": info.last_modified.isoformat(),
        "etag": str(info.etag or ""),
    }


def _tag_lock(repo, tag):
    """Serialize competing session intents and reconciliation for one tag."""
    if connection.vendor == "postgresql":
        key = int.from_bytes(hashlib.sha256(f"registry-push:{repo}\x00{tag}".encode()).digest()[:8], "big", signed=True)
        with connection.cursor() as cursor:
            cursor.execute("SELECT pg_advisory_xact_lock(%s)", [key])


def _other_pending(session, repo, tag):
    return ContainerImagePushSession.objects.filter(
        auto_scope=True, purpose="push", repository=repo, pending_pushes__has_key=tag,
    ).exclude(pk=session.pk).exists()


def authorize_auto_push(session, request):
    parsed = _parse_request(request)
    if not parsed or session.purpose != "push":
        return HttpResponse(status=403)
    repo, kind, ref, method = parsed
    if not repo:
        # Docker login probes /v2/ before it has selected an image.
        return HttpResponse(status=204)
    tagged_put = kind == "manifest" and method == "PUT" and not _SHA.fullmatch(ref)
    may_bind = (kind == "blob" and method == "HEAD") or (kind == "upload" and method == "POST") or (kind == "manifest" and method == "PUT")
    if session.repository and session.repository != repo:
        return HttpResponse(status=403)
    if not session.repository and not may_bind:
        return HttpResponse(status=403)
    if session.repository and not (kind == "manifest" and method == "PUT"):
        if not ContainerImagePushSession.objects.filter(pk=session.pk, repository=repo, status="active", expires_at__gt=timezone.now()).update(last_used_at=timezone.now()):
            return HttpResponse(status=401)
        return HttpResponse(status=204, headers={"X-Registry-Repository": repo})
    with transaction.atomic():
        if tagged_put:
            _tag_lock(repo, ref)
        locked = ContainerImagePushSession.objects.select_for_update(of=("self",)).select_related("creator").get(pk=session.pk)
        now = timezone.now()
        if locked.status != "active" or locked.expires_at <= now:
            return HttpResponse(status=401)
        if locked.repository and locked.repository != repo:
            return HttpResponse(status=403)
        if not locked.repository:
            if not may_bind or not _authorized_creator(locked, repo):
                return HttpResponse(status=403)
            locked.repository = repo
        if kind == "manifest" and method == "PUT":
            if not _authorized_creator(locked, repo):
                return HttpResponse(status=403)
            if tagged_put:
                if ContainerImage.objects.filter(repository=repo, tag=ref).filter(models.Q(immutable=True) | models.Q(status="disabled")).exists():
                    return HttpResponse(status=403)
                if _other_pending(locked, repo, ref):
                    # A separate credential cannot claim the same tag until
                    # the first pending write is reconciled or abandoned.
                    return HttpResponse(status=403)
                if ref not in locked.pending_pushes and len(set(locked.pending_pushes) | set(locked.published_pushes)) >= _MAX_TAGS:
                    return HttpResponse(status=403)
                # Sample only after authorization, before Registry handles the
                # write. An unchanged prior tag cannot create a fresh receipt.
                if ref not in locked.pending_pushes:
                    try:
                        before = _link_snapshot(repo, ref)
                    except Exception:
                        # Storage unavailable / uncertain is not evidence that
                        # a prior tag did not exist.
                        return HttpResponse(status=403)
                    locked.pending_pushes[ref] = {"at": now.isoformat(), "before": before}
                locked.tag = ref
        locked.last_used_at = now
        locked.save(update_fields=["repository", "tag", "pending_pushes", "last_used_at"])
    response = HttpResponse(status=204)
    response["X-Registry-Repository"] = repo
    return response


def _verified_json(digest):
    if not _SHA.fullmatch(digest):
        raise ValueError("Invalid Registry digest")
    with open_s3_read_stream(registry_blob_object(digest)) as stream:
        data = stream.read(_MAX_METADATA + 1)
    if len(data) > _MAX_METADATA or digest_for_bytes(data) != digest:
        raise ValueError("Registry metadata digest/size mismatch")
    value = json.loads(data)
    if not isinstance(value, dict):
        raise ValueError("Invalid Registry metadata")
    return value


def _size(value):
    if type(value) is not int or value < 0 or value >= 2**63:
        raise ValueError("Invalid Registry size")
    return value


def _architecture(value):
    return {"amd64": "x86_64", "x86_64": "x86_64", "arm64": "arm64",
            "aarch64": "arm64", "loong64": "loongarch64", "loongarch64": "loongarch64"}.get(value, "other")


def _description(manifest, config=None):
    labels = (config or {}).get("config") or {}
    labels = labels.get("Labels") or {} if isinstance(labels, dict) else {}
    annotations = manifest.get("annotations") or {}
    for source in (annotations, labels):
        if isinstance(source, dict):
            for key in ("org.opencontainers.image.description", "org.label-schema.description"):
                value = source.get(key)
                if isinstance(value, str) and value.strip():
                    return {"description": value.strip()[:4096]}
    return {}


def _metadata(repo, digest):
    """Read actual Registry content and verify the immutable manifest/config hashes."""
    if read_s3_object_text(repository_manifest_revision_link(repo, digest), max_bytes=128) != digest:
        raise ValueError("Registry revision link missing")
    manifest = _verified_json(digest)
    media_type = manifest.get("mediaType")
    if manifest.get("schemaVersion") != 2:
        raise ValueError("Unsupported Registry manifest schema")
    if media_type in _INDEX_TYPES:
        children = manifest.get("manifests")
        if not isinstance(children, list) or not children or len(children) > 64:
            raise ValueError("Invalid Registry index")
        total = 0
        # Most indexes have direct image-manifest children. Bound recursion and
        # metadata reads rather than traversing an arbitrary supplied graph.
        for descriptor in children:
            child = _verified_json(descriptor["digest"])
            if child.get("mediaType") in _MANIFEST_TYPES:
                total += _size(child["config"]["size"]) + sum(_size(layer["size"]) for layer in child["layers"])
            else:
                total += _size(descriptor["size"])
        platforms = manifest_platforms(manifest)
        architectures = {_architecture(platform["architecture"]) for platform in platforms if platform["os"] not in ("", "unknown") and platform["architecture"] not in ("", "unknown")}
        architecture = next(iter(architectures)) if len(architectures) == 1 else "multi"
        return {"architecture": architecture, "media_type": media_type, "platforms": platforms,
                "total_size": _size(total), "config_object": "", **_description(manifest)}
    if media_type not in _MANIFEST_TYPES:
        raise ValueError("Unsupported Registry media type")
    config_digest = manifest["config"]["digest"]
    config = _verified_json(config_digest)
    total = _size(manifest["config"]["size"]) + sum(_size(layer["size"]) for layer in manifest["layers"])
    architecture = _architecture(config.get("architecture"))
    platform = {"architecture": config.get("architecture", ""), "os": config.get("os", ""), "variant": config.get("variant", ""), "digest": digest}
    return {"architecture": architecture, "media_type": media_type, "platforms": [platform], "total_size": _size(total),
            "config_object": registry_blob_object(config_digest), **_description(manifest, config)}


def reconcile_one(session_id):
    session = ContainerImagePushSession.objects.filter(pk=session_id, auto_scope=True, purpose="push").first()
    if not session or not session.repository or not session.pending_pushes:
        return 0
    from src.apps.container_image.api.image_manager import _image_object_prefix
    from src.apps.core.audit.publisher import default_audit_publisher
    import uuid

    synced = 0
    for tag, intent in list(session.pending_pushes.items()):
        with transaction.atomic():
            _tag_lock(session.repository, tag)
            locked = ContainerImagePushSession.objects.select_for_update(of=("self",)).select_related("creator").get(pk=session.pk)
            if locked.pending_pushes.get(tag) != intent:
                continue
            try:
                snapshot = _link_snapshot(locked.repository, tag)
                if not snapshot or snapshot == intent["before"] or not _SHA.fullmatch(snapshot["digest"]):
                    if locked.expires_at + timedelta(hours=1) <= timezone.now() and snapshot == intent["before"]:
                        # Confirmed unchanged storage; erase abandoned intent
                        # under the same tag lock before a later session can
                        # claim it. A stale worker must not publish its receipt.
                        locked.pending_pushes.pop(tag, None)
                        locked.save(update_fields=["pending_pushes"])
                    continue
                if parse_datetime(snapshot["modified"]) < parse_datetime(intent["at"]).replace(microsecond=0):
                    continue
                digest = snapshot["digest"]
                metadata = _metadata(locked.repository, digest)
                # A concurrent same-session write may have changed the tag
                # while its immutable manifest/config objects were read.
                if _link_snapshot(locked.repository, tag) != snapshot:
                    continue
            except (FileNotFoundError, ValueError, KeyError, TypeError, OSError):
                continue
            except Exception:
                # A storage transport failure must leave the intent reserved
                # rather than permit another session to claim it.
                continue
            # Do not re-enable disabled or overwrite immutable metadata.
            if ContainerImage.objects.filter(repository=locked.repository, tag=tag, immutable=True).exists():
                continue
            if not _authorized_creator(locked, locked.repository):
                continue
            image_id = uuid.uuid4()
            cfg = get_registry_config()
            image, _ = ContainerImage.objects.get_or_create(
                repository=locked.repository, tag=tag, architecture=metadata["architecture"],
                defaults={"id": image_id, "name": locked.repository.split("/")[-1],
                          "creator": locked.creator, "object_prefix": _image_object_prefix(str(image_id))},
            )
            if image.immutable or image.status == "disabled":
                continue
            image.digest = digest
            image.source_type = "docker_push"
            image.source_reference = get_registry_push_reference(locked.repository, tag)
            image.registry_path = "/".join(filter(None, [cfg["storage_prefix"], "docker/registry/v2/repositories", locked.repository]))
            image.manifest_object = repository_manifest_revision_link(locked.repository, digest)
            image.status = "ready"
            for key, value in metadata.items():
                setattr(image, key, value)
            image.save()
            ContainerImageArtifact.objects.update_or_create(
                image=image, file_name=digest.replace(":", "_"),
                defaults={"artifact_type": "manifest", "object_name": registry_blob_object(digest),
                          "digest": digest, "media_type": image.media_type, "size": image.total_size, "uploaded": True},
            )
            locked.pending_pushes.pop(tag, None)
            locked.published_pushes[tag] = {"image_id": str(image.id), "digest": digest}
            locked.save(update_fields=["pending_pushes", "published_pushes"])
            transaction.on_commit(lambda user=locked.creator, repo=locked.repository, tag=tag:
                default_audit_publisher.write_audit(user, "同步Docker Push镜像", "容器镜像管理", f"{repo}:{tag}"))
            synced += 1
    return synced


def reconcile_pending_pushes():
    # Bound the amount of Registry/S3 IO per scheduler tick. An old intent is
    # released only under its tag lock after confirmed unchanged storage.
    with transaction.atomic():
        ids = list(ContainerImagePushSession.objects.filter(
            auto_scope=True, purpose="push",
        ).exclude(pending_pushes={}).order_by(
            models.F("last_reconcile_at").asc(nulls_first=True), "created_at", "pk",
        ).select_for_update(skip_locked=True).values_list("id", flat=True)[:16])
        # Advance the independent fairness cursor before any remote IO; a
        # failing/hung intent cannot repeatedly hide newer upload receipts.
        ContainerImagePushSession.objects.filter(pk__in=ids).update(last_reconcile_at=timezone.now())
    return sum(reconcile_one(session_id) for session_id in ids)
