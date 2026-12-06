"""从已验证的软件包快照生成确定性 OS SBOM。"""
from __future__ import annotations

import hashlib
import json
import uuid
from urllib.parse import quote

from django.db import transaction

from src.apps.node_manager.models import NodePackageSnapshot, NodeSbomArtifact


_FORMATS = frozenset({NodeSbomArtifact.Format.SPDX_JSON, NodeSbomArtifact.Format.CYCLONEDX_JSON})
_MAX_PACKAGES = 10_000
_MAX_DOCUMENT_BYTES = 8 * 1024 * 1024


class NodeSbomError(Exception):
    def __init__(self, code: str, message: str, http_status: int = 400):
        super().__init__(message)
        self.code = code
        self.message = message
        self.http_status = http_status


def _normalized_packages(snapshot: NodePackageSnapshot) -> list[dict[str, str]]:
    packages = snapshot.packages
    if not isinstance(packages, list) or len(packages) > _MAX_PACKAGES:
        raise NodeSbomError("PACKAGE_SNAPSHOT_INVALID", "软件包快照格式非法", 409)
    normalized: list[dict[str, str]] = []
    for item in packages:
        if not isinstance(item, dict) or set(item) != {"name", "version", "source"}:
            raise NodeSbomError("PACKAGE_SNAPSHOT_INVALID", "软件包快照条目非法", 409)
        name, version, source = item["name"], item["version"], item["source"]
        if not all(isinstance(value, str) and value and len(value) <= 256 for value in (name, version, source)):
            raise NodeSbomError("PACKAGE_SNAPSHOT_INVALID", "软件包快照条目值非法", 409)
        normalized.append({"name": name, "version": version, "source": source})
    normalized.sort(key=lambda item: (item["name"], item["version"], item["source"]))
    return normalized


def _package_ref(item: dict[str, str]) -> str:
    value = "\x00".join((item["name"], item["version"], item["source"])).encode("utf-8")
    return hashlib.sha256(value).hexdigest()[:24]


def _purl(item: dict[str, str]) -> str:
    name = quote(item["name"], safe=".-_")
    version = quote(item["version"], safe=".-_")
    source = quote(item["source"], safe=".-_")
    return f"pkg:generic/{name}@{version}?source={source}"


def _timestamp(value: object) -> str:
    iso_value = value.isoformat() if hasattr(value, "isoformat") else ""
    return iso_value.replace("+00:00", "Z")


def _spdx(snapshot: NodePackageSnapshot, packages: list[dict[str, str]]) -> dict[str, object]:
    namespace = f"https://tenon.invalid/sbom/{snapshot.content_sha256}/spdx-2.3"
    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"node-os-packages-{snapshot.node_id}",
        "documentNamespace": namespace,
        "creationInfo": {"creators": ["Tool: Tenon"], "created": _timestamp(snapshot.collected_at)},
        "packages": [{
            "SPDXID": f"SPDXRef-Package-{_package_ref(item)}",
            "name": item["name"],
            "versionInfo": item["version"],
            "downloadLocation": "NOASSERTION",
            "supplier": "NOASSERTION",
            "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": _purl(item)}],
        } for item in packages],
    }


def _cyclonedx(snapshot: NodePackageSnapshot, packages: list[dict[str, str]]) -> dict[str, object]:
    serial = uuid.uuid5(uuid.NAMESPACE_URL, f"tenon-sbom:{snapshot.content_sha256}:cyclonedx-1.5")
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{serial}",
        "version": 1,
        "metadata": {
            "timestamp": _timestamp(snapshot.collected_at),
            "tools": {"components": [{"type": "application", "name": "Tenon", "version": "1"}]},
        },
        "components": [{
            "type": "library",
            "name": item["name"],
            "version": item["version"],
            "purl": _purl(item),
            "properties": [{"name": "tenon:package_manager", "value": item["source"]}],
        } for item in packages],
    }


def _document(snapshot: NodePackageSnapshot, format_name: str) -> dict[str, object]:
    packages = _normalized_packages(snapshot)
    if format_name == NodeSbomArtifact.Format.SPDX_JSON:
        return _spdx(snapshot, packages)
    if format_name == NodeSbomArtifact.Format.CYCLONEDX_JSON:
        return _cyclonedx(snapshot, packages)
    raise NodeSbomError("SBOM_FORMAT_INVALID", "不支持的 SBOM 格式")


def serialize_artifact(artifact: NodeSbomArtifact, *, include_document: bool = False) -> dict[str, object]:
    value: dict[str, object] = {
        "artifact_id": str(artifact.artifact_id),
        "node_uuid": str(artifact.node_id),
        "package_snapshot_id": str(artifact.package_snapshot_id),
        "format": artifact.format,
        "content_sha256": artifact.content_sha256,
        "created_at": artifact.created_at,
    }
    if include_document:
        value["document"] = artifact.document
    return value


class NodeSbomService:
    @classmethod
    def create_current(cls, *, node_uuid: str, format_name: str, actor) -> NodeSbomArtifact:
        if format_name not in _FORMATS:
            raise NodeSbomError("SBOM_FORMAT_INVALID", "不支持的 SBOM 格式")
        with transaction.atomic():
            snapshot = NodePackageSnapshot.objects.select_for_update().filter(node_id=node_uuid, is_current=True).first()
            if snapshot is None:
                raise NodeSbomError("PACKAGE_SNAPSHOT_NOT_FOUND", "当前节点没有软件包快照", 409)
            document = _document(snapshot, format_name)
            encoded = json.dumps(document, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("utf-8")
            if len(encoded) > _MAX_DOCUMENT_BYTES:
                raise NodeSbomError("SBOM_DOCUMENT_TOO_LARGE", "SBOM 内容超出限制", 409)
            digest = hashlib.sha256(encoded).hexdigest()
            artifact, created = NodeSbomArtifact.objects.get_or_create(
                package_snapshot=snapshot,
                format=format_name,
                defaults={"node_id": node_uuid, "generated_by": actor, "content_sha256": digest, "document": document},
            )
            if created:
                transaction.on_commit(lambda: cls._audit(str(artifact.artifact_id)))
            return artifact

    @staticmethod
    def _audit(artifact_id: str) -> None:
        artifact = NodeSbomArtifact.objects.select_related("node").filter(artifact_id=artifact_id).first()
        if artifact is None:
            return
        from src.apps.core.audit.publisher import default_audit_publisher
        default_audit_publisher.write(
            action_id="node_manager.sbom_generated",
            actor=artifact.generated_by_id,
            node=artifact.node,
            target_type="node_sbom_artifact",
            target_id=str(artifact.artifact_id),
            related_node_uuid=str(artifact.node_id),
            content=f"生成节点 OS SBOM: {artifact.format}",
            payload={"format": artifact.format, "package_snapshot_id": str(artifact.package_snapshot_id)},
            idempotency_key=f"node-sbom:{artifact.artifact_id}:generated",
        )
