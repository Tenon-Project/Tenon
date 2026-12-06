import hashlib
import json
import posixpath
from urllib.parse import urlsplit, urlunsplit

from django.conf import settings

from src.util.s3Utils import (
    file_exists_in_s3,
    get_s3_object_info,
    read_s3_object_text,
    upload_bytes_to_s3,
)


def get_registry_config() -> dict:
    config = settings.CONTAINER_REGISTRY
    storage_prefix = (config.get("STORAGE_PREFIX") or "").strip("/")
    if storage_prefix.endswith("/docker/registry/v2"):
        storage_prefix = storage_prefix[: -len("/docker/registry/v2")].strip("/")
    elif storage_prefix == "docker/registry/v2":
        storage_prefix = ""
    return {
        "host": config.get("HOST") or "localhost:5000",
        "scheme": config.get("SCHEME") or "http",
        "service_url": config.get("SERVICE_URL") or "http://registry:5000",
        "storage_prefix": storage_prefix,
        "username": config.get("USERNAME") or "",
        "password": config.get("PASSWORD") or "",
    }


def _storage_path(*parts: str) -> str:
    config = get_registry_config()
    prefix_parts = [config["storage_prefix"]] if config["storage_prefix"] else []
    return posixpath.join(*prefix_parts, "docker", "registry", "v2", *parts)


def _normalize_registry_host(value: str) -> tuple[str, str]:
    value = (value or "").strip()
    if value.startswith("http://") or value.startswith("https://"):
        parsed = urlsplit(value)
        return parsed.scheme, parsed.netloc
    return get_registry_config()["scheme"], value


def get_registry_base_url() -> str:
    config = get_registry_config()
    scheme, host = _normalize_registry_host(config["host"])
    return urlunsplit((scheme, host, "", "", ""))


def get_registry_push_reference(repository: str, tag: str) -> str:
    config = get_registry_config()
    _, host = _normalize_registry_host(config["host"])
    return f"{host}/{repository}:{tag}"


def registry_blob_object(digest: str) -> str:
    algorithm, hex_digest = digest.split(":", 1)
    return _storage_path(
        "blobs",
        algorithm,
        hex_digest[:2],
        hex_digest,
        "data",
    )


def repository_manifest_revision_link(repository: str, digest: str) -> str:
    algorithm, hex_digest = digest.split(":", 1)
    return _storage_path(
        "repositories",
        repository,
        "_manifests",
        "revisions",
        algorithm,
        hex_digest,
        "link",
    )


def repository_manifest_tag_current_link(repository: str, tag: str) -> str:
    return _storage_path(
        "repositories",
        repository,
        "_manifests",
        "tags",
        tag,
        "current",
        "link",
    )


def repository_manifest_tag_index_link(repository: str, tag: str, digest: str) -> str:
    algorithm, hex_digest = digest.split(":", 1)
    return _storage_path(
        "repositories",
        repository,
        "_manifests",
        "tags",
        tag,
        "index",
        algorithm,
        hex_digest,
        "link",
    )


def repository_layer_link(repository: str, digest: str) -> str:
    algorithm, hex_digest = digest.split(":", 1)
    return _storage_path(
        "repositories",
        repository,
        "_layers",
        algorithm,
        hex_digest,
        "link",
    )


def digest_for_bytes(data: bytes) -> str:
    return f"sha256:{hashlib.sha256(data).hexdigest()}"


def store_registry_link(object_name: str, digest: str) -> bool:
    return upload_bytes_to_s3(digest.encode("utf-8"), object_name, "text/plain")


def store_manifest(repository: str, tag: str, manifest_bytes: bytes, media_type: str) -> tuple[str, int]:
    digest = digest_for_bytes(manifest_bytes)
    blob_object = registry_blob_object(digest)
    if not file_exists_in_s3(blob_object):
        if not upload_bytes_to_s3(manifest_bytes, blob_object, media_type or "application/octet-stream"):
            raise RuntimeError("Manifest写入S3存储失败")
    link_objects = [
        repository_manifest_revision_link(repository, digest),
        repository_manifest_tag_current_link(repository, tag),
        repository_manifest_tag_index_link(repository, tag, digest),
    ]
    for object_name in link_objects:
        if not store_registry_link(object_name, digest):
            raise RuntimeError("Manifest索引写入S3存储失败")
    return digest, len(manifest_bytes)


def store_blob_link(repository: str, digest: str) -> bool:
    return store_registry_link(repository_layer_link(repository, digest), digest)


def manifest_platforms(manifest_data: dict) -> list[dict]:
    platforms = []
    for item in manifest_data.get("manifests") or []:
        platform = item.get("platform") or {}
        if platform:
            platforms.append({
                "os": platform.get("os", ""),
                "architecture": platform.get("architecture", ""),
                "variant": platform.get("variant", ""),
                "digest": item.get("digest", ""),
            })
    return platforms


def normalize_architecture_from_manifest(manifest_data: dict, fallback: str = "multi") -> str:
    if manifest_data.get("manifests"):
        return "multi"
    architecture = (manifest_data.get("architecture") or "").lower()
    if architecture in ("amd64", "x86_64"):
        return "x86_64"
    if architecture in ("aarch64", "arm64"):
        return "arm64"
    if architecture in ("loong64", "loongarch64"):
        return "loongarch64"
    return fallback or "other"


def object_name_for_display(digest: str) -> str:
    return registry_blob_object(digest)


def manifest_json(data: bytes) -> dict:
    try:
        return json.loads(data.decode("utf-8"))
    except Exception:
        return {}


def _manifest_declared_size(manifest_data: dict, visited: set[str]) -> int:
    config = manifest_data.get("config") if isinstance(manifest_data, dict) else {}
    layers = manifest_data.get("layers") if isinstance(manifest_data, dict) else []
    if isinstance(config, dict) or isinstance(layers, list):
        total = 0
        if isinstance(config, dict):
            total += int(config.get("size") or 0)
        for layer in layers if isinstance(layers, list) else []:
            if isinstance(layer, dict):
                total += int(layer.get("size") or 0)
        if total > 0:
            return total

    total = 0
    manifests = manifest_data.get("manifests") if isinstance(manifest_data, dict) else []
    for child in manifests if isinstance(manifests, list) else []:
        if not isinstance(child, dict):
            continue
        child_digest = str(child.get("digest") or "").strip()
        child_size = calculate_registry_image_size(child_digest, visited=visited) if child_digest else 0
        total += child_size or int(child.get("size") or 0)
    return total


def calculate_registry_image_size(
    digest: str,
    *,
    fallback_object: str = "",
    visited: set[str] | None = None,
) -> int:
    """根据 registry manifest 内容计算镜像大小，缺失 manifest 时回退到对象大小。"""

    visited = visited or set()
    digest = str(digest or "").strip().lower()
    if digest and not digest.startswith("sha256:"):
        digest = f"sha256:{digest}"
    if digest in visited:
        return 0
    if digest:
        visited.add(digest)

    object_names = []
    if digest:
        object_names.append(registry_blob_object(digest))
    fallback_object = str(fallback_object or "").strip()
    if fallback_object and fallback_object not in object_names:
        object_names.append(fallback_object)

    for object_name in object_names:
        manifest_text = read_s3_object_text(object_name) or ""
        if not manifest_text:
            continue
        manifest_data = manifest_json(manifest_text.encode("utf-8"))
        declared_size = _manifest_declared_size(manifest_data, visited)
        if declared_size > 0:
            return declared_size

    for object_name in object_names:
        info = get_s3_object_info(object_name)
        if info:
            return int(info.size or 0)
    return 0
