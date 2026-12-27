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
    """读取并规范化容器镜像仓库运行时配置。

    Returns:
        包含主机、协议、服务地址、存储前缀及认证信息的配置字典。
    """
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
    """拼接 Docker Registry v2 在对象存储中的逻辑路径。

    Args:
        *parts: 相对 ``docker/registry/v2`` 的路径分段。

    Returns:
        完整对象存储路径。
    """
    config = get_registry_config()
    prefix_parts = [config["storage_prefix"]] if config["storage_prefix"] else []
    return posixpath.join(*prefix_parts, "docker", "registry", "v2", *parts)


def _normalize_registry_host(value: str) -> tuple[str, str]:
    """拆分仓库地址中的协议与主机端口。

    Args:
        value: 原始主机地址或带协议 URL。

    Returns:
        ``(scheme, host)`` 二元组。
    """
    value = (value or "").strip()
    if value.startswith("http://") or value.startswith("https://"):
        parsed = urlsplit(value)
        return parsed.scheme, parsed.netloc
    return get_registry_config()["scheme"], value


def get_registry_base_url() -> str:
    """返回对外访问镜像仓库的基础 URL。

    Returns:
        形如 ``scheme://host`` 的仓库基础地址。
    """
    config = get_registry_config()
    scheme, host = _normalize_registry_host(config["host"])
    return urlunsplit((scheme, host, "", "", ""))


def get_registry_push_reference(repository: str, tag: str) -> str:
    """构造用于 ``docker push`` 或 ``docker pull`` 的完整镜像引用。

    Args:
        repository: 目标仓库名。
        tag: 镜像标签。

    Returns:
        ``host/repository:tag`` 格式的镜像引用字符串。
    """
    config = get_registry_config()
    _, host = _normalize_registry_host(config["host"])
    return f"{host}/{repository}:{tag}"


def registry_blob_object(digest: str) -> str:
    """计算摘要对应 Blob 在 Registry v2 对象存储中的键名。

    Args:
        digest: 形如 ``sha256:<hex>`` 的摘要。

    Returns:
        Blob ``data`` 对象路径。
    """
    algorithm, hex_digest = digest.split(":", 1)
    return _storage_path(
        "blobs",
        algorithm,
        hex_digest[:2],
        hex_digest,
        "data",
    )


def repository_manifest_revision_link(repository: str, digest: str) -> str:
    """计算仓库 Manifest revision link 文件的对象路径。

    Args:
        repository: 仓库名。
        digest: Manifest 摘要。

    Returns:
        revision ``link`` 对象路径。
    """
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
    """计算仓库标签当前指向 Manifest 的 link 文件路径。

    Args:
        repository: 仓库名。
        tag: 镜像标签。

    Returns:
        ``current/link`` 对象路径。
    """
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
    """计算仓库标签索引目录中指定摘要的 link 文件路径。

    Args:
        repository: 仓库名。
        tag: 镜像标签。
        digest: Manifest 摘要。

    Returns:
        标签索引 ``link`` 对象路径。
    """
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
    """计算仓库引用 Blob layer 的 link 文件路径。

    Args:
        repository: 仓库名。
        digest: Blob 摘要。

    Returns:
        layer ``link`` 对象路径。
    """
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
    """计算字节数据的 SHA-256 摘要字符串。

    Args:
        data: 原始字节内容。

    Returns:
        ``sha256:<hex>`` 格式摘要。
    """
    return f"sha256:{hashlib.sha256(data).hexdigest()}"


def store_registry_link(object_name: str, digest: str) -> bool:
    """将摘要文本写入 Registry 索引 link 对象。

    Args:
        object_name: 目标对象路径。
        digest: 待写入的摘要字符串。

    Returns:
        写入是否成功。
    """
    return upload_bytes_to_s3(digest.encode("utf-8"), object_name, "text/plain")


def store_manifest(repository: str, tag: str, manifest_bytes: bytes, media_type: str) -> tuple[str, int]:
    """写入 Manifest Blob 及其 revision、tag、index 索引文件。

    Args:
        repository: 目标仓库名。
        tag: 目标镜像标签。
        manifest_bytes: Manifest 原始字节内容。
        media_type: Manifest 媒体类型。

    Returns:
        ``(digest, size)`` 二元组。

    Raises:
        RuntimeError: 写入 Manifest Blob 或索引文件失败。
    """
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
    """在指定仓库下写入 Blob layer 的索引 link 文件。

    Args:
        repository: 目标仓库名。
        digest: Blob 摘要。

    Returns:
        写入是否成功。
    """
    return store_registry_link(repository_layer_link(repository, digest), digest)


def manifest_platforms(manifest_data: dict) -> list[dict]:
    """从多架构 Manifest 列表中提取平台描述条目。

    Args:
        manifest_data: 解析后的 Manifest 字典。

    Returns:
        平台信息字典列表。
    """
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
    """根据 Manifest 内容归一化镜像架构名称。

    Args:
        manifest_data: 解析后的 Manifest 字典。
        fallback: 无法识别时的回退架构值。

    Returns:
        规范化后的架构名称。
    """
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
    """返回用于展示的 Blob 对象路径。

    Args:
        digest: Blob 摘要。

    Returns:
        对象存储路径。
    """
    return registry_blob_object(digest)


def manifest_json(data: bytes) -> dict:
    """安全解析 Manifest JSON 字节内容。

    Args:
        data: Manifest 原始字节数据。

    Returns:
        解析后的字典；解析失败时返回空字典。
    """
    try:
        return json.loads(data.decode("utf-8"))
    except Exception:
        return {}


def _manifest_declared_size(manifest_data: dict, visited: set[str]) -> int:
    """递归汇总 Manifest 中声明的配置、层或子 Manifest 大小。

    Args:
        manifest_data: 解析后的 Manifest 字典。
        visited: 已访问摘要集合，避免循环引用。

    Returns:
        镜像声明总字节数。
    """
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
    """根据 registry manifest 内容计算镜像大小，缺失 manifest 时回退到对象大小。

    Args:
        digest: 镜像 Manifest 摘要。
        fallback_object: 摘要对象缺失时的备用对象路径。
        visited: 已访问摘要集合，用于防止循环递归。

    Returns:
        计算得到的镜像总字节数。
    """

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
