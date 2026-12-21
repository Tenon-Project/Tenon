"""pip 缓存对象存储：临时对象上传、校验与代次发布（T07）。

复用 ``src/util/s3Utils`` 的签名与存储配置；本组件大文件禁止走
Django 票据代理（S3 降级票据代理面向浏览器小对象），显式识别本地
降级形态并拒绝——缓存大文件只进真实 S3/RustFS，降级期在线回源
不缓存新文件（与 CachePolicy.online_fallback_on_full 语义衔接）。

发布流程：事务外上传临时对象键 → 校验摘要与大小 → 条件更新发布
正式对象键与 ready 状态；失败清理临时对象，不暴露半成品。
"""

from __future__ import annotations

import hashlib

from src.apps.package_proxy.models import Artifact
from src.apps.package_proxy.services import catalog


class StorageError(RuntimeError):
    """存储操作失败：S3 不可用、降级态或校验不符。"""


def artifact_object_key(artifact: Artifact, *, filename: str | None = None) -> str:
    """构造正式对象键（授权域前缀隔离，跨组不混用）。"""
    name = filename or artifact.original_filename
    return f"pip-cache/{artifact.group.group_id}/{artifact.snapshot.canonical_name}/{name}"


def temp_object_key(artifact: Artifact, *, generation: int) -> str:
    """构造代次临时对象键（发布前不可见）。"""
    return (
        f"pip-cache/.staging/{artifact.group.group_id}/"
        f"{artifact.snapshot.canonical_name}/{artifact.id}/{generation}/{artifact.original_filename}"
    )


def sha256_of(data: bytes) -> str:
    """计算字节流的 SHA-256。"""
    return hashlib.sha256(data).hexdigest()


def publish_bytes(
    artifact: Artifact,
    *,
    generation: int,
    data: bytes,
    expected_sha256: str = "",
    holder_keepalive=None,
) -> bool:
    """把字节内容经临时对象发布为正式缓存对象（小文件路径）。

    Args:
        artifact: 目标文件登记。
        generation: 申领代次（条件发布依据）。
        data: 文件字节内容。
        expected_sha256: 可信摘要（为空时计算并回填）。

    Returns:
        发布成功 True；代次被超越 False（复用新结果）。

    Raises:
        StorageError: S3 不可用/本地降级态或摘要不符。
    """
    from src.util.s3Utils import S3StorageUnavailable, get_s3_client, get_s3_bucket

    actual_sha = sha256_of(data)
    if expected_sha256 and expected_sha256 != actual_sha:
        raise StorageError(f"摘要校验不符: {artifact.original_filename}")

    staging_key = temp_object_key(artifact, generation=generation)
    final_key = artifact_object_key(artifact)
    try:
        client = get_s3_client()
        bucket = get_s3_bucket()
    except S3StorageUnavailable as exc:
        raise StorageError("S3 存储不可用（本地降级态不承载 pip 缓存）") from exc

    try:
        from io import BytesIO

        client.put_object(
            bucket,
            staging_key,
            BytesIO(data),
            length=len(data),
            content_type="application/octet-stream",
        )
        # 校验通过的临时对象复制为正式对象（Minio SDK 需要 CopySource 对象）
        from minio.commonconfig import CopySource

        client.copy_object(bucket, final_key, CopySource(bucket, staging_key))
    except S3StorageUnavailable as exc:
        _cleanup_staging_silent(client, bucket, staging_key)
        raise StorageError("S3 写入失败") from exc
    except Exception as exc:
        _cleanup_staging_silent(client, bucket, staging_key)
        raise StorageError(f"S3 写入失败: {type(exc).__name__}") from exc

    published = catalog.publish_artifact(
        artifact,
        generation=generation,
        object_key=final_key,
        sha256=actual_sha,
        size_bytes=len(data),
    )
    # 发布后清理临时对象（代次被超越时亦然：正式对象只属于胜出代次，
    # 临时对象无论如何都不再需要，避免 staging 泄漏膨胀用量）
    _cleanup_staging_silent(client, bucket, staging_key)
    return published


def _cleanup_staging_silent(client, bucket: str, staging_key: str) -> None:
    """清理失败残留的临时对象（尽力而为，不掩盖主错误）。"""
    try:
        client.remove_object(bucket, staging_key)
    except Exception:
        pass


def delete_artifact_object(artifact: Artifact) -> bool:
    """删除正式对象（清理任务调用；先标 deleting 由 catalog 负责）。

    Returns:
        删除成功 True；对象已不存在按成功处理（幂等）。

    Raises:
        StorageError: S3 删除失败（非“对象不存在”类错误）——调用方
        必须回滚 deleting 状态并保留登记，不能当作删除成功。
    """
    from minio.error import S3Error

    from src.util.s3Utils import S3StorageUnavailable, get_s3_client, get_s3_bucket

    if not artifact.object_key:
        return True
    try:
        client = get_s3_client()
        bucket = get_s3_bucket()
    except S3StorageUnavailable as exc:
        raise StorageError("S3 存储不可用") from exc
    try:
        client.remove_object(bucket, artifact.object_key)
    except S3Error as exc:
        if getattr(exc, "code", None) == "NoSuchKey":
            return True  # 幂等：对象已不存在
        raise StorageError(f"S3 删除失败: {exc.code}") from exc
    except Exception as exc:
        raise StorageError(f"S3 删除失败: {type(exc).__name__}") from exc
    return True
