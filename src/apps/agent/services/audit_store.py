"""审计正文的内容寻址存储。

参照 llama-swap 的审计设计：
- 累积上下文每轮重发，同一段历史在后续请求里**重复出现**。直接整段存
  会让存储量随轮次平方增长。
- 因此按「一条消息一个块」切分，每块 zstd 压缩后取 sha256 作为对象键，
  相同内容自然命中同一块，用 `refcount` 记引用数。

为什么用对象存储而不是数据库列：块是只读大对象，放进数据库会让每次
审计查询都可能把正文一起扫出来。库表只存哈希与字节数。

为什么用 `refcount` 而不是「到期时间在块上」：块的存活由引用它的审计
记录决定，记录删完才删块。把到期时间放块上会导致两条记录共享的块被
第一条记录的清理提前删除。

外部副作用约束：对象上传与删除都在数据库事务**之外**完成。事务内做
外部 IO 会在回滚后留下无主对象（项目硬规定）。
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from io import BytesIO
from typing import Sequence

from django.db import transaction
from django.db.models import F

from src.apps.agent.models import AgentAuditBlock
from src.util.logger import Log


#: 内容寻址对象的键前缀；与产物命名空间分开，便于按前缀清理。
BLOCK_KEY_PREFIX = "agent-audit"

#: 单块原始字节上限。超过则拒绝存储（记 `complete=False`），避免一次请求
#: 把超大正文推给对象存储拖慢审计路径。
MAX_BLOCK_BYTES = 8 * 1024 * 1024

#: zstd 压缩级别。审计正文是文本，3 级在压缩率与 CPU 之间比较平衡。
ZSTD_LEVEL = 3

#: 审计正文默认保留天数。
DEFAULT_RETENTION_DAYS = 365


@dataclass(frozen=True)
class StoredBlock:
    """一次块写入的结果。

    Attributes
    ----------
    block:
        数据库记录。
    stored_bytes:
        本次真正新增的存储量（压缩后）；去重命中时为 0。
    shared_bytes:
        因去重复用而节省的字节数。
    """

    block: AgentAuditBlock
    stored_bytes: int
    shared_bytes: int


class BlockTooLarge(ValueError):
    """块超过单块上限。"""


def _block_key(sha256: str) -> str:
    """块在对象存储里的键。

    按哈希前两位分目录：单目录下对象过多时某些 S3 兼容实现列举会变慢。
    """
    return f"{BLOCK_KEY_PREFIX}/{sha256[:2]}/{sha256}.zst"


def _serialize(payload: object) -> bytes:
    """把待审计内容序列化成字节。

    Parameters
    ----------
    payload:
        字符串或可 JSON 序列化的结构。

    Returns
    -------
    bytes
        UTF-8 字节。
    """
    if isinstance(payload, (bytes, bytearray)):
        return bytes(payload)
    if isinstance(payload, str):
        return payload.encode("utf-8")
    return json.dumps(payload, ensure_ascii=False, sort_keys=True, default=str).encode("utf-8")


def _compress(data: bytes) -> bytes:
    """zstd 压缩。

    Raises
    ------
    RuntimeError
        `zstandard` 不可用时抛出——静默降级为不压缩会让存储量预期失真。
    """
    import zstandard

    return zstandard.ZstdCompressor(level=ZSTD_LEVEL).compress(data)


def _decompress(data: bytes) -> bytes:
    """zstd 解压。"""
    import zstandard

    return zstandard.ZstdDecompressor().decompress(data)


def store_block(payload: object) -> StoredBlock:
    """把一段正文按内容寻址存起来。

    Parameters
    ----------
    payload:
        待存储内容；字符串或 JSON 可序列化结构。

    Returns
    -------
    StoredBlock
        块记录与存储统计。

    Raises
    ------
    BlockTooLarge
        原始内容超过 `MAX_BLOCK_BYTES`。
    """
    raw = _serialize(payload)
    if len(raw) > MAX_BLOCK_BYTES:
        raise BlockTooLarge(f"审计正文超过单块上限（{len(raw)} > {MAX_BLOCK_BYTES} 字节）")
    digest = hashlib.sha256(raw).hexdigest()

    # 先查已有块：命中就只加引用，不重复上传。
    existing = AgentAuditBlock.objects.filter(sha256=digest).first()
    if existing is not None:
        AgentAuditBlock.objects.filter(pk=existing.pk).update(refcount=F("refcount") + 1)
        existing.refresh_from_db()
        return StoredBlock(
            block=existing,
            stored_bytes=0,
            shared_bytes=int(existing.compressed_bytes),
        )

    compressed = _compress(raw)
    object_key = _block_key(digest)

    # 外部副作用（上传）在事务之外；上传失败则不落库，避免记录指向不存在的对象。
    uploaded = _upload(object_key, compressed)
    if not uploaded:
        raise RuntimeError(f"审计块上传失败: {digest[:12]}")

    with transaction.atomic():
        block, created = AgentAuditBlock.objects.get_or_create(
            sha256=digest,
            defaults={
                "original_bytes": len(raw),
                "compressed_bytes": len(compressed),
                "storage_key": object_key,
                "refcount": 1,
            },
        )
        if not created:
            # 并发下别人先写了同一块：放弃自己的上传结果，改为加引用。
            # 对象键与内容一致，重复上传覆盖的是同一份内容，不会错乱。
            AgentAuditBlock.objects.filter(pk=block.pk).update(refcount=F("refcount") + 1)
            block.refresh_from_db()
            return StoredBlock(
                block=block,
                stored_bytes=0,
                shared_bytes=int(block.compressed_bytes),
            )
    return StoredBlock(block=block, stored_bytes=len(compressed), shared_bytes=0)


def release_block(sha256: str) -> bool:
    """释放一次引用；引用归零时删除对象与记录。

    Parameters
    ----------
    sha256:
        块哈希。

    Returns
    -------
    bool
        是否真正删除了块。
    """
    with transaction.atomic():
        block = (
            AgentAuditBlock.objects.select_for_update()
            .filter(sha256=str(sha256))
            .first()
        )
        if block is None:
            return False
        if block.refcount <= 1:
            object_key = block.storage_key
            block.delete()
        else:
            AgentAuditBlock.objects.filter(pk=block.pk).update(refcount=F("refcount") - 1)
            return False

    # 对象删除在事务外；失败只记录，块记录已删——宁可留一个孤儿对象，
    # 也不要让引用计数与记录不一致。
    if not _delete(object_key):
        Log.warning(f"[Agent] 审计块对象删除失败，记录已删除 key={object_key}")
    return True


def read_block(sha256: str) -> bytes | None:
    """按哈希读回正文。

    Parameters
    ----------
    sha256:
        块哈希。

    Returns
    -------
    bytes | None
        原始字节；块不存在或对象读取失败时为 None。
    """
    block = AgentAuditBlock.objects.filter(sha256=str(sha256)).first()
    if block is None:
        return None
    compressed = _download(block.storage_key)
    if compressed is None:
        return None
    try:
        return _decompress(compressed)
    except Exception as error:  # noqa: BLE001 - 损坏块要能报出来而不是崩
        Log.warning(f"[Agent] 审计块解压失败 key={block.storage_key}: {error}")
        return None


def release_blocks(hashes: Sequence[str]) -> int:
    """批量释放引用。

    Returns
    -------
    int
        真正删除的块数。
    """
    deleted = 0
    for digest in hashes:
        if digest and release_block(str(digest)):
            deleted += 1
    return deleted


def storage_usage() -> dict[str, int]:
    """当前审计块的存储占用。

    Returns
    -------
    dict[str, int]
        含 `blocks`（块数）/`original_bytes`/`compressed_bytes`。
    """
    from django.db.models import Count, Sum

    summary = AgentAuditBlock.objects.aggregate(
        blocks=Count("id"),
        original_bytes=Sum("original_bytes"),
        compressed_bytes=Sum("compressed_bytes"),
    )
    return {
        "blocks": int(summary["blocks"] or 0),
        "original_bytes": int(summary["original_bytes"] or 0),
        "compressed_bytes": int(summary["compressed_bytes"] or 0),
    }


def _byte_client():
    """审计块专用的对象存储客户端（短超时、少重试）。

    审计正文是**旁路**：存不下不该让用户等。SDK 默认 5 次重试 + 长超时，
    在对象存储不可用时会让每次 LLM 请求的收尾空等约 24 秒（真机上实测
    到该延迟）。这里收紧到 2 次重试、2 秒连接超时、5 秒读超时——够覆盖
    一次网络抖动，又不会把请求拖住。

    Returns
    -------
    Any
        配置了短超时的 S3存储 客户端。
    """
    from src.util import s3Utils

    return s3Utils.get_s3_client(
        connect_timeout=2.0, read_timeout=5.0, retries=2,
    )


def _upload(object_key: str, payload: bytes) -> bool:
    """上传对象；失败返回 False。S3 未配置或降级时自动落本地存储。"""
    from src.util import s3Utils

    if s3Utils._s3_mode().use_local:
        try:
            info = s3Utils._local().put_bytes(
                s3Utils.get_s3_bucket(), object_key, payload, "application/zstd",
            )
            s3Utils._register_fallback_object(object_key, info.size, info.sha256)
            return True
        except Exception as error:  # noqa: BLE001 - 上传失败由调用方转成明确错误
            Log.warning(f"[Agent] 本地审计块写入异常 key={object_key}: {error}")
            return False

    try:
        client = _byte_client()
        s3Utils.ensure_bucket_exists(client)
        client.put_object(
            s3Utils.get_s3_bucket(),
            object_key,
            BytesIO(payload),
            length=len(payload),
            content_type="application/zstd",
        )
        return True
    except Exception as error:  # noqa: BLE001 - 上传失败由调用方转成明确错误
        if s3Utils._degrade_and_retry_local(f"审计块上传异常 key={object_key}: {error}"):
            try:
                info = s3Utils._local().put_bytes(
                    s3Utils.get_s3_bucket(), object_key, payload, "application/zstd",
                )
                s3Utils._register_fallback_object(object_key, info.size, info.sha256)
                return True
            except Exception as local_exc:  # noqa: BLE001
                Log.warning(f"[Agent] 本地降级审计块写入异常 key={object_key}: {local_exc}")
                return False
        Log.warning(f"[Agent] 审计块上传异常 key={object_key}: {error}")
        return False


def _download(object_key: str) -> bytes | None:
    """下载对象；失败返回 None。"""
    from src.util import s3Utils

    if s3Utils._s3_mode().use_local:
        return s3Utils._local().read_bytes(s3Utils.get_s3_bucket(), object_key)

    try:
        client = _byte_client()
        response = client.get_object(s3Utils.get_s3_bucket(), object_key)
        try:
            return response.read()
        finally:
            response.close()
            response.release_conn()
    except Exception as error:  # noqa: BLE001 - 对象缺失与网络故障都当"读不到"
        Log.warning(f"[Agent] 审计块下载失败 key={object_key}: {error}")
        return s3Utils._local().read_bytes(s3Utils.get_s3_bucket(), object_key)


def _delete(object_key: str) -> bool:
    """删除对象；失败返回 False。"""
    from src.util import s3Utils

    if not object_key:
        return True
    try:
        return bool(s3Utils.delete_file_from_s3(object_key))
    except Exception as error:  # noqa: BLE001 - 删除失败不能影响已提交的状态
        Log.warning(f"[Agent] 审计块删除异常 key={object_key}: {error}")
        return False


__all__ = [
    "BLOCK_KEY_PREFIX",
    "BlockTooLarge",
    "DEFAULT_RETENTION_DAYS",
    "MAX_BLOCK_BYTES",
    "StoredBlock",
    "ZSTD_LEVEL",
    "read_block",
    "release_block",
    "release_blocks",
    "storage_usage",
    "store_block",
]