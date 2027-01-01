"""S3 存储降级的本地文件系统后端。

路径布局：``<S3.LOCAL_ROOT>/<bucket>/<object_key>``（默认根 ``data/objectstore``）。
安全约束：
- 对象键拒绝 ``..``、绝对路径与空段，解析后的真实路径必须保持在 bucket 根内，防止路径穿越；
- 通过逐段符号链接检查拦截符号链接逃逸；
- 所有写入采用原子落盘（临时文件 + ``os.replace``），避免读取到半成品对象。

降级恢复后由 ``apps.s3_storage.recovery`` 将对象迁回 S3。
"""

from __future__ import annotations

import hashlib
import fcntl
import os
import re
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import BinaryIO, Iterable, Iterator

# 单次复制或哈希的分块大小（1 MiB）。
_CHUNK_SIZE = 1024 * 1024
_TEMP_NAME = re.compile(r"\..+\.tmp-\d+-[0-9a-f]{8}\Z")


class LocalStorageError(Exception):
    """本地存储后端错误（路径非法、IO 失败等）。"""


@dataclass(frozen=True)
class LocalObjectInfo:
    """本地对象的元数据快照。"""

    size: int
    sha256: str
    content_type: str
    last_modified: datetime | None = None


def local_root() -> Path:
    """返回绝对化的本地存储根目录（相对路径基于 BASE_DIR）。

    优先级：数据库设置（``storage.object_local_root``）-> 环境变量
    ``S3_LOCAL_ROOT`` -> ``data/objectstore``。每次调用都会重新读取，使界面
    修改无需重启进程即可生效。

    Returns:
        Path: 当前本地对象存储根目录的绝对路径。
    """
    from django.conf import settings

    configured = ""
    try:
        from src.apps.node_manager.services.storage_settings import storage_settings

        configured = str(storage_settings().get("object_local_root") or "").strip()
    except Exception as error:  # noqa: BLE001 - 设置不可读时必须记录日志而不是静默吞掉。
        from src.util.logger import Log

        Log.warning(f"读取对象存储根目录设置失败，回退环境变量: {type(error).__name__}: {error}")
        configured = ""
    if not configured:
        configured = str(settings.S3.get('LOCAL_ROOT') or 'data/objectstore')
    path = Path(configured)
    if not path.is_absolute():
        path = Path(settings.BASE_DIR) / path
    return path


def _bucket_root(bucket: str) -> Path:
    """返回经过校验的存储桶根目录。

    Args:
        bucket: 待校验和解析的存储桶名称。

    Returns:
        Path: ``local_root()`` 下对应的存储桶目录路径。

    Raises:
        LocalStorageError: 存储桶名称非法或指向符号链接时抛出。
    """
    safe_bucket = str(bucket or '').strip()
    if not safe_bucket or safe_bucket.startswith('.') or any(token in safe_bucket for token in ('..', '/', '\\', '\x00')):
        raise LocalStorageError(f"非法 bucket 名: {bucket!r}")
    root = local_root() / safe_bucket
    if root.is_symlink():
        raise LocalStorageError(f"bucket 不允许使用符号链接: {bucket!r}")
    return root


def _resolve_object_path(bucket: str, object_key: str) -> Path:
    """将对象键解析为本地路径，并确保不逃逸出存储桶根目录。

    Args:
        bucket: 存储桶名称。
        object_key: 以正斜杠分隔的相对对象键。

    Returns:
        Path: 经过校验的本地对象文件路径。

    Raises:
        LocalStorageError: 对象键非法或路径包含符号链接时抛出。
    """
    key = str(object_key or '')
    parts = key.split('/')
    if '\\' in key or '\x00' in key or any(part in ('', '.', '..') or _TEMP_NAME.fullmatch(part) for part in parts):
        raise LocalStorageError(f"非法对象键: {object_key!r}")
    target = _bucket_root(bucket)
    for part in parts:
        target = target / part
        if target.is_symlink():
            raise LocalStorageError(f"对象路径不允许使用符号链接: {object_key!r}")
    return target


def _has_no_symlink_segments(root: Path, relative: Path) -> bool:
    """检查 ``root / relative`` 的每一段路径均不是符号链接。

    仅检查末端段不足以防止逃逸：中间目录若为符号链接，写入或删除会顺着它
    越界。读取、删除和前缀删除必须共用本校验。

    Args:
        root: 候选根目录。
        relative: 相对该根目录的路径。

    Returns:
        bool: 路径全程不包含符号链接时返回 ``True``。
    """
    probe = root
    for part in relative.parts:
        probe = probe / part
        try:
            if probe.is_symlink():
                return False
        except OSError:
            return False
    return True


def _resolve_readable_object_path(bucket: str, object_key: str) -> Path:
    """解析可读对象路径；当前根不存在时回退至历史根目录。

    切换 ``object_local_root`` 后旧对象仍留在历史根目录中。回退顺序：当前根 ->
    持久化历史根 -> Redis 缓存 -> 环境变量。仅读取回退，写入始终落当前根。

    Args:
        bucket: 存储桶名称。
        object_key: 待定位的对象键。

    Returns:
        Path: 已存在的对象路径（当前根或历史根），若均不存在则返回主路径。
    """
    primary = _resolve_object_path(bucket, object_key)
    if primary.exists():
        return primary
    # primary 已包含 bucket 段（local_root()/<bucket>/<key>），相对化后直接拼接至历史根避免重复。
    try:
        relative = primary.relative_to(local_root())
    except ValueError:
        return primary
    for candidate_root in _fallback_read_roots():
        candidate = candidate_root / relative
        # 历史根同样逐段拒绝符号链接，防止借回退读取绕过路径约束。
        if not _has_no_symlink_segments(candidate_root, relative):
            continue
        if candidate.is_file():
            return candidate
    return primary


_PREVIOUS_ROOT_CACHE_KEY = "s3_local_root_previous"
#: 历史根目录持久化文件名。固定置于项目数据目录，避免跨父目录切换（A->B->C）丢失历史。
_ROOT_HISTORY_FILENAME = ".object_root_history.json"
#: 历史根目录保留上限，控制每次读取时的目录探测开销。
_ROOT_HISTORY_LIMIT = 5


def _history_file() -> Path:
    """返回位于 ``BASE_DIR/data`` 下的历史根目录持久化文件路径。

    Returns:
        Path: 历史根目录 JSON 文件的绝对路径。
    """
    from django.conf import settings

    base = Path(settings.BASE_DIR) / "data"
    return base / _ROOT_HISTORY_FILENAME


def _persisted_root_history() -> tuple[str, ...]:
    """读取持久化的历史根目录列表，并合并兼容旧位置的历史文件。

    Redis 属于易失缓存，容器重启或清缓存会丢失，因此历史根必须落盘；旧版本
    将文件保存在当前根的父目录，升级后需合并去重两处内容。

    Returns:
        tuple[str, ...]: 去重后的历史根目录路径元组，最近切换的排在最前。
    """
    import json

    def _load(path: Path) -> tuple[str, ...]:
        """从磁盘加载包含非空根目录路径的 JSON 列表。

        Args:
            path: 待读取的历史文件路径。

        Returns:
            tuple[str, ...]: 解析出的根目录路径元组；读取失败或格式非法时返回空元组。
        """
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return ()
        if not isinstance(payload, list):
            return ()
        return tuple(str(item) for item in payload if str(item or "").strip())

    merged: list[str] = []
    for path in (_history_file(), _legacy_history_file()):
        for item in _load(path):
            if item not in merged:
                merged.append(item)
    return tuple(merged)


def _legacy_history_file() -> Path:
    """返回旧版本历史文件位置（当前根父目录），仅用于升级兼容读取。

    Returns:
        Path: 旧版历史文件路径；无法解析当前根时返回 ``Path('/nonexistent')``。
    """
    try:
        return local_root().parent / _ROOT_HISTORY_FILENAME
    except Exception:  # noqa: BLE001 - 根不可解析时无旧位置可读。
        return Path("/nonexistent")


def record_previous_root(previous: str) -> None:
    """记录切换前的存储根目录，供跨进程回退读取使用。

    同时写入磁盘历史文件（耐重启与清缓存）和 Redis（供 panel/worker/scheduler 共享）。

    Args:
        previous: 切换前的 ``object_local_root`` 路径字符串。
    """
    import json

    from django.core.cache import cache

    normalized = str(previous or "").strip()
    if not normalized:
        return
    history = list(_persisted_root_history())
    if normalized in history:
        history.remove(normalized)
    history.insert(0, normalized)
    trimmed = history[:_ROOT_HISTORY_LIMIT]
    try:
        path = _history_file()
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_name(f"{path.name}.tmp.{os.getpid()}")
        temporary.write_text(json.dumps(trimmed, ensure_ascii=False), encoding="utf-8")
        os.replace(temporary, path)
    except OSError as error:
        from src.util.logger import Log

        Log.warning(f"持久化对象存储历史根失败: {type(error).__name__}: {error}")
    try:
        cache.set(_PREVIOUS_ROOT_CACHE_KEY, normalized, timeout=None)
    except Exception as error:  # noqa: BLE001 - 缓存失败仅影响回退读取速度。
        from src.util.logger import Log

        Log.warning(f"记录对象存储旧根失败: {type(error).__name__}: {error}")


def is_temporary_object_key(object_key: str) -> bool:
    """判断对象键是否指向本模块的内部临时上传文件。

    临时文件不是正式对象，批量枚举（含历史根）必须统一过滤，避免将其误报为删除失败。

    Args:
        object_key: 待检查的对象键或路径片段。

    Returns:
        bool: 任意路径段匹配临时上传文件命名规则时返回 ``True``。
    """
    return any(_TEMP_NAME.fullmatch(part) for part in Path(object_key).parts)


def historical_read_roots() -> tuple[Path, ...]:
    """返回实际存在的历史根目录列表，供业务层跨根枚举使用。

    批量删除也应检查历史根，确保仅存在于旧根中的对象能够被清理。

    Returns:
        tuple[Path, ...]: 不含当前根且实际存在的历史根目录元组。
    """
    return _fallback_read_roots()


def _fallback_read_roots() -> tuple[Path, ...]:
    """按回退优先级返回实际存在的历史根目录列表。

    顺序：磁盘历史（最近优先）-> Redis 缓存 -> 环境变量 ``S3_LOCAL_ROOT``。
    磁盘覆盖重启与清缓存，缓存覆盖磁盘短暂不可读，环境变量覆盖未登记历史的升级场景。

    Returns:
        tuple[Path, ...]: 与 ``local_root()`` 不同且真实存在的历史根目录元组。
    """
    from django.conf import settings

    current = local_root()
    candidates: list[str] = []

    def _add(value: str) -> None:
        """向 ``candidates`` 追加非空且不重复的候选根目录字符串。

        Args:
            value: 候选根目录路径字符串。
        """
        text = str(value or "").strip()
        if text and text not in candidates:
            candidates.append(text)

    for item in _persisted_root_history():
        _add(item)
    try:
        from django.core.cache import cache

        _add(str(cache.get(_PREVIOUS_ROOT_CACHE_KEY) or ""))
    except Exception:  # noqa: BLE001 - 缓存不可用时忽略缓存层历史。
        pass
    _add(str(os.getenv("S3_LOCAL_ROOT") or ""))

    roots: list[Path] = []
    for candidate in candidates:
        path = Path(candidate)
        if not path.is_absolute():
            path = Path(settings.BASE_DIR) / path
        if path != current and path.is_dir() and path not in roots:
            roots.append(path)
    return tuple(roots)


@contextmanager
def object_lock(bucket: str, key: str) -> Iterator[None]:
    """在共享本地卷上串行化同一对象的写入、删除和回迁。

    Args:
        bucket: 存储桶名称。
        key: 对象键。

    Yields:
        None: 持有文件排他锁期间将控制权交给调用方。

    Raises:
        LocalStorageError: 锁目录为符号链接时抛出。
    """
    directory = local_root() / '.locks'
    if directory.is_symlink():
        raise LocalStorageError('对象锁目录不允许使用符号链接')
    directory.mkdir(parents=True, exist_ok=True)
    stripe = hashlib.sha256(f'{bucket}/{key}'.encode()).hexdigest()[:3]
    with open(directory / stripe, 'ab') as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        yield


def put_bytes(bucket: str, object_key: str, data: bytes, content_type: str = 'application/octet-stream') -> LocalObjectInfo:
    """将原始字节原子写入本地对象。

    Args:
        bucket: 目标存储桶名称。
        object_key: 目标对象键。
        data: 待写入的原始字节内容。
        content_type: 记录在返回元数据中的 MIME 类型。

    Returns:
        LocalObjectInfo: 包含大小、SHA-256 摘要和 MIME 类型的对象元数据。

    Raises:
        LocalStorageError: 路径校验失败或写入磁盘抛出 ``OSError`` 时抛出。
    """
    target = _resolve_object_path(bucket, object_key)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(f".{target.name}.tmp-{os.getpid()}-{uuid.uuid4().hex[:8]}")
    try:
        with open(tmp, 'wb') as handle:
            handle.write(data)
        os.replace(tmp, target)
    except OSError as exc:
        if tmp.exists():
            tmp.unlink(missing_ok=True)
        raise LocalStorageError(f"本地写入失败: {object_key!r}: {exc}") from exc
    return LocalObjectInfo(size=len(data), sha256=hashlib.sha256(data).hexdigest(), content_type=content_type)


def put_file(bucket: str, object_key: str, local_path: str, content_type: str = 'application/octet-stream') -> LocalObjectInfo:
    """以流式读取方式将本地文件原子写入对象存储。

    Args:
        bucket: 目标存储桶名称。
        object_key: 目标对象键。
        local_path: 磁盘上的源文件路径。
        content_type: 记录在返回元数据中的 MIME 类型。

    Returns:
        LocalObjectInfo: 包含大小、SHA-256 摘要和 MIME 类型的对象元数据。

    Raises:
        LocalStorageError: 源文件不存在、路径校验失败或 IO 异常时抛出。
    """
    source = Path(local_path)
    if not source.is_file():
        raise LocalStorageError(f"源文件不存在: {local_path}")
    target = _resolve_object_path(bucket, object_key)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(f".{target.name}.tmp-{os.getpid()}-{uuid.uuid4().hex[:8]}")
    digest = hashlib.sha256()
    size = 0
    try:
        with open(source, 'rb') as reader, open(tmp, 'wb') as writer:
            while True:
                chunk = reader.read(_CHUNK_SIZE)
                if not chunk:
                    break
                digest.update(chunk)
                size += len(chunk)
                writer.write(chunk)
        os.replace(tmp, target)
    except OSError as exc:
        if tmp.exists():
            tmp.unlink(missing_ok=True)
        raise LocalStorageError(f"本地写入失败: {object_key!r}: {exc}") from exc
    return LocalObjectInfo(size=size, sha256=digest.hexdigest(), content_type=content_type)


class UploadLimitExceeded(Exception):
    """流式上传累计字节数超过票据大小上限时抛出的异常。"""


def put_stream(
    bucket: str,
    object_key: str,
    chunks: Iterable[bytes],
    *,
    max_size: int = 0,
    content_type: str = 'application/octet-stream',
) -> LocalObjectInfo:
    """分块流式原子写入对象，避免将整份对象缓冲进内存。

    Args:
        bucket: 目标存储桶名称。
        object_key: 目标对象键。
        chunks: 输入字节块迭代器（如 Django 请求体流）。
        max_size: 允许的最大字节数；``0`` 表示不限制。
        content_type: 记录在返回元数据中的 MIME 类型。

    Returns:
        LocalObjectInfo: 包含大小、SHA-256 摘要和 MIME 类型的对象元数据。

    Raises:
        UploadLimitExceeded: 累计写入字节超过 ``max_size`` 时抛出。
        LocalStorageError: 路径校验失败或写入磁盘抛出 ``OSError`` 时抛出。
    """
    target = _resolve_object_path(bucket, object_key)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(f".{target.name}.tmp-{os.getpid()}-{uuid.uuid4().hex[:8]}")
    digest = hashlib.sha256()
    size = 0
    limit = int(max_size or 0)
    try:
        with open(tmp, "wb") as writer:
            for chunk in chunks:
                if not chunk:
                    continue
                size += len(chunk)
                if limit and size > limit:
                    raise UploadLimitExceeded(f"上传大小超过上限 {limit} 字节")
                digest.update(chunk)
                writer.write(chunk)
        os.replace(tmp, target)
    except OSError as exc:
        if tmp.exists():
            tmp.unlink(missing_ok=True)
        raise LocalStorageError(f"本地写入失败: {object_key!r}: {exc}") from exc
    except Exception:
        if tmp.exists():
            tmp.unlink(missing_ok=True)
        raise
    return LocalObjectInfo(size=size, sha256=digest.hexdigest(), content_type=content_type)


def open_read(bucket: str, object_key: str, offset: int = 0, length: int = 0) -> BinaryIO:
    """打开对象读取流，可按偏移量与长度限定读取区间。

    Args:
        bucket: 存储桶名称。
        object_key: 对象键。
        offset: 对象内起始字节偏移量。
        length: 最多读取的字节数；``0`` 表示读取至 EOF。

    Returns:
        BinaryIO: 文件句柄或限定为 ``length`` 字节的读取包装对象。

    Raises:
        FileNotFoundError: 当前根及历史根中均不存在该对象时抛出。
    """
    target = _resolve_readable_object_path(bucket, object_key)
    if not target.is_file():
        raise FileNotFoundError(object_key)
    handle = open(target, 'rb')
    if offset:
        handle.seek(int(offset))
    if not length:
        return handle

    class _BoundedReader:
        """将底层二进制句柄的读取总量限制在 ``limit`` 字节内的包装类。"""

        def __init__(self, source: BinaryIO, limit: int) -> None:
            """初始化有界读取包装器。

            Args:
                source: 已打开的底层二进制文件句柄。
                limit: 允许读取的最大字节数。
            """
            self._source = source
            self._remaining = max(0, int(limit))

        def read(self, size: int = -1) -> bytes:
            """读取最多 ``size`` 字节且不超过剩余上限。

            Args:
                size: 请求读取的字节数；负值或 ``None`` 表示读取全部剩余字节。

            Returns:
                bytes: 从底层流读取的字节；耗尽时返回空字节串。
            """
            if self._remaining <= 0:
                return b''
            want = self._remaining if size is None or size < 0 else min(size, self._remaining)
            data = self._source.read(want)
            self._remaining -= len(data)
            return data

        def readable(self) -> bool:
            """声明该包装器支持读取。

            Returns:
                bool: 恒返回 ``True``。
            """
            return True

        def close(self) -> None:
            """关闭底层二进制文件句柄。"""
            self._source.close()

        def __enter__(self):
            """进入上下文管理器并返回当前读取器。

            Returns:
                _BoundedReader: 当前读取器实例。
            """
            return self

        def __exit__(self, *args) -> None:
            """退出上下文管理器并关闭底层句柄。"""
            self.close()

    return _BoundedReader(handle, length)


def read_bytes(bucket: str, object_key: str, max_bytes: int = 1024 * 1024) -> bytes | None:
    """将小对象读入内存；对象不存在或超过上限时返回 ``None``。

    Args:
        bucket: 存储桶名称。
        object_key: 对象键。
        max_bytes: 允许读入内存的最大字节数。

    Returns:
        bytes | None: 原始对象字节；缺失或超过 ``max_bytes`` 时返回 ``None``。
    """
    target = _resolve_readable_object_path(bucket, object_key)
    if not target.is_file():
        return None
    if target.stat().st_size > max_bytes:
        return None
    return target.read_bytes()


def stat(bucket: str, object_key: str, *, hash_contents: bool = True) -> LocalObjectInfo | None:
    """返回本地对象元数据；对象不存在时返回 ``None``。

    Args:
        bucket: 存储桶名称。
        object_key: 对象键。
        hash_contents: 是否计算文件内容的 SHA-256 摘要。

    Returns:
        LocalObjectInfo | None: 对象元数据；不存在时返回 ``None``。
    """
    target = _resolve_readable_object_path(bucket, object_key)
    if not target.is_file():
        return None
    with target.open('rb') as handle:
        info = os.fstat(handle.fileno())
        return LocalObjectInfo(
            size=info.st_size,
            sha256=hashlib.file_digest(handle, 'sha256').hexdigest() if hash_contents else '',
            content_type='application/octet-stream',
            last_modified=datetime.fromtimestamp(info.st_mtime, tz=timezone.utc),
        )


def exists(bucket: str, object_key: str) -> bool:
    """检查当前根或历史根中是否存在指定对象。

    Args:
        bucket: 存储桶名称。
        object_key: 对象键。

    Returns:
        bool: 存在可读对象文件时返回 ``True``，否则返回 ``False``。
    """
    try:
        target = _resolve_readable_object_path(bucket, object_key)
    except LocalStorageError:
        return False
    return target.is_file()


def delete(bucket: str, object_key: str) -> bool:
    """从当前根与全部历史根中删除对象。

    同步清理历史副本可防止回退读取使已删除对象重新可见；历史副本删除失败时
    抛出 ``LocalStorageError`` 以便调用方重试或告警。

    Args:
        bucket: 存储桶名称。
        object_key: 对象键。

    Returns:
        bool: 至少删除了一份副本时返回 ``True``；均不存在时返回 ``False``。

    Raises:
        LocalStorageError: 存在历史副本但未能全部删除时抛出。
    """
    removed = False
    failed: list[str] = []
    primary = _resolve_object_path(bucket, object_key)
    if primary.is_file():
        primary.unlink(missing_ok=True)
        _prune_empty_dirs(primary.parent, _bucket_root(bucket))
        removed = True
    try:
        relative = primary.relative_to(local_root())
    except ValueError:
        return removed
    for candidate_root in _fallback_read_roots():
        historical = candidate_root / relative
        # 与读路径共用逐段符号链接校验，避免删除越界至根目录外。
        if not _has_no_symlink_segments(candidate_root, relative):
            continue
        try:
            if not historical.is_file():
                continue
            historical.unlink(missing_ok=True)
            _prune_empty_dirs(historical.parent, candidate_root / bucket)
            removed = True
        except OSError as exc:
            failed.append(f"{historical}: {exc}")
            continue
    if failed:
        raise LocalStorageError(
            "历史根副本未能删除，对象会在读取时重新可见: " + "; ".join(failed[:4]),
        )
    return removed


def copy(bucket: str, source_key: str, target_key: str) -> bool:
    """在同一个存储桶内通过流式读写复制对象。

    Args:
        bucket: 存储桶名称。
        source_key: 源对象键。
        target_key: 目标对象键。

    Returns:
        bool: 复制成功返回 ``True``；``source_key`` 不存在时返回 ``False``。
    """
    try:
        with open_read(bucket, source_key) as reader:
            put_stream(bucket, target_key, iter(lambda: reader.read(_CHUNK_SIZE), b''))
    except FileNotFoundError:
        return False
    return True


def delete_by_prefix(bucket: str, prefix: str) -> bool:
    """跨当前根和历史根递归删除匹配前缀的全部对象。

    即使个别对象删除失败仍继续处理整批，最后统一抛出汇总异常。

    Args:
        bucket: 存储桶名称。
        prefix: 待删除的非空对象键前缀。

    Returns:
        bool: 所有匹配对象均删除成功时返回 ``True``。

    Raises:
        LocalStorageError: ``prefix`` 为空或存在任意删除失败的对象时抛出。
    """
    root = _bucket_root(bucket)
    if not prefix.strip():
        raise LocalStorageError("删除前缀不能为空")
    failures: list[str] = []

    def _delete_one(object_key: str) -> None:
        """删除单个对象键并记录错误，不中断整批清理。

        Args:
            object_key: 待删除的对象键。
        """
        try:
            delete(bucket, object_key)
        except LocalStorageError as exc:
            failures.append(f"{object_key}: {exc}")
        except OSError as exc:
            failures.append(f"{object_key}: {exc}")

    for path in iter_prefix_files(bucket, prefix):
        _delete_one(path.relative_to(root).as_posix())
    # 历史根中可能仍保留当前根已不存在的同前缀对象。
    seen: set[str] = set()
    def _scan_error(exc: OSError) -> None:
        """os.walk 枚举错误回调：目录被并发操作移除可忽略，其余错误计入失败。"""
        # A directory may disappear while another operation prunes it. Other
        # enumeration errors must not turn a partial deletion into success.
        if not isinstance(exc, (FileNotFoundError, NotADirectoryError)):
            failures.append(f"历史根枚举失败: {exc}")

    for candidate_root in _fallback_read_roots():
        candidate_bucket = candidate_root / bucket
        if not candidate_bucket.is_dir() or candidate_bucket.is_symlink():
            continue
        # Path.rglob() on Python 3.11 can recurse into a directory after delete()
        # has removed its last object and pruned that directory. Walk files by
        # directory instead, keeping the existing per-object boundary checks.
        for directory, subdirs, filenames in os.walk(
            candidate_bucket, topdown=True, onerror=_scan_error, followlinks=False,
        ):
            base = Path(directory)
            subdirs[:] = [name for name in subdirs
                          if not _TEMP_NAME.fullmatch(name) and not (base / name).is_symlink()]
            for filename in filenames:
                path = base / filename
                try:
                    if path.is_symlink() or not path.is_file():
                        continue
                    if any(_TEMP_NAME.fullmatch(part) for part in path.parts):
                        continue
                    relative = path.relative_to(candidate_bucket).as_posix()
                except (OSError, ValueError):
                    continue
                if not relative.startswith(prefix) or relative in seen:
                    continue
                seen.add(relative)
                _delete_one(relative)
    if failures:
        raise LocalStorageError(
            f"前缀 {prefix!r} 下有 {len(failures)} 个对象未能删除（可能重新可见）: "
            + "; ".join(failures[:4]),
        )
    return True


def list_objects(bucket: str, prefix: str, *, recursive: bool = False, max_objects: int = 1000) -> list[dict] | None:
    """列出前缀匹配的对象；``recursive=False`` 时模拟 S3 分隔符 ``/``。

    Args:
        bucket: 存储桶名称。
        prefix: 对象键前缀过滤条件。
        recursive: 是否递归遍历子目录。
        max_objects: 返回条目的最大数量（至少为 1）。

    Returns:
        list[dict] | None: 包含 ``name``、``is_dir``、``size`` 与 ``last_modified`` 的列表；桶目录不存在时返回空列表。
    """
    entries: list[dict] = []
    seen: set[str] = set()
    limit = max(1, int(max_objects))
    for name, path, is_dir in _prefix_entries(bucket, prefix, recursive=recursive):
        if name in seen:
            continue
        try:
            info = path.stat()
        except FileNotFoundError:
            continue
        seen.add(name)
        entries.append({
            "name": name, "is_dir": is_dir, "size": 0 if is_dir else info.st_size,
            "last_modified": None if is_dir else datetime.fromtimestamp(info.st_mtime, tz=timezone.utc),
        })
        if len(entries) >= limit:
            break
    return entries


def list_objects_page(bucket: str, prefix: str, *, start_after: str = '', max_objects: int) -> list[dict]:
    """Return an exclusive keyset page of recursive local object metadata."""
    if type(max_objects) is not int or not 1 <= max_objects <= 1001:
        raise ValueError("本地对象分页大小无效")
    entries = []
    for name, path, is_dir in _prefix_entries(
        bucket, prefix, recursive=True, start_after=start_after,
    ):
        try:
            info = path.stat()
        except FileNotFoundError:
            continue
        entries.append({
            "name": name, "is_dir": is_dir, "size": info.st_size,
            "last_modified": datetime.fromtimestamp(info.st_mtime, tz=timezone.utc),
        })
        if len(entries) == max_objects:
            break
    return entries


def file_sha256(path: Path) -> str:
    """流式计算本地文件的 SHA-256 十六进制摘要。

    Args:
        path: 待计算摘要的本地文件路径。

    Returns:
        str: 小写十六进制 SHA-256 摘要。
    """
    digest = hashlib.sha256()
    with open(path, 'rb') as handle:
        for chunk in iter(lambda: handle.read(_CHUNK_SIZE), b''):
            digest.update(chunk)
    return digest.hexdigest()


def object_sha256(bucket: str, object_key: str) -> str | None:
    """返回当前根中指定对象的 SHA-256 摘要；不存在或非法时返回 ``None``。

    Args:
        bucket: 存储桶名称。
        object_key: 对象键。

    Returns:
        str | None: 小写十六进制 SHA-256 摘要；缺失或路径非法时返回 ``None``。
    """
    try:
        target = _resolve_object_path(bucket, object_key)
    except LocalStorageError:
        return None
    if not target.is_file():
        return None
    return file_sha256(target)


def iter_object_sizes(bucket: str, prefix: str) -> Iterator[tuple[str, int]]:
    for name, path, _ in _prefix_entries(bucket, prefix, recursive=True):
        yield name, path.stat().st_size


def iter_prefix_files(bucket: str, prefix: str) -> Iterator[Path]:
    """产出匹配前缀的所有普通文件路径，供回迁扫描使用。

    Args:
        bucket: 存储桶名称。
        prefix: 对象键前缀过滤条件。

    Yields:
        Path: 存储桶根目录下匹配前缀的普通文件路径。
    """
    for _, path, _ in _prefix_entries(bucket, prefix, recursive=True):
        yield path


def _prefix_entries(bucket: str, prefix: str, *, recursive: bool, start_after: str = '') -> Iterator[tuple[str, Path, bool]]:
    """按 S3 字符串前缀和分隔符规则产出目录项。

    Args:
        bucket: 存储桶名称。
        prefix: 对象键前缀过滤条件。
        recursive: 是否递归进入子目录。

    Yields:
        tuple[str, Path, bool]: ``(name, path, is_dir)`` 三元组。
    """
    root = _bucket_root(bucket)
    if prefix:
        _resolve_object_path(bucket, prefix.removesuffix('/'))
    parent, _, start = prefix.rpartition('/')
    directory = _resolve_object_path(bucket, parent) if parent else root

    def walk(base: Path, starts_with: str = '') -> Iterator[tuple[str, Path, bool]]:
        """按名称排序遍历 ``base``，产出匹配的文件与子目录。

        Args:
            base: 当前遍历的目录路径。
            starts_with: 当前层名称前缀过滤条件。

        Yields:
            tuple[str, Path, bool]: ``(name, path, is_dir)`` 三元组。
        """
        try:
            # Directory object keys have a slash suffix, which matters when a sibling
            # file sorts between a directory name and its children (e.g. a- and a/x).
            children = sorted(base.iterdir(), key=lambda path: path.name + ('/' if path.is_dir() else ''))
        except (FileNotFoundError, NotADirectoryError):
            return
        for path in children:
            if not path.name.startswith(starts_with) or path.is_symlink() or _TEMP_NAME.fullmatch(path.name):
                continue
            name = path.relative_to(root).as_posix()
            if path.is_dir():
                directory_prefix = f'{name}/'
                if recursive:
                    # Skip complete subtrees already covered by the exclusive cursor.
                    if start_after >= directory_prefix and not start_after.startswith(directory_prefix):
                        continue
                    yield from walk(path)
                elif directory_prefix > start_after:
                    yield directory_prefix, path, True
            elif path.is_file() and name > start_after:
                yield name, path, False

    yield from walk(directory, start)


def _prune_empty_dirs(start: Path, stop: Path) -> None:
    """删除对象移除后留空的目录，且不超过边界目录 ``stop``。

    Args:
        start: 首个尝试删除的目录。
        stop: 禁止删除的祖先边界目录（存储桶根）。
    """
    current = start
    while current != stop and stop in current.parents:
        try:
            current.rmdir()
        except OSError:
            return
        current = current.parent
