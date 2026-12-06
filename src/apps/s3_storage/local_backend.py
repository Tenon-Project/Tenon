"""S3 存储降级的本地文件系统后端。

路径布局：``<S3.LOCAL_ROOT>/<bucket>/<object_key>``（默认根
``data/objectstore``）。安全约束：
- 对象键拒绝 ``..``、绝对路径与空段，解析后的真实路径必须保持在
  bucket 根内（防路径穿越）；
- 符号链接逃逸由 ``Path.resolve()`` 前缀校验拦截；
- 所有写入原子落盘（临时文件 + rename），避免半成品对象被读到。

降级恢复后由 ``apps.s3_storage.recovery`` 迁回 S3。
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

# 单次复制/哈希的分块大小（1 MiB）。
_CHUNK_SIZE = 1024 * 1024
_TEMP_NAME = re.compile(r"\..+\.tmp-\d+-[0-9a-f]{8}\Z")


class LocalStorageError(Exception):
    """本地存储后端错误（路径非法、IO 失败等）。"""


@dataclass(frozen=True)
class LocalObjectInfo:
    """本地对象元信息。"""

    size: int
    sha256: str
    content_type: str
    last_modified: datetime | None = None


def local_root() -> Path:
    """本地存储根目录（绝对化，相对路径基于项目 BASE_DIR）。

    优先级：数据库设置（``storage.object_local_root``）→ 环境变量
    ``S3_LOCAL_ROOT`` → ``data/objectstore``。每次调用都重新读取，因此
    运维在界面上修改后无需重启进程。
    """
    from django.conf import settings

    configured = ""
    try:
        from src.apps.node_manager.services.storage_settings import storage_settings

        configured = str(storage_settings().get("object_local_root") or "").strip()
    except Exception as error:  # noqa: BLE001 - 设置不可读必须留痕而不是静默吞掉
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
    """bucket 根目录；bucket 名做基本清洗。"""
    safe_bucket = str(bucket or '').strip()
    if not safe_bucket or safe_bucket.startswith('.') or any(token in safe_bucket for token in ('..', '/', '\\', '\x00')):
        raise LocalStorageError(f"非法 bucket 名: {bucket!r}")
    root = local_root() / safe_bucket
    if root.is_symlink():
        raise LocalStorageError(f"bucket 不允许使用符号链接: {bucket!r}")
    return root


def _resolve_object_path(bucket: str, object_key: str) -> Path:
    """把对象键解析为本地路径，并校验不逃逸出 bucket 根。

    Raises:
        LocalStorageError: 对象键非法或解析后越界。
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
    """``root / relative`` 的**每一段**都不是符号链接。

    只检查最后一段是不够的：中间目录若是软链，写入/删除会顺着它跑到根之外
    去（审查者实测：读取拒绝、删除却成功并删掉了根外的保护文件）。读、删、
    前缀删都必须用同一段校验。

    Args:
        root: 候选根目录。
        relative: 相对该根的路径。

    Returns:
        bool: True 表示路径全程没有符号链接。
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
    """解析读路径；当前根没有该对象时回退到历史根。

    切换 ``object_local_root`` 后旧对象落在旧根，若只读新根，已存在的对象
    会表现为"凭空消失"。回退顺序：当前根 → 最近一次切换的旧根 → 环境变量
    指向的根。只读回退，写入永远只落当前根，避免两个根各留半份数据。
    """
    primary = _resolve_object_path(bucket, object_key)
    if primary.exists():
        return primary
    # primary 已经包含 bucket 段（local_root()/<bucket>/<key>），相对化后
    # 必须直接拼到历史根上；再补一次 bucket 会得到 <root>/<bucket>/<bucket>/<key>，
    # 回退永远命中不了。
    try:
        relative = primary.relative_to(local_root())
    except ValueError:
        return primary
    for candidate_root in _fallback_read_roots():
        candidate = candidate_root / relative
        # 历史根同样要逐段拒绝符号链接：否则攻击者只要在旧根里放一个
        # 指向任意位置的软链，就能借"回退读取"绕开当前的路径约束。
        if not _has_no_symlink_segments(candidate_root, relative):
            continue
        if candidate.is_file():
            return candidate
    return primary


_PREVIOUS_ROOT_CACHE_KEY = "s3_local_root_previous"
#: 历史根的**持久化**文件名。放在项目数据目录而不是当前根的父目录：根可以
#: 换到任意父目录（A→B→C 跨父目录），把历史写在"当前根的父目录"里等于
#: 每次换父目录就丢一次历史，旧对象再也读不到。
_ROOT_HISTORY_FILENAME = ".object_root_history.json"
#: 历史根保留上限。旧根过多会让每次读都做多次目录探测；保留最近的若干个
#: 足够覆盖"刚切换过去、旧对象还没回迁完"的真实窗口。
_ROOT_HISTORY_LIMIT = 5


def _history_file() -> Path:
    """历史根文件路径：固定在项目数据目录，与当前根位置无关。"""
    from django.conf import settings

    base = Path(settings.BASE_DIR) / "data"
    return base / _ROOT_HISTORY_FILENAME


def _persisted_root_history() -> tuple[str, ...]:
    """读取持久化的历史根列表；读不到返回空。

    与 Redis 的分工：Redis 是**缓存**，容器重启或清缓存就没了；历史根必须
    落在磁盘上，否则 A→B→C 之后 A 的对象再也读不到（文件其实一直都在）。

    **升级兼容**：旧版本把历史文件写在"当前根的父目录"，本版本固定在
    ``BASE_DIR/data``。升级后若只读新位置，旧部署的历史会整体失效——磁盘上
    的对象还在，却因为读不到历史根而表现为"凭空消失"（Codex 第 34 轮
    33-03）。因此新位置为空时回退读旧位置，两者合并去重。
    """
    import json

    def _load(path: Path) -> tuple[str, ...]:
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
    """旧版本的历史文件位置（当前根的父目录）；仅用于升级兼容读取。"""
    try:
        return local_root().parent / _ROOT_HISTORY_FILENAME
    except Exception:  # noqa: BLE001 - 根不可解析时没有旧位置可读
        return Path("/nonexistent")


def record_previous_root(previous: str) -> None:
    """记录本次切换前的根目录，供读路径回退。

    必须**同时**落磁盘历史与 Redis：本地对象存储由 panel / worker / scheduler
    多个进程共用，只写进程内属性时其它进程看不到；只写 Redis 时清缓存或
    容器重启就丢失历史，多次切换后旧对象永远读不到。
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
    except Exception as error:  # noqa: BLE001 - 缓存不可用时只影响回退速度
        from src.util.logger import Log

        Log.warning(f"记录对象存储旧根失败: {type(error).__name__}: {error}")


def is_temporary_object_key(object_key: str) -> bool:
    """对象键是否指向本模块的内部临时上传文件。

    临时文件不是对象：批量枚举（含历史根）必须用同一套规则过滤，否则会把
    ``.x.tmp-1-abcd1234`` 当成真实对象去删并报"删除失败"。

    Args:
        object_key: 对象键或路径片段。

    Returns:
        bool: True 表示是临时文件。
    """
    return any(_TEMP_NAME.fullmatch(part) for part in Path(object_key).parts)


def historical_read_roots() -> tuple[Path, ...]:
    """历史根目录列表（公开入口，供业务层枚举跨根对象）。

    业务层的批量删除必须同时覆盖历史根，否则"历史根独有的对象"读得到却
    删不掉。内部实现见 ``_fallback_read_roots``。

    Returns:
        tuple[Path, ...]: 不含当前根、只保留真实存在目录的历史根。
    """
    return _fallback_read_roots()


def _fallback_read_roots() -> tuple[Path, ...]:
    """历史根目录列表；不含当前根，且只保留真实存在的目录。

    顺序：磁盘历史（最近优先）→ Redis 缓存 → 环境变量。任何一条都不可
    省略：磁盘覆盖容器重启与清缓存，缓存覆盖磁盘短暂不可读，环境变量覆盖
    "从未切换过但升级时改了 S3_LOCAL_ROOT"的场景。
    """
    from django.conf import settings

    current = local_root()
    candidates: list[str] = []

    def _add(value: str) -> None:
        text = str(value or "").strip()
        if text and text not in candidates:
            candidates.append(text)

    for item in _persisted_root_history():
        _add(item)
    try:
        from django.core.cache import cache

        _add(str(cache.get(_PREVIOUS_ROOT_CACHE_KEY) or ""))
    except Exception:  # noqa: BLE001 - 缓存不可用时没有缓存层历史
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
    """在共享本地卷上串行化同一对象的写入、删除和回迁。"""
    directory = local_root() / '.locks'
    if directory.is_symlink():
        raise LocalStorageError('对象锁目录不允许使用符号链接')
    directory.mkdir(parents=True, exist_ok=True)
    stripe = hashlib.sha256(f'{bucket}/{key}'.encode()).hexdigest()[:3]
    with open(directory / stripe, 'ab') as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        yield


def put_bytes(bucket: str, object_key: str, data: bytes, content_type: str = 'application/octet-stream') -> LocalObjectInfo:
    """写入字节数据（原子落盘）。"""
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
    """从本地文件写入（流式，不把大文件读进内存）。"""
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
    """流式上传累计字节超过票据大小上限。"""


def put_stream(
    bucket: str,
    object_key: str,
    chunks: Iterable[bytes],
    *,
    max_size: int = 0,
    content_type: str = 'application/octet-stream',
) -> LocalObjectInfo:
    """流式写入（分块落盘，不全量入内存）。

    Args:
        chunks: 输入块迭代器（如 Django 请求体迭代）。
        max_size: 大小上限（字节）；0 表示不限制。超限抛
            ``UploadLimitExceeded`` 并删除临时文件。
        content_type: MIME 类型。

    Returns:
        LocalObjectInfo: 大小与 SHA-256。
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
    """打开对象读取流；不存在抛 FileNotFoundError。

    ``offset`` / ``length`` 支持按区间读取，用于归档打包顺序消费大对象。
    未指定时退化为整对象读取。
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
        """把底层文件句柄限制在前 length 字节内的读取包装。"""

        def __init__(self, source: BinaryIO, limit: int) -> None:
            self._source = source
            self._remaining = max(0, int(limit))

        def read(self, size: int = -1) -> bytes:
            if self._remaining <= 0:
                return b''
            want = self._remaining if size is None or size < 0 else min(size, self._remaining)
            data = self._source.read(want)
            self._remaining -= len(data)
            return data

        def readable(self) -> bool:
            return True

        def close(self) -> None:
            self._source.close()

        def __enter__(self):
            return self

        def __exit__(self, *args) -> None:
            self.close()

    return _BoundedReader(handle, length)


def read_bytes(bucket: str, object_key: str, max_bytes: int = 1024 * 1024) -> bytes | None:
    """读取小对象；超过 max_bytes 返回 None（与 s3Utils 语义一致）。"""
    target = _resolve_readable_object_path(bucket, object_key)
    if not target.is_file():
        return None
    if target.stat().st_size > max_bytes:
        return None
    return target.read_bytes()


def stat(bucket: str, object_key: str, *, hash_contents: bool = True) -> LocalObjectInfo | None:
    """对象元信息；不存在返回 None。"""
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
    """对象是否存在（含历史根回退）。"""
    try:
        target = _resolve_readable_object_path(bucket, object_key)
    except LocalStorageError:
        return False
    return target.is_file()


def delete(bucket: str, object_key: str) -> bool:
    """删除对象；不存在返回 False。

    历史根里的对象也要删：读路径会在当前根找不到时回退到历史根，若删除只
    看当前根，那些对象会"读得到却删不掉"——过期清理永远收不了尾，旧数据
    永久残留。

    **历史副本删除失败必须报错**：若只删掉当前副本、历史副本因权限/IO 失败
    残留并返回 True，随后的读取会回退到历史根，把"已删除"的对象重新读出来
    ——调用方以为删干净了，实际上旧版本复活了。这里把失败变成异常，让调用方
    能重试或明确告警。

    Raises:
        LocalStorageError: 存在历史副本但未能全部删除。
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
        # 与读路径共用逐段校验：中间目录是软链时删除会跑到根外去。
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
    """bucket 内复制对象（保元数据）。"""
    try:
        with open_read(bucket, source_key) as reader:
            put_stream(bucket, target_key, iter(lambda: reader.read(_CHUNK_SIZE), b''))
    except FileNotFoundError:
        return False
    return True


def delete_by_prefix(bucket: str, prefix: str) -> bool:
    """删除前缀下全部对象（递归），含历史根中的副本。

    只枚举当前根会漏掉"历史根独有的对象"：它们能读得到（读路径回退历史根），
    却永远删不掉。因此按键删除与前缀删除必须共用同一套历史枚举逻辑。

    Raises:
        LocalStorageError: 有对象未能删除（否则会重新可见）。**整批仍会继续**
            处理其余对象，最后统一报错——前缀删除是批量清理，单个对象失败
            不该让后面的对象全部漏删。
    """
    root = _bucket_root(bucket)
    if not prefix.strip():
        raise LocalStorageError("删除前缀不能为空")
    failures: list[str] = []

    def _delete_one(object_key: str) -> None:
        try:
            delete(bucket, object_key)
        except LocalStorageError as exc:
            failures.append(f"{object_key}: {exc}")
        except OSError as exc:
            failures.append(f"{object_key}: {exc}")

    for path in iter_prefix_files(bucket, prefix):
        _delete_one(path.relative_to(root).as_posix())
    # 历史根里可能存在当前根已不存在的同前缀对象（或当前根枚举不到的副本）。
    seen: set[str] = set()
    for candidate_root in _fallback_read_roots():
        candidate_bucket = candidate_root / bucket
        if not candidate_bucket.is_dir():
            continue
        for path in candidate_bucket.rglob("*"):
            try:
                if path.is_symlink() or not path.is_file():
                    continue
                # 临时上传文件不是对象：``iter_prefix_files`` 会过滤它们，
                # 历史根枚举必须用同一套过滤，否则会把 ``.x.tmp-1-abcd1234``
                # 当成"删除失败"上报（Codex 第 34 轮 34-01）。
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
    """列对象；``recursive=False`` 时按 S3 delimiter='/' 语义只列当前层。

    Returns:
        list[dict] | None: 每项含 ``name``（完整对象名）、``is_dir``、``size``、
        ``last_modified``；根目录不存在返回空列表。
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


def file_sha256(path: Path) -> str:
    """流式计算文件 SHA-256。"""
    digest = hashlib.sha256()
    with open(path, 'rb') as handle:
        for chunk in iter(lambda: handle.read(_CHUNK_SIZE), b''):
            digest.update(chunk)
    return digest.hexdigest()


def object_sha256(bucket: str, object_key: str) -> str | None:
    """对象 SHA-256；不存在返回 None。"""
    try:
        target = _resolve_object_path(bucket, object_key)
    except LocalStorageError:
        return None
    if not target.is_file():
        return None
    return file_sha256(target)


def iter_prefix_files(bucket: str, prefix: str) -> Iterator[Path]:
    """迭代前缀下全部文件（供回迁扫描使用）。"""
    for _, path, _ in _prefix_entries(bucket, prefix, recursive=True):
        yield path


def _prefix_entries(bucket: str, prefix: str, *, recursive: bool) -> Iterator[tuple[str, Path, bool]]:
    """按 S3 字符串前缀及分隔符规则列出目录项。"""
    root = _bucket_root(bucket)
    if prefix:
        _resolve_object_path(bucket, prefix.removesuffix('/'))
    parent, _, start = prefix.rpartition('/')
    directory = _resolve_object_path(bucket, parent) if parent else root

    def walk(base: Path, starts_with: str = '') -> Iterator[tuple[str, Path, bool]]:
        """按名称遍历匹配的文件和子目录。"""
        try:
            children = sorted(base.iterdir(), key=lambda path: path.name)
        except (FileNotFoundError, NotADirectoryError):
            return
        for path in children:
            if not path.name.startswith(starts_with) or path.is_symlink() or _TEMP_NAME.fullmatch(path.name):
                continue
            name = path.relative_to(root).as_posix()
            if path.is_dir():
                if recursive:
                    yield from walk(path)
                else:
                    yield f'{name}/', path, True
            elif path.is_file():
                yield name, path, False

    yield from walk(directory, start)


def _prune_empty_dirs(start: Path, stop: Path) -> None:
    """删除因对象移除而空掉的目录（不越过 bucket 根）。"""
    current = start
    while current != stop and stop in current.parents:
        try:
            current.rmdir()
        except OSError:
            return
        current = current.parent
