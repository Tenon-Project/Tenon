"""分块上传、内容寻址合并与临时文件有界清理工具。"""

import hashlib
import fcntl
import os
import re
import time
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from errno import EACCES, EAGAIN
from django.core.files.uploadedfile import InMemoryUploadedFile
from django.http import HttpRequest
from src.apps.core.audit.publisher import default_audit_publisher
from src.apps.user_manager.models import User
from src.apps.user_manager.util.userUtils import get_user_by_id
from src.util.logger import Log
from src.util.response_serializers import api_success, api_error, i18n_text
from src.util.messages import MSG_FILE_CHUNK_INVALID, MSG_PARAMS_INCOMPLETE
from src.util.requestUtils import get_user_id_from_request
TEMP_DIR = 'data/temp'
CHUNK_HASH_RE = re.compile(r"^[a-fA-F0-9]{64}$")
DEFAULT_UPLOAD_TEMP_TTL_SECONDS = 24 * 60 * 60
DEFAULT_UPLOAD_TEMP_CLEANUP_LIMIT = 500


@dataclass(frozen=True)
class UploadTempCleanupResult:
    """本地上传暂存文件清理结果。"""

    scanned: int = 0
    deleted: int = 0
    active_skipped: int = 0
    recent_skipped: int = 0
    failed: int = 0


def _safe_upload_file_name(file_name: str) -> str | None:
    """校验并规范化用户上传文件名，阻断路径穿越。

    Args:
        file_name: 原始文件名。

    Returns:
        合法时返回截断到 255 字符的文件名；非法时返回 None。
    """
    if not isinstance(file_name, str):
        return None
    file_name = file_name.replace("\x00", "").strip()
    if (
            not file_name
            or file_name in {".", ".."}
            or "/" in file_name
            or "\\" in file_name
            or ".." in file_name
            or os.path.basename(file_name) != file_name
    ):
        return None
    return file_name[:255]


def _safe_chunk_hash(chunk_hash: str) -> str | None:
    """校验分片哈希是否为 64 位十六进制字符串。

    Args:
        chunk_hash: 原始哈希字符串。

    Returns:
        合法时返回小写哈希；非法时返回 None。
    """
    if not isinstance(chunk_hash, str):
        return None
    chunk_hash = chunk_hash.strip()
    if not CHUNK_HASH_RE.match(chunk_hash):
        return None
    return chunk_hash.lower()


def _safe_child_path(base_path: str, file_name: str) -> str | None:
    """解析基准目录下的子文件真实路径并校验未越界。

    Args:
        base_path: 基准目录。
        file_name: 子文件相对名。

    Returns:
        安全时返回真实路径；逃逸基准目录时返回 None。
    """
    base = os.path.realpath(base_path)
    target = os.path.realpath(os.path.join(base, file_name))
    try:
        if os.path.commonpath([base, target]) != base:
            return None
    except ValueError:
        return None
    return target


def _ensure_directory(path: str) -> None:
    """以 0700 权限确保目录存在。

    Args:
        path: 目标目录路径。
    """
    os.makedirs(path, mode=0o700, exist_ok=True)


@contextmanager
def _file_lock(lock_path: str, *, blocking: bool = True):
    """持有一个稳定 inode 的 flock 锁。

    ``flock`` 的锁语义绑定在 inode 上。锁释放后删除 lock file 会让后来的
    调用方创建新 inode，进而使仍在旧 inode 上等待的调用方与新调用方同时
    进入临界区。因此 lock file 会保留，由内核在进程退出时自动释放锁。
    """

    _ensure_directory(os.path.dirname(lock_path) or ".")
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    handle = os.fdopen(fd, "a+")
    flags = fcntl.LOCK_EX
    if not blocking:
        flags |= fcntl.LOCK_NB
    try:
        fcntl.flock(handle.fileno(), flags)
    except OSError as exc:
        handle.close()
        if not blocking and exc.errno in {EACCES, EAGAIN}:
            raise BlockingIOError from exc
        raise
    try:
        yield
    finally:
        fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        handle.close()


def _chunk_path(chunk_hash: str) -> str | None:
    """返回分片暂存文件路径。

    Args:
        chunk_hash: 分片 SHA-256 哈希。

    Returns:
        安全时返回 ``<hash>.tmp`` 路径；非法时返回 None。
    """
    return _safe_child_path(TEMP_DIR, f"{chunk_hash}.tmp")


def _content_addressed_output_name(file_name: str, chunk_hash_list: list[str]) -> str:
    """为可复用的合并结果生成稳定且不受用户文件名碰撞影响的名称。"""

    digest = hashlib.sha256(
        ",".join(chunk_hash_list).encode("ascii")
    ).hexdigest()
    suffix = os.path.splitext(file_name)[1]
    if not re.fullmatch(r"\.[A-Za-z0-9]{1,12}", suffix):
        suffix = ""
    return f"{digest}{suffix.lower()}"


def _candidate_lock_path(path: str) -> str:
    """返回候选暂存文件对应的稳定锁文件路径。"""

    if path.endswith(".part"):
        path = path[:-5]
    return f"{path}.lock"


def _is_old_regular_file(path: str, *, cutoff: float) -> bool:
    """判断目标是否为修改时间早于截止点的普通文件。

    Args:
        path: 待检查路径。
        cutoff: 时间截止点（Unix 秒）。

    Returns:
        是过期普通文件返回 True，否则返回 False。
    """
    try:
        stat = os.stat(path, follow_symlinks=False)
    except FileNotFoundError:
        return False
    return stat.st_mtime < cutoff and os.path.isfile(path)


def _cleanup_directory(
    directory: str,
    *,
    cutoff: float,
    remaining_limit: int,
    temp_chunks_only: bool,
) -> UploadTempCleanupResult:
    """在限额内清理指定目录下的过期临时文件。

    Args:
        directory: 待清理目录。
        cutoff: 时间截止点，早于此时间的文件才可删除。
        remaining_limit: 本轮最多扫描的文件数。
        temp_chunks_only: 是否只处理分片暂存文件。

    Returns:
        本轮清理结果统计。
    """
    if remaining_limit <= 0 or not os.path.isdir(directory):
        return UploadTempCleanupResult()

    scanned = deleted = active_skipped = recent_skipped = failed = 0
    try:
        entries = tuple(os.scandir(directory))
    except OSError as exc:
        Log.warning(f"扫描上传临时目录失败 path={directory}: {exc}")
        return UploadTempCleanupResult(failed=1)

    for entry in entries:
        if scanned >= remaining_limit:
            break
        if entry.is_symlink() or not entry.is_file(follow_symlinks=False):
            continue
        name = entry.name
        if name.endswith(".lock"):
            # 锁文件保持常驻，不能在未确认无等待者时 unlink。
            continue
        if temp_chunks_only and not (name.endswith(".tmp") or name.endswith(".part")):
            continue
        path = entry.path
        scanned += 1
        if not _is_old_regular_file(path, cutoff=cutoff):
            recent_skipped += 1
            continue
        try:
            with _file_lock(_candidate_lock_path(path), blocking=False):
                # 获得锁后再次检查 mtime，避免删除刚被重新写入的文件。
                if not _is_old_regular_file(path, cutoff=cutoff):
                    recent_skipped += 1
                    continue
                os.unlink(path)
                deleted += 1
        except BlockingIOError:
            active_skipped += 1
        except FileNotFoundError:
            # 与完成上传/合并竞争时，对方已完成清理即可。
            continue
        except OSError as exc:
            failed += 1
            Log.warning(f"清理上传临时文件失败 path={path}: {exc}")

    return UploadTempCleanupResult(
        scanned=scanned,
        deleted=deleted,
        active_skipped=active_skipped,
        recent_skipped=recent_skipped,
        failed=failed,
    )


def cleanup_stale_upload_files(
    *,
    merged_output_dir: str,
    now_timestamp: float | None = None,
    ttl_seconds: int = DEFAULT_UPLOAD_TEMP_TTL_SECONDS,
    limit: int = DEFAULT_UPLOAD_TEMP_CLEANUP_LIMIT,
) -> UploadTempCleanupResult:
    """有界清理过期块、写入中断的 ``.part`` 与节点导入合并结果。

    Args:
        merged_output_dir: 合并结果输出目录。
        now_timestamp: 观测时间，留空则取当前时间。
        ttl_seconds: 临时文件存活期秒数。
        limit: 本轮最多扫描的文件总数。

    Returns:
        合并两个目录结果的清理统计。

    Raises:
        ValueError: ttl_seconds 非正整数或 limit 超出允许范围时抛出。

    Note:
        每个候选文件都使用与读写路径相同的 flock；活跃上传/合并不会被删除。
    """
    if type(ttl_seconds) is not int or ttl_seconds <= 0:
        raise ValueError("ttl_seconds 必须是正整数")
    if type(limit) is not int or not 1 <= limit <= DEFAULT_UPLOAD_TEMP_CLEANUP_LIMIT:
        raise ValueError(
            f"limit 必须是 1 到 {DEFAULT_UPLOAD_TEMP_CLEANUP_LIMIT} 之间的整数"
        )
    observed_at = time.time() if now_timestamp is None else float(now_timestamp)
    cutoff = observed_at - ttl_seconds
    first = _cleanup_directory(
        TEMP_DIR,
        cutoff=cutoff,
        remaining_limit=limit,
        temp_chunks_only=True,
    )
    second = _cleanup_directory(
        merged_output_dir,
        cutoff=cutoff,
        remaining_limit=max(0, limit - first.scanned),
        temp_chunks_only=False,
    )
    return UploadTempCleanupResult(
        scanned=first.scanned + second.scanned,
        deleted=first.deleted + second.deleted,
        active_skipped=first.active_skipped + second.active_skipped,
        recent_skipped=first.recent_skipped + second.recent_skipped,
        failed=first.failed + second.failed,
    )


def calculate_file_hash(file):
    """计算文件或上传对象的 SHA-256 摘要。

    Args:
        file: 内存上传对象、文件路径字符串或二进制文件对象。

    Returns:
        十六进制编码的 SHA-256 摘要。
    """
    sha256 = hashlib.sha256()
    def _read_io(f_io, hash_obj):
        """按 1KB 分块读取文件对象并累积哈希。

        Args:
            f_io: 二进制文件对象。
            hash_obj: 待更新的 SHA-256 对象。

        Returns:
            累积完成的 SHA-256 对象。
        """
        while True:
            chunk = f_io.read(1024)
            if not chunk:
                break
            hash_obj.update(chunk)
        return hash_obj
    if isinstance(file, InMemoryUploadedFile):
        for chunk in file.chunks():
            sha256.update(chunk)
    elif isinstance(file, str):
        with open(file, 'rb') as f:
            sha256 = _read_io(f, sha256)
    else:
        sha256 = _read_io(file, sha256)
    return sha256.hexdigest()


def upload_chunk(request: HttpRequest):
    """接收单个上传分片，校验哈希后落盘为内容寻址暂存文件。

    Args:
        request: 携带 file、index 与 hash 的请求对象。

    Returns:
        统一响应；已存在相同分片时 pass 为 True，新写入时为 False。
    """
    file = request.FILES.get('file')
    chunk_index = request.data.get('index')
    chunk_hash = request.data.get('hash')
    if not file or chunk_index is None or not chunk_hash:
        return api_error(
            message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"),
            http_status=400,
        )
    output_hash = calculate_file_hash(file)
    if chunk_hash != output_hash:
        Log.debug(f"上传分片校验失败 index={chunk_index} 期望hash={chunk_hash} 实际hash={output_hash}")
        return api_error(
            message=i18n_text(MSG_FILE_CHUNK_INVALID, fallback="文件块校验失败"),
            http_status=400,
        )
    safe_hash = _safe_chunk_hash(chunk_hash)
    if not safe_hash:
        return api_error(
            message=i18n_text(MSG_FILE_CHUNK_INVALID, fallback="文件块校验失败"),
            http_status=400,
        )
    _ensure_directory(TEMP_DIR)
    file_path = _chunk_path(safe_hash)
    if not file_path:
        return api_error(
            message=i18n_text(MSG_FILE_CHUNK_INVALID, fallback="文件块校验失败"),
            http_status=400,
        )
    with _file_lock(f"{file_path}.lock"):
        # 必须在锁内二次检查；两个相同块并发上传时只允许一个写入者。
        if os.path.exists(file_path):
            return api_success(data={"pass": True, "index": chunk_index})
        part_path = f"{file_path}.part"
        try:
            with open(part_path, 'wb') as f:
                for chunk in file.chunks():
                    f.write(chunk)
            os.replace(part_path, file_path)
        finally:
            try:
                if os.path.exists(part_path):
                    os.unlink(part_path)
            except OSError:
                pass
    return api_success(data={"pass": False, "index": chunk_index})


def merge_chunks(
    request,
    save_path,
    rename_to_hash=False,
    remove_chunks=False,
    content_addressed_output: bool = False,
) -> [bool, str]:
    """合并上传块并以稳定 flock 锁保护读写及清理。

    Args:
        request: 携带 file_name、chunk_count 与 chunk_hash_list 的请求对象。
        save_path: 合并结果保存目录。
        rename_to_hash: 是否将结果重命名为内容哈希名。
        remove_chunks: 合并后是否删除分片暂存文件。
        content_addressed_output: 是否按内容寻址生成稳定输出名。

    Returns:
        (是否成功, 输出文件名) 二元组；失败时第二项为 None。

    Raises:
        ValueError: content_addressed_output 与 rename_to_hash 同时为真时抛出。

    Note:
        ``content_addressed_output`` 用于没有单独上传会话 ID 的调用方。相同块
        列表会复用同一个已完成输出，随后可安全删除共享块而不破坏并发重试。
    """
    file_name = _safe_upload_file_name(request.data.get('file_name'))
    try:
        chunk_count = int(request.data.get('chunk_count'))
    except (TypeError, ValueError):
        Log.warning("切片数量格式不正确")
        return False, None
    raw_chunk_hash_list = str(request.data.get('chunk_hash_list') or '').split(",")
    chunk_hash_list = []
    for chunk_hash in raw_chunk_hash_list:
        safe_hash = _safe_chunk_hash(chunk_hash)
        if not safe_hash:
            Log.warning("切片hash格式不正确")
            return False, None
        chunk_hash_list.append(safe_hash)
    if not file_name or chunk_count <= 0 or not chunk_hash_list or len(chunk_hash_list) != chunk_count:
        Log.warning("参数不完整")
        return False, None
    if content_addressed_output and rename_to_hash:
        raise ValueError("content_addressed_output 与 rename_to_hash 不能同时使用")
    user: User = get_user_by_id(get_user_id_from_request(request))
    _ensure_directory(save_path)
    output_name = (
        _content_addressed_output_name(file_name, chunk_hash_list)
        if content_addressed_output
        else file_name
    )
    output_file_path = _safe_child_path(save_path, output_name)
    if not output_file_path:
        Log.warning("文件保存路径非法")
        return False, None
    _ensure_directory(TEMP_DIR)
    # 锁文件保持常驻，绝不能在 finally 中 unlink。详见 _file_lock。
    lock_path = output_file_path + '.lock'
    output_part_path = f"{output_file_path}.part"
    with _file_lock(lock_path):
        # 同一内容的并发导入会复用已经原子落盘的输出。必须在读取块前判断，
        # 因为第一个请求可能已经清除了共享块。
        completed_output_exists = (
            content_addressed_output
            and os.path.isfile(output_file_path)
            and not os.path.islink(output_file_path)
        )
        if not completed_output_exists:
            chunk_paths: dict[str, str] = {}
            for chunk_hash in chunk_hash_list:
                chunk_file = _chunk_path(chunk_hash)
                if not chunk_file:
                    return False, None
                chunk_paths[chunk_hash] = chunk_file
            # 多个文件可有交叉块；按稳定顺序锁定避免 AB/BA 死锁。
            try:
                with ExitStack() as locks:
                    for chunk_hash in sorted(chunk_paths):
                        locks.enter_context(_file_lock(f"{chunk_paths[chunk_hash]}.lock"))
                    for chunk_hash, chunk_file in chunk_paths.items():
                        if not os.path.exists(chunk_file):
                            default_audit_publisher.write_system_log(
                                2,
                                "文件上传",
                                f"切片文件{chunk_hash}.tmp丢失，文件合并失败",
                            )
                            Log.error(f"切片文件{chunk_hash}.tmp不存在")
                            return False, None
                    try:
                        with open(output_part_path, 'wb') as output_file:
                            for chunk_hash in chunk_hash_list:
                                with open(chunk_paths[chunk_hash], 'rb') as chunk:
                                    while True:
                                        payload = chunk.read(1024 * 1024)
                                        if not payload:
                                            break
                                        output_file.write(payload)
                        # ``replace`` 使读取方只会看到完整的旧文件或完整的新文件。
                        os.replace(output_part_path, output_file_path)
                    finally:
                        try:
                            if os.path.exists(output_part_path):
                                os.unlink(output_part_path)
                        except OSError:
                            pass
                    if remove_chunks:
                        for chunk_file in chunk_paths.values():
                            try:
                                os.unlink(chunk_file)
                            except FileNotFoundError:
                                continue
            except OSError as exc:
                Log.error(f"文件合并失败: {exc}")
                return False, None
        if rename_to_hash:
            output_hash = calculate_file_hash(output_file_path)
            new_file_name = _safe_child_path(save_path, output_hash)
            if not new_file_name:
                return False, None
            if not os.path.exists(new_file_name):
                os.replace(output_file_path, new_file_name)
            else:
                os.unlink(output_file_path)
            output_file_path = new_file_name
    default_audit_publisher.write_file_change_log(user, "合并文件", output_file_path.__str__())
    return True, os.path.basename(output_file_path)
