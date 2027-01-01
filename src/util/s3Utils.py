"""S3 对象存储访问工具：客户端构造、桶管理与对象上传下载。"""

import os
import hashlib
from collections import OrderedDict
from threading import RLock
from io import BytesIO
from collections.abc import Callable, Iterator
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from typing import TYPE_CHECKING
from urllib.parse import urlsplit, urlunsplit
from django.core.cache import cache
from django.conf import settings
from minio import Minio
from minio.commonconfig import ComposeSource, CopySource
from minio.credentials import AssumeRoleProvider
from minio.error import S3Error, ServerError
from minio.helpers import md5sum_hash
from src.util.cache_keys import CACHE_KEY_S3_BUCKET_CORS_READY
from src.util.logger import Log

if TYPE_CHECKING:
    from src.apps.s3_storage.local_backend import LocalObjectInfo


def _iter_batched(iterable: Iterator[str] | list[str], size: int) -> Iterator[tuple[str, ...]]:
    """把序列按固定大小分批产出元组（``itertools.batched`` 的 3.11 兼容实现）。

    生产镜像基线是 python:3.11（pyproject ``requires-python >=3.11``），
    而 ``itertools.batched`` 直到 3.12 才引入；直接导入会让 Panel 在
    3.11 容器内 ImportError 无法启动。语义与标准库一致：最后一批允许
    短于 ``size``。
    """
    batch: list[str] = []
    for item in iterable:
        batch.append(item)
        if len(batch) >= size:
            yield tuple(batch)
            batch = []
    if batch:
        yield tuple(batch)


def _clamp_ticket_expires(expires: int) -> int:
    """把预签名有效期钳制到票据 TTL 上限内。

    本地/降级模式下 ``get_presigned_*_url`` 改发票据代理 URL，票据 TTL 有硬
    上限（``MAX_TICKET_TTL``）；超过上限的调用（如 6h 保留的构建上下文
    下载）若不钳制会被票据层拒绝并静默返回 None，导致节点侧整条下载链
    无声失败。这里在本地分支入口处统一钳制，S3 路径不受影响。
    """
    from src.apps.s3_storage.tickets import MAX_TICKET_TTL

    return max(1, min(int(expires), MAX_TICKET_TTL))


# S3 未配置或不可用时，对象读写降级到本地文件系统（apps.s3_storage）。
# 已配置且 ok 时走 S3；S3 操作异常时标记降级并重试本地，保证降级窗口内
# 不丢数据。恢复后由 apps.s3_storage.recovery 迁回 S3。


def _s3_mode():
    """读取 S3 运行模式（惰性 import 避免 settings 未就绪时的循环依赖）。"""
    from src.apps.s3_storage import state

    return state.current_mode()


def _local():
    """本地文件系统后端模块。"""
    from src.apps.s3_storage import local_backend

    return local_backend


def _panel_object_url(op: str, object_name: str, *, expires: int = 900, max_size: int | None = None) -> str:
    """生成本地模式下的 Panel 票据代理 URL（替代预签名 URL）。

    返回**站内相对路径** ``/api/s3/storage/object/{ticket}``：浏览器消费方
    （头像/文件分发/插件直传）与页面同源，走前端代理或生产反代，避免
    绝对地址在 dev 前后端分离部署下构成跨源 PUT（CORS 预检失败）。
    面向节点的下载出口（节点是独立进程，无法解析相对路径）必须显式
    绝对化——用 ``request.build_absolute_uri`` 或 ``absolute_url`` 助手。
    """
    from src.apps.s3_storage.tickets import DEFAULT_MAX_SIZE, OBJECT_PROXY_PREFIX, issue_ticket

    ticket = issue_ticket(
        op=op,
        bucket=get_s3_bucket(),
        key=object_name,
        expires=expires,
        max_size=DEFAULT_MAX_SIZE if max_size is None else max_size,
    )
    return f"{OBJECT_PROXY_PREFIX}{ticket}"


def absolute_url(url: str | None) -> str | None:
    """把票据相对 URL 绝对化（节点下载出口专用）。

    以请求 Host（ContextVar，中间件注入）优先，其次 ``S3.PUBLIC_BASE``，
    最后 ``ALLOWED_HOSTS`` 首项。已是绝对地址的原样返回。
    """
    if not url:
        return url
    if url.startswith("http://") or url.startswith("https://"):
        return url
    return f"{_panel_base_url()}{url}"


def _panel_base_url() -> str:
    """Panel 对外基址：优先 ``S3_PUBLIC_BASE`` 配置，其次请求 Host。"""
    configured = str(settings.S3.get('PUBLIC_BASE') or '').rstrip('/')
    if configured:
        return configured
    # 请求 Host 由视图层通过线程局部传递（票据代理端点自身就是同源）。
    from src.util.request_context import current_request_base_url

    return current_request_base_url()


def _register_fallback_object(
    object_name: str,
    size: int = 0,
    sha256: str = '',
    content_type: str = 'application/octet-stream',
) -> None:
    """登记降级期写入本地的对象（仅"已配置但降级"模式，纯本地模式不登记）。

    同一 key 被重新写入时会把状态重置回 pending 并**把 attempts 归零**：
    内容已换新，旧的失败计数不再适用；否则一条曾达到 MAX_ATTEMPTS 的 key
    会让每个新对象第一次失败就被判死（``attempts+1 >= MAX_ATTEMPTS``）。

    Args:
        object_name: 对象键。
        size: 字节数。
        sha256: 内容摘要。
        content_type: MIME 类型（回迁时原样写回，避免元数据失真）。
    """
    try:
        from src.apps.s3_storage.models import S3FallbackObject

        if not _s3_mode().configured:
            return
        S3FallbackObject.objects.update_or_create(
            bucket=get_s3_bucket(),
            object_key=object_name,
            defaults={
                "size": size,
                "sha256": sha256,
                "content_type": content_type or 'application/octet-stream',
                "status": S3FallbackObject.STATUS_PENDING,
                # 新内容 = 新生命周期：重置失败计数与最近错误。
                "attempts": 0,
                "last_error": "",
                "migrated_at": None,
            },
        )
    except Exception as exc:
        # 登记失败会影响回迁（对象只在本地、DB 里没有行），必须 WARNING
        # 级别以上，不能静默到 DEBUG——否则对象永远不会被迁走。
        Log.warning(f"S3 降级对象登记失败（将由 reconcile 补登）: {object_name}: {exc}")


def store_local_object(object_name: str, write: Callable[[], 'LocalObjectInfo']) -> 'LocalObjectInfo':
    """串行化本地对象落盘及登记。"""
    with _local().object_lock(get_s3_bucket(), object_name):
        info = write()
        _register_fallback_object(object_name, info.size, info.sha256, info.content_type)
        return info


def _prefer_local_write(object_name: str) -> bool:
    """已有本地副本时，后续写入沿用同一副本直到回迁。"""
    return _s3_mode().use_local or _has_current_local(object_name)


def _has_current_local(object_name: str) -> bool:
    """区分待回迁对象和已回迁后尚未清理的旧副本。"""
    bucket = get_s3_bucket()
    try:
        if not _local().exists(bucket, object_name):
            return False
    except OSError as exc:
        Log.warning(f"S3 本地副本不可访问: {exc}")
        return False
    if not _s3_mode().configured:
        return True
    from src.apps.s3_storage.models import S3FallbackObject

    try:
        return not S3FallbackObject.objects.filter(
            bucket=bucket, object_key=object_name, status=S3FallbackObject.STATUS_MIGRATED,
        ).exists()
    except Exception as exc:
        Log.warning(f"S3 本地副本状态查询失败: {exc}")
        return True


def _unregister_fallback_object(object_name: str) -> None:
    """本地对象删除后清理降级登记行。"""
    try:
        from src.apps.s3_storage.models import S3FallbackObject

        S3FallbackObject.objects.filter(
            bucket=get_s3_bucket(),
            object_key=object_name,
        ).delete()
    except Exception as exc:
        Log.debug(f"S3 降级对象注销失败（忽略）: {exc}")


# S3 错误码里表示「服务端整体不可用」的一类；只有这些（以及网络/超时类
# 异常）才应把全局状态切到降级。权限、键名非法、桶不存在属于数据/配置
# 问题，让健康集群整体改道本地会掩盖真实故障并造成大面积行为变化。
_S3_CONNECTION_ERROR_CODES = frozenset({
    'InternalError',
    'ServiceUnavailable',
    'SlowDown',
    'RequestTimeout',
    'XMinioServerNotInitialized',
})


def _is_s3_connection_failure(exc: BaseException) -> bool:
    """判断异常是否代表「S3 服务端不可达」而非数据/权限错误。

    真实 minio 断连抛的是 ``urllib3.exceptions.MaxRetryError``（内含
    ``NewConnectionError``），其 MRO 为
    ``MaxRetryError → RequestError → PoolError → HTTPError → Exception``，
    既不是 OSError 也不是 aiohttp/requests 的异常——只靠类名子串匹配会
    漏判，导致 S3 宕机时降级**永不触发**（写入落本地但读路径继续打 S3，
    最终把积压撞成 failed）。所以这里显式枚举 urllib3 类型。

    Args:
        exc: 捕获到的异常。

    Returns:
        bool: 连接类失败为 True。
    """
    # 网络/超时/OS 级错误。（S3Error 不是 OSError 子类，不会被这里误放行。）
    if isinstance(exc, (ConnectionError, TimeoutError)):
        return True
    if isinstance(exc, ServerError):
        return exc.status_code >= 500 or exc.status_code == 429
    try:
        from minio.error import S3Error

        if isinstance(exc, S3Error):
            code = str(getattr(exc, 'code', '') or '')
            if code in _S3_CONNECTION_ERROR_CODES:
                return True
            # 空 code 一般是传输层包装上来的（服务端没返回结构化错误）。
            return code == ''
    except Exception:  # pragma: no cover - minio 必然可用，防御性分支
        pass
    # urllib3 传输异常：显式列举，不依赖类名。
    try:
        from urllib3 import exceptions as url_exc

        if isinstance(exc, (
            url_exc.MaxRetryError,
            url_exc.NewConnectionError,
            url_exc.ConnectTimeoutError,
            url_exc.ReadTimeoutError,
            url_exc.ProtocolError,
            url_exc.HTTPError,
        )):
            return True
        # MaxRetryError.reason 里的真实原因可能是嵌套的连接错误。
        reason = getattr(exc, 'reason', None)
        if reason is not None and isinstance(
            reason, (url_exc.NewConnectionError, url_exc.ConnectTimeoutError,
                     ConnectionError, TimeoutError, OSError),
        ):
            return True
    except Exception:  # pragma: no cover - urllib3 必然可用（minio 依赖）
        pass
    # 最后按类名兜底（其他传输库）。
    name = type(exc).__name__.lower()
    return any(
        token in name
        for token in ('connect', 'timeout', 'endpoint', 'network', 'unreachable', 'retry')
    )


def _degrade_and_retry_local(reason: str, *, exc: BaseException | None = None) -> bool:
    """S3 操作失败时按失败性质处理；返回是否值得重试本地。

    - 连接类失败 → 标记降级并允许本地兜底（保证降级窗口内不丢对象）；
    - 非连接类失败（权限/键名/桶不存在等）→ **不**标记降级，但仍返回 True
      让调用方写本地兜底：数据不能丢，只是不该把全系统改道。

    Args:
        reason: 失败描述，用于日志与状态事件。
        exc: 原始异常；缺省按连接类处理（保持历史调用点语义）。

    Returns:
        bool: 恒为 True——调用方总应尝试本地兜底，避免丢数据。
    """
    from src.apps.s3_storage import state

    if exc is not None and not _is_s3_connection_failure(exc):
        Log.warning(f"{reason}（非连接类错误，仅本次落本地，不置全局降级）")
        return True
    try:
        state.mark_degraded(reason)
    except Exception as state_exc:  # 状态标记失败不影响降级重试本身
        Log.debug(f"S3 降级状态标记失败（忽略）: {state_exc}")
    return True


class S3StorageUnavailable(Exception):
    """本地存储模式下不可用的 S3 能力（如 STS 直连凭证）。"""


_S3_CLIENT_CACHE_MAX = 8
_s3_client_lock = RLock()
_s3_client_config = None
_s3_clients = OrderedDict()


def _reset_s3_client_cache_after_fork() -> None:
    """fork 后于子进程重建 S3 客户端缓存与锁，避免跨进程共享连接。"""
    global _s3_client_lock, _s3_client_config, _s3_clients
    _s3_client_lock = RLock()
    _s3_client_config = None
    _s3_clients = OrderedDict()


if hasattr(os, 'register_at_fork'):
    os.register_at_fork(after_in_child=_reset_s3_client_cache_after_fork)


def get_s3_client(
    *,
    connect_timeout: float | None = None,
    read_timeout: float | None = None,
    retries: int | None = None,
) -> Minio:
    """Return a process-local, configuration-bound S3 client and connection pool.

    Minio clients support concurrent threads, but not cross-process sharing. A
    settings or credential change replaces the cache; timeout and retry profiles
    remain independent. No connections are closed while requests may be using them.
    """
    import urllib3

    global _s3_client_config
    config = settings.S3
    identity = (os.getpid(), config['ENDPOINT'], config['ACCESS_KEY'], config['SECRET_KEY'],
                config['SECURE'], Minio, urllib3.PoolManager)
    profile = (connect_timeout if connect_timeout is not None else 3.0,
               read_timeout if read_timeout is not None else 30.0,
               retries if retries is not None else 0)
    with _s3_client_lock:
        if identity != _s3_client_config:
            _s3_clients.clear()
            _s3_client_config = identity
        existing = _s3_clients.get(profile)
        if existing is not None:
            _s3_clients.move_to_end(profile)
            return existing
        http_client = urllib3.PoolManager(
            maxsize=32,
            timeout=urllib3.Timeout(connect=profile[0], read=profile[1]),
            retries=urllib3.Retry(total=profile[2]),
        )
        client = Minio(identity[1], access_key=identity[2], secret_key=identity[3],
                       secure=identity[4], http_client=http_client)
        _s3_clients[profile] = client
        if len(_s3_clients) > _S3_CLIENT_CACHE_MAX:
            _s3_clients.popitem(last=False)
        return client


def get_s3_presign_client() -> Minio:
    """
    获取用于生成预签名URL的客户端。

    SDK访问可使用容器内地址（如 rustfs:9000），但预签名URL会发给浏览器/节点，
    因此这里优先使用外部可达地址。
    """
    config = settings.S3
    endpoint = config.get('PUBLIC_ENDPOINT') or config['ENDPOINT']
    secure = config.get('PUBLIC_SECURE', config['SECURE'])
    if endpoint == config['ENDPOINT'] and secure == config['SECURE']:
        return get_s3_client()
    if endpoint.startswith('http://') or endpoint.startswith('https://'):
        parsed = urlsplit(endpoint)
        secure = parsed.scheme == 'https'
        endpoint = parsed.netloc
    client = Minio(
        endpoint,
        access_key=config['ACCESS_KEY'],
        secret_key=config['SECRET_KEY'],
        secure=secure,
    )
    # 容器化本地部署时公网端点可能是 ``localhost:9000``（浏览器可达，
    # 但 Django 自身不可达）。minio SDK 的预签名辅助方法在 region 缓存为空时
    # 会发起 GetBucketLocation 请求；这里通过内部服务端点预填该缓存，使签名
    # 过程不会去连容器自身的回环地址。若查询不可用，则保持客户端原样，
    # 让原始请求上报真实的存储故障。
    bucket = get_s3_bucket()
    internal = get_s3_client()
    client._region_map[bucket] = internal._get_region(bucket)
    return client


def assert_not_guarded_bucket(bucket: str) -> str:
    """拒绝普通存储指向受守护保留桶。

    Args:
        bucket: 待校验的桶名。

    Returns:
        原样返回合法桶名。

    Raises:
        S3StorageUnavailable: 桶名命中受守护保留桶时抛出。
    """
    # 即使受守护特性关闭，该桶仍保持保留状态。
    config = getattr(settings, "GUARDED_OBJECT_STORAGE", {})
    reserved = config.get("BUCKET") if type(config) is dict else None
    if reserved and bucket == reserved:
        raise S3StorageUnavailable("ordinary storage cannot target reserved guarded bucket")
    return bucket


def get_s3_bucket() -> str:
    """返回当前配置的普通存储桶名。

    Returns:
        已通过保留桶校验的桶名。
    """
    return assert_not_guarded_bucket(settings.S3['BUCKET'])


def get_s3_public_base_url() -> str | None:
    """返回对象存储对外可访问的基础 URL。

    Returns:
        公网基址；未配置端点时返回 None。
    """
    config = settings.S3
    endpoint = config.get('PUBLIC_ENDPOINT') or config.get('ENDPOINT')
    if not endpoint:
        return None
    scheme = 'https' if config.get('PUBLIC_SECURE', config.get('SECURE')) else 'http'
    if endpoint.startswith('http://') or endpoint.startswith('https://'):
        parsed = urlsplit(endpoint)
        return urlunsplit((parsed.scheme, parsed.netloc, '', '', ''))
    return f"{scheme}://{endpoint}"


def ensure_bucket_exists(client: Minio = None):
    """确保目标桶存在，不存在时创建。

    Args:
        client: Minio 客户端，留空则自行构造。
    """
    if client is None:
        client = get_s3_client()
    bucket = get_s3_bucket()
    if not client.bucket_exists(bucket):
        client.make_bucket(bucket)
        Log.info(f"S3存储 bucket '{bucket}' created")


def ensure_bucket_cors():
    """
    让浏览器可直接PUT到S3存储。minio SDK没有高层CORS接口，
    这里使用兼容S3的底层API。
    """
    public_base_url = get_s3_public_base_url()
    if not public_base_url:
        return
    bucket = get_s3_bucket()
    cache_key = f"{CACHE_KEY_S3_BUCKET_CORS_READY}{bucket}_{public_base_url}"
    if cache.get(cache_key):
        return
    # 限制 CORS Origin 为前端域名，移除不必要的 DELETE 方法
    allowed_origin = public_base_url.rstrip('/')
    cors_xml = (
        '<CORSConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
        '<CORSRule>'
        f'<AllowedOrigin>{allowed_origin}</AllowedOrigin>'
        '<AllowedMethod>PUT</AllowedMethod>'
        '<AllowedMethod>POST</AllowedMethod>'
        '<AllowedMethod>GET</AllowedMethod>'
        '<AllowedMethod>HEAD</AllowedMethod>'
        '<AllowedHeader>*</AllowedHeader>'
        '<ExposeHeader>ETag</ExposeHeader>'
        '<ExposeHeader>x-amz-request-id</ExposeHeader>'
        '<MaxAgeSeconds>3600</MaxAgeSeconds>'
        '</CORSRule>'
        '</CORSConfiguration>'
    )
    try:
        client = get_s3_client()
        ensure_bucket_exists(client)
        client._execute(
            'PUT',
            bucket,
            body=cors_xml.encode('utf-8'),
            headers={
                'Content-Type': 'application/xml',
                'Content-MD5': md5sum_hash(cors_xml),
            },
            query_params={'cors': ''},
        )
        cache.set(cache_key, True, timeout=3600)
    except Exception as e:
        Log.warning(f"S3存储 CORS配置失败，请确认桶允许浏览器PUT/GET: {e}")


def upload_file_to_s3(local_path: str, object_name: str, content_type: str = 'application/octet-stream') -> bool:
    """
    上传本地文件到S3存储

    Args:
        local_path (str): 本地文件路径
        object_name (str): S3存储中的对象名（通常为文件hash）
        content_type (str): MIME类型

    Returns:
        是否成功
    """
    if not os.path.exists(local_path):
        Log.error(f"文件不存在: {local_path}")
        return False
    if _prefer_local_write(object_name):
        try:
            store_local_object(object_name, lambda: _local().put_file(get_s3_bucket(), object_name, local_path, content_type))
            return True
        except Exception as e:
            Log.error(f"本地存储写入失败: {e}")
            return False
    try:
        client = get_s3_client()
        ensure_bucket_exists(client)
        bucket = get_s3_bucket()
        file_size = os.path.getsize(local_path)
        client.fput_object(bucket, object_name, local_path, content_type=content_type)
        Log.info(f"文件已上传到S3存储: {object_name} ({file_size} bytes)")
        return True
    except Exception as e:
        if _degrade_and_retry_local(f"S3存储上传失败: {e}", exc=e):
            try:
                store_local_object(object_name, lambda: _local().put_file(get_s3_bucket(), object_name, local_path, content_type))
                return True
            except Exception as local_exc:
                Log.error(f"本地存储写入失败: {local_exc}")
        return False


def upload_bytes_to_s3(data: bytes, object_name: str, content_type: str = 'application/octet-stream') -> bool:
    """
    上传字节数据到S3存储。适用于manifest、link等小对象。
    """
    if _prefer_local_write(object_name):
        try:
            store_local_object(object_name, lambda: _local().put_bytes(get_s3_bucket(), object_name, data, content_type))
            return True
        except Exception as e:
            Log.error(f"本地存储写入失败: {e}")
            return False
    try:
        client = get_s3_client()
        ensure_bucket_exists(client)
        bucket = get_s3_bucket()
        client.put_object(
            bucket,
            object_name,
            BytesIO(data),
            length=len(data),
            content_type=content_type,
        )
        return True
    except Exception as e:
        if _degrade_and_retry_local(f"S3存储字节上传失败: {e}", exc=e):
            try:
                store_local_object(object_name, lambda: _local().put_bytes(get_s3_bucket(), object_name, data, content_type))
                return True
            except Exception as local_exc:
                Log.error(f"本地存储写入失败: {local_exc}")
        return False


def _read_stream_payload(stream, length: int) -> bytes:
    """从流中读出完整载荷；短读或长度不符直接抛错。

    单次 ``stream.read(n)`` 不保证读满 n 字节（socket/文件对象都可能短读），
    直接把返回值写盘会得到被截断的对象。这里循环读到 EOF 或读满 length。

    Args:
        stream: 可读流对象。
        length: 期望字节数；``-1``/``None`` 表示读到 EOF。

    Returns:
        bytes: 完整载荷。

    Raises:
        ValueError: ``length >= 0`` 但实际读到的字节数不足。
    """
    if length in (-1, None):
        return stream.read() or b''
    expected = int(length)
    chunks: list[bytes] = []
    remaining = expected
    while remaining > 0:
        chunk = stream.read(remaining)
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    data = b''.join(chunks)
    if len(data) != expected:
        raise ValueError(
            f"流读取字节数不足: 期望 {expected}, 实际 {len(data)}",
        )
    return data


def _iter_stream_chunks(stream, length: int = -1, chunk_size: int = 1024 * 1024):
    """把流切成有界块迭代，供 ``local_backend.put_stream`` 分段落盘。

    与 ``_read_stream_payload`` 的区别：**不把整个对象读进内存**。降级期
    上传 GB 级对象（``length=-1`` 时尤其常见，例如 Content-Length 缺失的
    registry blob）若先 ``read()`` 再写盘，峰值内存可达载荷两倍。

    Args:
        stream: 可读流。
        length: 期望字节数；``-1``/``None`` 表示读到 EOF。
        chunk_size: 单块大小。

    Yields:
        bytes: 数据块。

    Raises:
        ValueError: ``length >= 0`` 但实际数据不足（短读）。
    """
    if length in (-1, None):
        while True:
            chunk = stream.read(chunk_size)
            if not chunk:
                return
            yield chunk
        return
    remaining = int(length)
    while remaining > 0:
        chunk = stream.read(min(chunk_size, remaining))
        if not chunk:
            raise ValueError(
                f"流读取字节数不足: 期望 {int(length)}, 实际 {int(length) - remaining}",
            )
        remaining -= len(chunk)
        yield chunk


def _stream_offset(stream) -> int | None:
    """记录远端上传前的流位置，供失败后重放。"""
    try:
        return stream.tell()
    except (AttributeError, OSError):
        return None


def upload_stream_to_s3(stream, object_name: str, length: int = -1, content_type: str = 'application/octet-stream', *, force_remote: bool = False) -> bool:
    """
    流式上传到S3存储。length未知时使用multipart上传，避免把大对象落到本地磁盘。

    Args:
        force_remote: 强制走 S3，禁止分流到本地。回迁（recovery）传 True：
            否则降级态下"上传"会写回本地同一路径，随后校验通过并删除本地，
            对象既不在 S3 也不在本地。

    Returns:
        bool: 成功为 True。失败时**绝不**用已消耗的流写本地（那会写入空
        或残缺内容并谎报成功），宁可返回 False 让调用方重试。
    """
    if not force_remote and _prefer_local_write(object_name):
        try:
            # 分块流式落盘，不把整个对象读进内存（GB 级对象会 OOM）。
            store_local_object(object_name, lambda: _local().put_stream(
                get_s3_bucket(),
                object_name,
                _iter_stream_chunks(stream, length),
                content_type=content_type,
            ))
            return True
        except Exception as e:
            Log.error(f"本地存储写入失败: {e}")
            return False
    offset = _stream_offset(stream)
    try:
        client = get_s3_client()
        ensure_bucket_exists(client)
        bucket = get_s3_bucket()
        client.put_object(
            bucket,
            object_name,
            stream,
            length=length,
            part_size=10 * 1024 * 1024,
            content_type=content_type,
        )
        return True
    except Exception as e:
        if force_remote:
            if _is_s3_connection_failure(e):
                raise S3StorageUnavailable('S3 回迁上传连接中断') from e
            # 回迁路径：S3 失败即失败，绝不回写本地（否则对象两头都不在）。
            Log.warning(f"S3存储流式上传失败（force_remote，不回写本地）: {e}")
            return False
        _degrade_and_retry_local(f"S3存储流式上传失败: {e}", exc=e)
        # 关键：put_object 失败时流很可能已被读取器部分/全部消费，此时再
        # ``stream.read()`` 只会拿到空字节或尾部残片。把它写进本地会**用
        # 空文件覆盖已有副本并返回成功**（真机复现：写 0 字节 + ok=True）。
        # 只有能确定复位到开头时才允许本地兜底。
        try:
            if offset is None:
                return False
            stream.seek(offset)
        except (AttributeError, OSError, ValueError):
            Log.error(
                f"S3上传失败且流不可复位，拒绝用已消耗的流写本地"
                f"（避免写入空对象）: {object_name}",
            )
            return False
        try:
            # 同样分块流式落盘：兜底路径最容易碰上大对象。
            store_local_object(object_name, lambda: _local().put_stream(
                get_s3_bucket(),
                object_name,
                _iter_stream_chunks(stream, length),
                content_type=content_type,
            ))
            return True
        except Exception as local_exc:
            Log.error(f"本地存储写入失败: {local_exc}")
        return False


def open_s3_read_stream(object_name: str, length: int = 0, offset: int = 0):
    """打开对象读取流（上下文管理器），本地模式与 S3 模式行一致。

    供插件 StoragePort 等需要流式读取的调用方使用；调用方负责以
    ``with`` 管理生命周期。``offset`` / ``length`` 支持按区间读取，用于
    归档打包这类需要顺序消费 GB 级对象且不能整块入内存的场景。
    对象不存在抛 FileNotFoundError。
    """
    bucket = get_s3_bucket()
    if _has_current_local(object_name):
        try:
            return _local().open_read(bucket, object_name, offset=offset, length=length)
        except (OSError, _local().LocalStorageError):
            pass
    if not _s3_mode().configured:
        raise FileNotFoundError(object_name)
    try:
        return _open_remote_stream(object_name, length, offset)
    except S3Error as exc:
        if exc.code in _OBJECT_NOT_FOUND_CODES:
            raise FileNotFoundError(object_name) from exc
        _mark_read_failure(exc)
        raise
    except Exception as exc:
        _mark_read_failure(exc)
        if _is_s3_connection_failure(exc) and _local().exists(bucket, object_name):
            return _local().open_read(bucket, object_name)
        raise


_OBJECT_NOT_FOUND_CODES = frozenset({'NoSuchKey', 'NoSuchObject', 'NotFound'})


def _mark_read_failure(exc: Exception) -> None:
    """仅在远端传输失败时更新全局降级状态。"""
    if _is_s3_connection_failure(exc):
        _degrade_and_retry_local(f"S3 存储读取失败: {exc}", exc=exc)


def _open_remote_stream(object_name: str, length: int = 0, offset: int = 0) -> '_S3ResponseGuard':
    """绕过本地副本打开远端对象。

    ``offset`` / ``length`` 用于按区间读取大对象：归档打包要在不把整个对象读进
    内存的前提下顺序取字节，S3 原生 Range 语义即可满足。
    """
    client = get_s3_client()
    response = client.get_object(
        get_s3_bucket(), object_name, offset=int(offset or 0), length=int(length or 0),
    )
    if length:
        response.length = length  # minio SDK 对部分流长度敏感
    return _S3ResponseGuard(response)


class _S3ResponseGuard:
    """minio SDK 响应句柄的上下文管理器包装（保持 with 语义）。"""

    def __init__(self, response):
        """包装 minio SDK 的响应句柄。

        Args:
            response: 底层响应对象。
        """
        self._response = response

    @property
    def content_length(self) -> str | None:
        """返回远端响应声明的对象大小。"""
        return self._response.headers.get('Content-Length')

    def read(self, size: int = -1) -> bytes:
        """读取响应内容。

        Args:
            size: 读取字节数，-1 表示读到结尾。

        Returns:
            读取到的字节内容。
        """
        return self._response.read(size)

    def stream(self, chunk_size: int):
        """按块迭代响应内容。

        Args:
            chunk_size: 每块字节数。

        Returns:
            字节块迭代器。
        """
        return self._response.stream(chunk_size)

    def __enter__(self):
        """进入上下文，返回自身。"""
        return self

    def __exit__(self, *exc_info):
        """退出上下文时关闭响应，不吞掉异常。"""
        self.close()
        return False

    def close(self) -> None:
        """关闭响应并释放连接。"""
        try:
            self._response.close()
        finally:
            self._response.release_conn()


def compose_s3_object(object_name: str, source_objects: list[str], *, content_type: str = 'application/octet-stream', expected_sources: tuple[tuple[int, str], ...] | None = None) -> bool:
    """把多个源对象顺序合成目标对象（S3 服务端 compose / 本地流式拼接）。"""
    if not source_objects or (expected_sources is not None and len(expected_sources) != len(source_objects)):
        return False
    bucket = get_s3_bucket()
    if _prefer_local_write(object_name) or any(_has_current_local(key) for key in source_objects):
        try:
            store_local_object(object_name, lambda: _local().put_stream(
                bucket, object_name, _object_chunks(source_objects, expected_sources), content_type=content_type,
            ))
            return True
        except Exception as exc:
            Log.error(f"本地存储合成对象失败: {exc}")
            return False
    try:
        client = get_s3_client()
        ensure_bucket_exists(client)
        bucket = get_s3_bucket()
        # 单源 compose 在 minio 中会短路为 CopyObject；旧路径发送
        # metadata_directive=REPLACE，在 RustFS 磁盘压力下的具体失败条件尚未证实。
        # 显式复制可避开该路径，但会继承源 Content-Type，因此仅在类型一致时使用。
        if len(source_objects) == 1:
            source_info = get_s3_object_info(source_objects[0], hash_local=False)
            if source_info is not None:
                source_type = source_info.content_type or 'application/octet-stream'
                if source_type == content_type:
                    if expected_sources is None:
                        if copy_s3_object(source_objects[0], object_name, allow_stream_fallback=False):
                            return True
                    else:
                        size, etag = expected_sources[0]
                        if source_info.size != size or not etag or source_info.etag != etag:
                            raise ValueError("compose 源对象已变化")
                        try:
                            client.copy_object(bucket, object_name, CopySource(bucket, source_objects[0], match_etag=etag))
                            return True
                        except Exception:
                            pass  # Fall back to checked server-side compose, not an unbounded relay.
        if expected_sources is None:
            compose_sources = [ComposeSource(bucket, key) for key in source_objects]
        else:
            compose_sources = []
            for key, (size, etag) in zip(source_objects, expected_sources):
                stat = client.stat_object(bucket, key)
                if stat.size != size or not etag or stat.etag != etag:
                    raise ValueError("compose 源对象已变化")
                compose_sources.append(ComposeSource(bucket, key, match_etag=etag))
        client.compose_object(
            bucket,
            object_name,
            compose_sources,
            metadata={"Content-Type": content_type},
        )
        return True
    except Exception as exc:
        _mark_read_failure(exc)
        Log.error(f"S3存储合成对象失败: {exc}")
        return False


def _object_chunks(object_names: list[str], expected_sources: tuple[tuple[int, str], ...] | None = None):
    """按顺序逐块读取源对象，缺失、读取失败或长度变化时终止合并。"""
    for index, key in enumerate(object_names):
        expected_size = expected_sources[index][0] if expected_sources is not None else None
        total = 0
        with open_s3_read_stream(key) as handle:
            for chunk in _iter_stream_chunks(handle):
                total += len(chunk)
                if expected_size is not None and total > expected_size:
                    raise ValueError("compose 源对象已变化")
                yield chunk
        if expected_size is not None and total != expected_size:
            raise ValueError("compose 源对象已变化")


def read_s3_object_text(object_name: str, max_bytes: int = 1024 * 1024) -> str | None:
    """
    读取S3存储小文本对象。用于registry link这类元数据对象。
    """
    try:
        with open_s3_read_stream(object_name) as response:
            data = response.read(max_bytes + 1)
        if len(data) > max_bytes:
            return None
        return data.decode('utf-8').strip()
    except FileNotFoundError:
        return None
    except Exception as e:
        Log.error(f"S3存储读取文本对象异常: {e}")
        return None


def file_exists_in_s3(object_name: str) -> bool:
    """检查文件是否已存在于 S3 存储。

    语义说明：本函数只回答"能不能确认它存在"。S3 侧权限错误、桶不存在等
    **配置类**失败也返回 False（与"对象不存在"不可区分），但会按 ERROR
    记录并区分文案——否则一次凭据配错会表现为"全部对象都不存在"且无告警。

    Args:
        object_name: 对象键。

    Returns:
        bool: 确认存在为 True。
    """
    return get_s3_object_info(object_name, hash_local=False) is not None


def get_s3_object_info(object_name: str, *, hash_local: bool = True):
    """获取对象元信息，优先返回尚在本地的副本。"""
    bucket = get_s3_bucket()
    try:
        info = _local().stat(bucket, object_name, hash_contents=hash_local)
    except (OSError, _local().LocalStorageError):
        info = None
    if info is not None and _has_current_local(object_name):
        content_type = info.content_type
        if hash_local and _s3_mode().configured:
            from src.apps.s3_storage.models import S3FallbackObject

            try:
                content_type = S3FallbackObject.objects.filter(
                    bucket=bucket, object_key=object_name, sha256=info.sha256,
                ).values_list('content_type', flat=True).first() or content_type
            except Exception as exc:
                Log.warning(f"查询 S3 本地对象类型失败: {exc}")
        return SimpleNamespace(size=info.size, etag=info.sha256, content_type=content_type, last_modified=info.last_modified)
    if not _s3_mode().configured:
        return None
    try:
        return get_s3_client().stat_object(bucket, object_name)
    except Exception as exc:
        _mark_read_failure(exc)
        if not isinstance(exc, S3Error) or exc.code not in _OBJECT_NOT_FOUND_CODES:
            Log.error(f"S3存储获取对象信息异常: {exc}")
        return None


def get_presigned_url(object_name: str, expires: int = 3600, *, ticket_expires_at: int | None = None) -> str | None:
    """
    生成预签名下载URL

    Args:
        object_name (str): S3存储中的对象名
        expires (int): 过期时间（秒），默认1小时
        ticket_expires_at (int | None): 兑换下载票据时，直连地址不得超过该时间

    Returns:
        预签名URL字符串，失败返回None
    """
    if ticket_expires_at is not None:
        if not _s3_mode().configured or _has_current_local(object_name):
            return None
    elif _prefer_local_write(object_name):
        # 本地模式无法预签名，改发 Panel 票据代理 URL（capability URL）。
        try:
            return _panel_object_url('get', object_name, expires=_clamp_ticket_expires(expires))
        except Exception as e:
            Log.error(f"票据代理URL生成失败: {e}")
            return None
    try:
        bucket = get_s3_bucket()
        if ticket_expires_at is not None:
            get_s3_client().stat_object(bucket, object_name)
            client = get_s3_presign_client()
            signed_at = datetime.now(timezone.utc)
            remaining = min(expires, ticket_expires_at - int(signed_at.timestamp()))
            if remaining <= 0:
                return None
            url = client.presigned_get_object(
                bucket, object_name, expires=timedelta(seconds=remaining), request_date=signed_at,
            )
            return None if _has_current_local(object_name) else url
        return get_s3_presign_client().presigned_get_object(bucket, object_name, expires=timedelta(seconds=expires))
    except Exception as e:
        # 已配置但 S3 不可用（未标记降级）：预签名签发连带失败，降级为
        # 票据代理 URL（本地落盘）。
        if _is_s3_connection_failure(e):
            _degrade_and_retry_local(f"S3存储生成预签名URL失败: {e}", exc=e)
            if ticket_expires_at is None:
                try:
                    return _panel_object_url('get', object_name, expires=_clamp_ticket_expires(expires))
                except Exception as local_exc:
                    Log.error(f"票据代理URL生成失败: {local_exc}")
        return None


def get_presigned_put_url(object_name: str, expires: int = 900, *, max_size: int | None = None) -> str | None:
    """
    生成预签名上传URL

    Args:
        object_name (str): S3存储中的对象名
        expires (int): 过期时间（秒），默认15分钟

    Returns:
        预签名URL字符串，失败返回None
    """
    if _prefer_local_write(object_name):
        # 本地模式无法预签名，改发 Panel 票据代理 URL（capability URL）。
        try:
            return _panel_object_url('put', object_name, expires=_clamp_ticket_expires(expires), max_size=max_size)
        except Exception as e:
            Log.error(f"票据代理URL生成失败: {e}")
            return None
    try:
        client = get_s3_presign_client()
        ensure_bucket_exists(get_s3_client())
        ensure_bucket_cors()
        bucket = get_s3_bucket()
        return client.presigned_put_object(bucket, object_name, expires=timedelta(seconds=expires))
    except Exception as e:
        # 已配置但 S3 不可用（未标记降级）：预签名签发连带失败，降级为
        # 票据代理 URL（本地落盘），保证降级窗口内上传链路可用。
        if _is_s3_connection_failure(e) and _degrade_and_retry_local(f"S3存储生成预签名上传URL失败: {e}", exc=e):
            try:
                return _panel_object_url('put', object_name, expires=_clamp_ticket_expires(expires), max_size=max_size)
            except Exception as local_exc:
                Log.error(f"票据代理URL生成失败: {local_exc}")
        return None



def _batch_presign_config_identity() -> tuple:
    """批内绑定实际远端/签发身份，不留跨批缓存或签名。"""
    config = settings.S3
    return tuple(config.get(key) for key in (
        "ENDPOINT", "SECURE", "ACCESS_KEY", "SECRET_KEY", "BUCKET",
        "PUBLIC_ENDPOINT", "PUBLIC_SECURE", "PUBLIC_BASE", "LOCAL_ROOT",
    ))


def get_presigned_put_urls(specifications: tuple[tuple[str, int], ...], *, expires: int = 900) -> tuple[str, ...]:
    """批内复用远端 SDK、桶与 CORS 初始化；每 key 仍独立选择本地或 S3 并签名。

    本函数不缓存任何用量、配额判断、凭据或 URL。调用方先核验额度及命名空间。
    批次中途出现不可签发或配置变化直接失败，不返回部分上传凭证。
    """
    if (type(specifications) is not tuple or not 1 <= len(specifications) <= 128
            or any(type(item) is not tuple or len(item) != 2
                   or type(item[0]) is not str or not item[0]
                   or type(item[1]) is not int or item[1] <= 0
                   for item in specifications)
            or type(expires) is not int or not 1 <= expires <= 604800
            or len({key for key, _ in specifications}) != len(specifications)):
        raise ValueError("invalid batch upload signing request")
    identity = _batch_presign_config_identity()
    client = None
    bucket = None
    results = []
    for object_name, max_size in specifications:
        if _batch_presign_config_identity() != identity:
            raise S3StorageUnavailable("S3 configuration changed during upload signing")
        # 不复用前一个 key 的降级/当前本地副本判断。
        if _prefer_local_write(object_name):
            url = _panel_object_url('put', object_name, expires=_clamp_ticket_expires(expires), max_size=max_size)
        else:
            try:
                if client is None:
                    prepared_client = get_s3_presign_client()
                    ensure_bucket_exists(get_s3_client())
                    ensure_bucket_cors()
                    bucket = get_s3_bucket()
                    client = prepared_client
                url = client.presigned_put_object(bucket, object_name, expires=timedelta(seconds=expires))
            except Exception as exc:
                client = None
                bucket = None
                # 保留单次上传原有连接错误降级契约；其他失败不得假装签发成功。
                if not _is_s3_connection_failure(exc):
                    raise S3StorageUnavailable("S3 upload signing failed") from exc
                if not _degrade_and_retry_local(f"S3存储生成预签名上传URL失败: {exc}", exc=exc):
                    raise S3StorageUnavailable("S3 upload signing failed") from exc
                url = _panel_object_url('put', object_name, expires=_clamp_ticket_expires(expires), max_size=max_size)
        if type(url) is not str or not url:
            raise S3StorageUnavailable("S3 upload signing returned no URL")
        if _batch_presign_config_identity() != identity:
            raise S3StorageUnavailable("S3 configuration changed during upload signing")
        results.append(url)
    return tuple(results)


def get_s3_sts_endpoint() -> str:
    """
    获取后端访问S3存储 STS服务的地址。
    """
    config = settings.S3
    endpoint = config['ENDPOINT']
    secure = config.get('SECURE', False)
    if endpoint.startswith('http://') or endpoint.startswith('https://'):
        return endpoint.rstrip('/')
    scheme = 'https' if secure else 'http'
    return f"{scheme}://{endpoint}"


def get_s3_sts_credentials(policy: str, expires: int = 3600) -> dict | None:
    """
    通过S3存储 STS签发临时访问凭证，用于浏览器/节点直接访问S3存储对象。
    policy 应限制到具体对象前缀，避免签发全桶权限。

    本地模式（未配置或降级）下 STS 不可用：第三方直连模型依赖 S3 端点
    本身，无本地等价物，显式报错由调用方提示用户（如容器镜像
    docker push/pull 场景），而不是静默返回 None。
    """
    if _s3_mode().use_local:
        raise S3StorageUnavailable("本地存储模式下 STS 临时凭证不可用（需配置 S3 存储端点）")
    try:
        config = settings.S3
        ensure_bucket_exists(get_s3_client())
        ensure_bucket_cors()
        provider = AssumeRoleProvider(
            sts_endpoint=get_s3_sts_endpoint(),
            access_key=config['ACCESS_KEY'],
            secret_key=config['SECRET_KEY'],
            duration_seconds=expires,
            policy=policy,
        )
        credentials = provider.retrieve()
        return {
            "access_key": credentials.access_key,
            "secret_key": credentials.secret_key,
            "session_token": credentials.session_token,
            "expiration": credentials.expiration.isoformat() if credentials.expiration else None,
        }
    except S3Error as e:
        Log.error(f"S3存储 STS临时凭证生成失败: {e}")
        return None
    except Exception as e:
        Log.error(f"S3存储 STS临时凭证生成异常: {e}")
        return None


def calculate_s3_object_digest(object_name: str, algorithm: str = "sha256", *, force_remote: bool = False) -> str | None:
    """流式计算 S3存储 对象摘要，不把对象落到 Panel 本地磁盘。"""
    normalized_algorithm = str(algorithm or "").strip().lower()
    if normalized_algorithm not in {"sha256", "sha512"}:
        raise ValueError(f"不支持的对象摘要算法: {algorithm!r}")
    try:
        response = _open_remote_stream(object_name) if force_remote else open_s3_read_stream(object_name)
        digest = hashlib.new(normalized_algorithm)
        with response:
            for chunk in _iter_stream_chunks(response):
                digest.update(chunk)
        return digest.hexdigest()
    except Exception as exc:
        if force_remote and _is_s3_connection_failure(exc):
            raise S3StorageUnavailable('S3 回迁校验连接中断') from exc
        if not isinstance(exc, FileNotFoundError) and (not isinstance(exc, S3Error) or exc.code not in _OBJECT_NOT_FOUND_CODES):
            Log.error(f"S3存储计算对象哈希异常: {exc}")
        return None


def calculate_s3_object_sha256(object_name: str, *, force_remote: bool = False) -> str | None:
    """兼容调用方的 SHA-256 快捷封装。"""
    return calculate_s3_object_digest(object_name, "sha256", force_remote=force_remote)


def copy_s3_object(source_object: str, target_object: str, *, allow_stream_fallback: bool = True) -> bool:
    """
    在S3存储内部复制对象。

    ``allow_stream_fallback=False`` 供上层 compose 使用：服务端复制失败时
    直接返回 False，由调用方决定回退方式，避免把大对象经 Panel 全量中转。
    """
    if _prefer_local_write(target_object) or _has_current_local(source_object):
        try:
            source_info = get_s3_object_info(source_object)
            if source_info is None:
                return False
            content_type = source_info.content_type or 'application/octet-stream'
            store_local_object(target_object, lambda: _local().put_stream(
                get_s3_bucket(), target_object, _object_chunks([source_object]), content_type=content_type,
            ))
            return True
        except Exception as e:
            Log.error(f"本地存储复制对象失败: {e}")
            return False
    try:
        client = get_s3_client()
        bucket = get_s3_bucket()
        try:
            client.copy_object(bucket, target_object, CopySource(bucket, source_object))
            return True
        except Exception:
            if not allow_stream_fallback:
                return False
            source_info = client.stat_object(bucket, source_object)
            response = client.get_object(bucket, source_object)
            try:
                metadata = {
                    key: value
                    for key, value in (source_info.metadata or {}).items()
                    if key.lower().startswith("x-amz-meta-")
                }
                client.put_object(
                    bucket,
                    target_object,
                    response,
                    source_info.size,
                    content_type=source_info.content_type,
                    metadata=metadata or None,
                )
            finally:
                response.close()
                response.release_conn()
            return True
    except S3Error as e:
        Log.error(f"S3存储复制对象失败: {e}")
        return False
    except Exception as e:
        Log.error(f"S3存储复制对象异常: {e}")
        return False


def _purge_local_copy(object_name: str) -> bool:
    """删除对象在本地降级目录中的副本并注销登记行。

    S3 模式的删除/覆盖成功后必须调用：否则降级期写入本地的旧副本会
    一直躺在 ``S3_LOCAL_ROOT`` 里，下一轮回迁把它**重新上传回 S3**，
    让已删除／已被新内容覆盖的对象"复活"。

    Returns:
        bool: True 表示清理完成（含"本来就没有副本"）；False 表示有副本
        但没删掉——此时对象会在读取时重新可见，调用方必须把失败传出去。

    Args:
        object_name: 对象键。
    """
    try:
        # delete() 在历史副本删不掉时抛 LocalStorageError；返回 False 只
        # 表示"根本没有这个对象"，属于清理完成。
        _local().delete(get_s3_bucket(), object_name)
    except _local().LocalStorageError as exc:
        Log.error(f"本地降级副本未能删除，对象可能重新可见: {object_name}: {exc}")
        return False
    except Exception as exc:
        Log.error(f"清理本地降级副本失败: {object_name}: {exc}")
        return False
    _unregister_fallback_object(object_name)
    return True


def delete_file_from_s3(object_name: str) -> bool:
    """从 S3 存储删除文件（同时清掉本地降级副本与登记行）。

    本地副本没删干净时**必须返回 False**：读路径在当前根找不到时会回退到
    历史根，残留副本会让"已删除"的对象重新可读。此前 ``_purge_local_copy``
    的失败被忽略、函数照样返回 True（Codex 第 34 轮 33-04 的业务链复现）。

    Args:
        object_name: 对象键。

    Returns:
        bool: 全部删除成功为 True；有残留为 False。
    """
    try:
        bucket = get_s3_bucket()
        with _local().object_lock(bucket, object_name):
            configured = _s3_mode().configured
            if configured:
                get_s3_client().remove_object(bucket, object_name)
            purged = _purge_local_copy(object_name)
            if not purged:
                Log.warning(f"本地降级副本未完全删除，对象可能重新可见: {object_name}")
                return False
            return True
    except Exception as e:
        _mark_read_failure(e)
        Log.error(f"S3存储删除文件异常: {e}")
        return False


def delete_s3_objects_by_prefix(prefix: str) -> bool:
    """删除指定前缀下的所有 S3 存储对象（同时清掉本地降级副本与登记行）。

    Args:
        prefix: 对象键前缀。**空/纯空白前缀会被拒绝**：那会落到桶根目录，
        删掉整桶对象与全部登记行（``ContainerImage.object_prefix`` 这类
        字段历史上可能为空串，直接透传即触发）。

    Returns:
        bool: 全部删除成功为 True；前缀非法或失败为 False。
    """
    if not str(prefix or '').strip():
        Log.error("拒绝按空前缀删除 S3 对象（会删除整桶）")
        return False
    try:
        bucket = get_s3_bucket()
        keys = {
            path.relative_to(_local().local_root() / bucket).as_posix()
            for path in _local().iter_prefix_files(bucket, prefix)
        }
        # **历史根里的对象也要枚举**：读路径会在当前根找不到时回退到历史根，
        # 只枚举当前根会漏掉"历史根独有的同前缀对象"——它们读得到却删不掉，
        # 过期清理永远收不了尾（Codex 第 34 轮 33-06 的业务链复现）。
        for candidate_root in _local().historical_read_roots():
            candidate_bucket = candidate_root / bucket
            if not candidate_bucket.is_dir():
                continue
            for path in candidate_bucket.rglob("*"):
                try:
                    if path.is_symlink() or not path.is_file():
                        continue
                    relative = path.relative_to(candidate_bucket).as_posix()
                except (OSError, ValueError):
                    continue
                # 临时上传文件不是对象，与当前根枚举用同一套过滤。
                if _local().is_temporary_object_key(relative):
                    continue
                if relative.startswith(prefix):
                    keys.add(relative)
        if _s3_mode().configured:
            from src.apps.s3_storage.models import S3FallbackObject

            registered = S3FallbackObject.objects.filter(
                bucket=bucket, object_key__startswith=prefix,
            ).values_list('object_key', flat=True)
            keys.update(key for key in registered if key.startswith(prefix))
            client = get_s3_client()
            for obj in client.list_objects(bucket, prefix=prefix, recursive=True):
                with _local().object_lock(bucket, obj.object_name):
                    client.remove_object(bucket, obj.object_name)
                    _purge_local_copy(obj.object_name)
                keys.discard(obj.object_name)
        # **单个键失败不得中断整批**：前缀删除是批量清理，一个删不掉不该让
        # 后面的全部漏删。收集失败，最后统一返回。
        failed: list[str] = []
        for key in keys:
            if not delete_file_from_s3(key):
                failed.append(key)
        if failed:
            Log.error(
                f"按前缀删除部分失败 prefix={prefix!r} 共 {len(failed)} 个: "
                f"{', '.join(failed[:4])}"
            )
            return False
        return True
    except Exception as e:
        _mark_read_failure(e)
        Log.error(f"S3存储按前缀删除对象异常: {e}")
        return False


def namespace_usage_bytes(prefix: str) -> int:
    from src.apps.s3_storage.models import S3FallbackObject

    bucket = get_s3_bucket()
    local = _local().iter_object_sizes(bucket, prefix)
    if not _s3_mode().configured:
        return sum(size for _, size in local)
    pending = dict(local)
    for keys in _iter_batched(list(pending), 256):
        migrated = S3FallbackObject.objects.filter(
            bucket=bucket, status=S3FallbackObject.STATUS_MIGRATED, object_key__in=keys,
        ).values_list("object_key", flat=True)
        for key in migrated:
            pending.pop(key)
    total = sum(pending.values())
    for obj in get_s3_client().list_objects(bucket, prefix=prefix, recursive=True):
        if obj.object_name not in pending:
            if type(obj.size) is not int or obj.size < 0:
                raise ValueError("对象大小无效")
            total += obj.size
    return total


def strict_remote_objects_page(client, bucket: str, prefix: str, *, start_after: str, max_objects: int) -> list[dict]:
    """Read one bounded, ordered S3 page (MinIO follows provider continuation pages)."""
    if type(max_objects) is not int or not 1 <= max_objects <= 1001:
        raise ValueError("对象分页大小无效")
    rows = []
    previous = start_after
    options = {"prefix": prefix, "recursive": True}
    if start_after:
        options["start_after"] = start_after
    for item in client.list_objects(bucket, **options):
        name = item.object_name
        # Reject an inconsistent provider page rather than skipping duplicates or
        # continuing with a cursor which may omit an object.
        if not isinstance(name, str) or not name.startswith(prefix) or name <= previous:
            raise S3StorageUnavailable("对象列表顺序或前缀无效")
        if type(item.size) is not int or item.size < 0:
            raise S3StorageUnavailable("对象列表大小无效")
        rows.append({
            "name": name, "is_dir": name.endswith("/"), "size": item.size,
            "last_modified": item.last_modified,
        })
        previous = name
        if len(rows) == max_objects:
            break
    return rows


def list_s3_objects_page(prefix: str, *, start_after: str = "", max_objects: int) -> list[dict]:
    """Return an authoritative recursive keyset page across S3 and local fallback.

    Unlike the browsing list, configured S3 failures are not empty lists or
    local-only results. Bound stale-local scans separately from the page size.
    """
    from src.apps.s3_storage.models import S3FallbackObject

    if type(max_objects) is not int or not 1 <= max_objects <= 1001:
        raise ValueError("对象分页大小无效")
    if not isinstance(start_after, str) or (start_after and not start_after.startswith(prefix)):
        raise ValueError("对象分页游标无效")
    mode = _s3_mode()
    bucket = get_s3_bucket()
    if not mode.configured:
        return _local().list_objects_page(
            bucket, prefix, start_after=start_after, max_objects=max_objects,
        )
    # The two sides are both sorted. To produce the first n keys of their
    # union it is enough to obtain the first n valid keys from each side.
    remote = strict_remote_objects_page(
        get_s3_client(), bucket, prefix, start_after=start_after, max_objects=max_objects,
    )
    local = []
    cursor = start_after
    scanned = 0
    # Prevent a stale migration catalogue from turning one page into an
    # unbounded scan. An incomplete scan is an error, not an empty page.
    scan_limit = max(2048, max_objects * 8)
    while len(local) < max_objects:
        batch_size = min(256, scan_limit - scanned)
        if batch_size <= 0:
            raise S3StorageUnavailable("本地待回迁对象扫描超过单页限制")
        batch = _local().list_objects_page(
            bucket, prefix, start_after=cursor, max_objects=batch_size,
        )
        if not batch:
            break
        scanned += len(batch)
        names = [row["name"] for row in batch]
        if any(not name.startswith(prefix) for name in names) or names != sorted(set(names)) or names[0] <= cursor:
            raise S3StorageUnavailable("本地对象列表顺序或前缀无效")
        migrated = set(S3FallbackObject.objects.filter(
            bucket=bucket, status=S3FallbackObject.STATUS_MIGRATED, object_key__in=names,
        ).values_list("object_key", flat=True))
        local.extend(row for row in batch if row["name"] not in migrated)
        cursor = names[-1]
        if len(batch) < batch_size:
            break
    entries = {row["name"]: row for row in remote}
    entries.update((row["name"], row) for row in local[:max_objects])
    return [entries[name] for name in sorted(entries)[:max_objects]]


def list_s3_objects(prefix: str, *, recursive: bool = False, max_objects: int = 1000) -> list[dict] | None:
    """
    列出指定前缀下的对象。

    `recursive=False` 时等价于 S3 的 `delimiter='/'` 列目录语义：返回当前
    层的对象与一级子目录（子目录以 `is_dir=True` 的条目出现，目录名的目录
    即前缀，不存在独立的目录对象）。`recursive=True` 时展开全部后代对象。

    Returns:
        list[dict] | None：每项含 `name`（完整对象名）、`is_dir`、`size`、`last_modified`；
        对象存储不可用时返回 None（与"目录为空"区分）。
    """
    mode = _s3_mode()
    limit = max(1, int(max_objects))
    try:
        local = _local().list_objects(get_s3_bucket(), prefix, recursive=recursive, max_objects=limit)
    except (OSError, _local().LocalStorageError) as exc:
        Log.error(f"本地存储列对象失败: {exc}")
        local = None
    if not mode.configured:
        return local
    try:
        client = get_s3_client()
        bucket = get_s3_bucket()
        entries: dict[str, dict] = {}
        for obj in client.list_objects(bucket, prefix=prefix, recursive=recursive):
            if len(entries) >= limit:
                break
            name = str(obj.object_name or "")
            entries[name] = {
                "name": name,
                # recursive=False 时 S3 把"子目录前缀"也作为一种条目下发，
                # 其名字以 `/` 结尾；零字节目录占位对象同样以 `/` 结尾。
                "is_dir": name.endswith("/"),
                "size": int(obj.size or 0),
                "last_modified": obj.last_modified,
            }
        from src.apps.s3_storage.models import S3FallbackObject

        stale_keys: set[str] = set()
        try:
            for batch in _iter_batched((item['name'] for item in local or () if not item['is_dir']), 256):
                stale_keys.update(S3FallbackObject.objects.filter(
                    bucket=bucket, status=S3FallbackObject.STATUS_MIGRATED, object_key__in=batch,
                ).values_list('object_key', flat=True))
        except Exception as exc:
            Log.warning(f"S3 本地副本批量查询状态失败: {exc}")
        entries.update((item['name'], item) for item in local or () if item['name'] not in stale_keys)
        return [entries[name] for name in sorted(entries)[:limit]]
    except Exception as e:
        _mark_read_failure(e)
        if _is_s3_connection_failure(e):
            return local or None
        Log.error(f"S3存储列对象异常: {e}")
        return local or None
