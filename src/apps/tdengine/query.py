import asyncio
import hashlib
import math
import re
import time
import threading
from datetime import datetime, timezone as datetime_timezone
from typing import Mapping

from src.apps.tdengine.client import TDengineHistoryBusyError, TDengineHistoryTimeoutError, tdengine_client
from src.apps.tdengine import degradation, fallback
from src.apps.tdengine.exceptions import TDengineConnectionError, TDengineQueryError
from src.apps.tdengine.schema import (
    accelerator_subtable_name,
    ensure_node_subtables,
    ensure_cpu_core_subtable,
    ensure_network_subtable,
    ensure_accelerator_subtable,
    ensure_plugin_metric_subtable,
    network_subtable_name,
    plugin_metric_subtable_name,
)
from src.util.cache_keys import (
    TD_SUBTABLE_NODE_USAGE, TD_SUBTABLE_NODE_CPU_CORE, TD_SUBTABLE_NODE_DISK_HEALTH,
)
from src.util.logger import Log
from src.util.datetime_utils import datetime_to_unix_milliseconds, parse_datetime_as_aware

_HISTORY_UNAVAILABLE_LOG_LOCK = threading.Lock()
_HISTORY_UNAVAILABLE_LAST_LOG = 0.0


_UUID_RE = re.compile(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$', re.IGNORECASE)
_PORT_NAME_RE = re.compile(r'^[A-Za-z0-9_.\-]{1,40}$')
_PLUGIN_METRIC_TEXT_RE = re.compile(r'^[^\x00\r\n]{1,160}$')
_PLUGIN_IDENTIFIER_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$')


def _validate_node_uuid(node_uuid: str) -> str:
    """校验并返回安全的 node_uuid，防止 SQL 注入。

    Args:
        node_uuid: 待校验的节点 UUID。

    Returns:
        去除首尾空白后的合法 UUID 字符串。

    Raises:
        ValueError: UUID 格式非法。
    """
    uuid_str = str(node_uuid or '').strip()
    if not _UUID_RE.match(uuid_str):
        raise ValueError(f"无效的 node_uuid 格式: {uuid_str}")
    return uuid_str


def _validate_port_name(port_name: str) -> str:
    """校验网卡名，仅允许字母数字下划线点连字符。

    Args:
        port_name: 待校验的网卡名。

    Returns:
        去除首尾空白后的合法网卡名。

    Raises:
        ValueError: 网卡名包含非法字符或长度越界。
    """
    name = str(port_name or '').strip()
    if not _PORT_NAME_RE.match(name):
        raise ValueError(f"无效的网卡名: {name}")
    return name


def _validate_plugin_metric_text(value: str, field_name: str, max_length: int) -> str:
    """校验通用插件指标文本字段，拒绝控制字符和超长值。

    Args:
        value: 待校验的文本值。
        field_name: 字段名，用于错误提示。
        max_length: 允许的最大字符长度。

    Returns:
        去除首尾空白后的合法文本。

    Raises:
        ValueError: 文本为空、超长或含控制字符。
    """
    normalized = str(value or '').strip()
    if len(normalized) > max_length or not _PLUGIN_METRIC_TEXT_RE.fullmatch(normalized):
        raise ValueError(f'{field_name} 格式非法')
    return normalized


def _validate_plugin_identifier(value: str, field_name: str, max_length: int) -> str:
    """校验插件归属、流和实体等有限标识符，防止标签注入。

    Args:
        value: 待校验的标识符。
        field_name: 字段名，用于错误提示。
        max_length: 允许的最大字符长度。

    Returns:
        去除首尾空白后的合法标识符。

    Raises:
        ValueError: 标识符格式非法或超长。
    """
    normalized = str(value or '').strip()
    if len(normalized) > max_length or not _PLUGIN_IDENTIFIER_RE.fullmatch(normalized):
        raise ValueError(f'{field_name} 格式非法')
    return normalized


def _escape_tdengine_string(value: str) -> str:
    """转义 TDengine TAG 字符串中的单引号（使用 SQL 标准双引号转义）。

    Args:
        value: 待转义的字符串。

    Returns:
        单引号双写转义后的安全字符串。
    """
    return str(value).replace("'", "''")


def _timestamp_ms_or_now(timestamp: datetime | None) -> int:
    """把调用方时间归一为 Unix 毫秒；缺省取当前时间。

    必须返回**具体毫秒值**而不是 ``'NOW'`` 字面量：TDengine 侧若用 ``NOW``、
    降级表侧用 ``now()`` 的实际毫秒，两者会相差数毫秒；一旦发生"部分族
    写入成功、后续失败 → 整批补写降级表"，回迁时就会按**不同 ts** 再插一条，
    造成重复数据（真容器实测 1 条变 2 条）。两条路径共用同一个 ts 才能让
    回迁天然幂等。

    Args:
        timestamp: 调用方给定的采样时间；``None`` 表示取当前时间。

    Returns:
        int: Unix 毫秒时间戳。
    """
    if timestamp is None:
        return int(datetime.now(datetime_timezone.utc).timestamp() * 1000)
    return datetime_to_unix_milliseconds(timestamp)


def _resolve_write_timestamp(timestamp: datetime | None) -> datetime:
    """把写入时间戳统一解析为具体 datetime（缺省取当前时刻）。

    写入方法必须在自己入口处调用一次，并让 TDengine 路径与降级表路径共用
    同一个返回值。若两条路径各自取"现在"，一旦发生"TDengine 部分写入后
    失败 → 整批补写降级表"，回迁时会按相差数毫秒的不同 ts 再插一条，造成
    重复数据（真容器实测 1 条变 2 条）。

    Args:
        timestamp: 调用方给定时间；``None`` 取当前 UTC 时刻。

    Returns:
        datetime: 带时区的具体时刻。
    """
    if timestamp is not None:
        return timestamp
    return datetime.fromtimestamp(
        _timestamp_ms_or_now(None) / 1000, tz=datetime_timezone.utc,
    )


def _api_call_count_path(path: str) -> str:
    """规范化 API 指标标签；该值来自请求路径，不参与任何业务授权。

    Args:
        path: 原始请求路径。

    Returns:
        截断至 256 字符的路径标签，为空时回退为 ``"all"``。
    """
    value = str(path or "all")[:256]
    return value or "all"


def api_call_count_subtable_name(path: str) -> str:
    """为 API 路径生成确定、SQL 安全且长度有界的 TDengine 子表名。

    Args:
        path: 原始请求路径。

    Returns:
        带 SHA-256 短摘要的子表名。
    """
    normalized = _api_call_count_path(path)
    digest = hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:24]
    return f"d_api_call_count_{digest}"


async def _write_with_fallback(
    tdengine_write,
    fallback_write,
    *,
    reason: str = "写入失败",
) -> bool:
    """TDengine 写入的降级包装。

    核心原则：未配置 TDengine 时使用主库；已配置时历史节点采样可丢弃，
    真实插件指标仍保留原降级策略。是否把 TDengine 判为"整体不可用"（置全局降级键，让后续写入
    全部改道主库）则要区分失败性质：

    - 连接/超时类失败（不可达、DNS、SSL、HTTP code=11）→ 补写 + 置全局
      降级。这是"服务挂了"，后续不该再逐条打过去。
    - 非连接类失败（DDL 权限、库被重建、`Table does not exist`、超表状态
      异常等）→ **仍然补写降级表**（否则数据两端都没有），但**不**置全局
      降级：TDengine 本身是活的，只是这次写入的 schema/权限有问题，不应
      让全系统写入改道 5 分钟。
    - ``ValueError``（非法 UUID/网卡名/指标文本）是调用方契约错误，上抛，
      不进降级表——补写了也是错数据。

    Args:
        tdengine_write: 无参协程，正常返回 bool。
        fallback_write: 无参同步可调用，写主库降级表。
        reason: 降级原因描述。

    Returns:
        bool: 任一写入路径成功即为 True。

    Raises:
        ValueError: 调用方参数非法。
    """
    try:
        result = await tdengine_write()
    except ValueError:
        raise
    except Exception as exc:
        is_conn = _is_connection_failure(exc)
        if is_conn:
            degradation.mark_degraded(f"{reason}: {exc}")
        else:
            # 不置全局降级，但必须补写——见 docstring 的核心原则。
            Log.warning(f"{reason}（非连接类错误，仅补写降级表不置降级）: {exc}")
        try:
            return bool(await fallback_write())
        except Exception as fallback_exc:
            Log.error(f"TDengine 降级写入主库失败: {fallback_exc}")
            return False
    if result is False:
        # 软失败：ainsert 只在纯 SQL 错误时返回 False（连接类已上抛）。数据
        # 尚未写入 TDengine，必须同样补写降级表，否则这条数据直接消失。
        Log.warning(f"{reason}（TDengine 返回软失败，补写降级表）")
        try:
            return bool(await fallback_write())
        except Exception as fallback_exc:
            Log.error(f"TDengine 软失败后补写降级表失败: {fallback_exc}")
            return False
    return bool(result)


async def _write_to_tdengine_only(tdengine_write):
    """回放专用写入包装：只走 TDengine，失败抛错由调用方中止本轮。

    回迁（recovery）在 TDengine 恢复后把主库降级表按原时间戳重放。若此处
    仍按运行期模式分流，降级态下"回放"会写回主库降级表，随后按
    ``written == read`` 删除原行——数据既不在 TDengine 也不在主库。
    因此回放路径必须绕过 ``degradation.current_mode()`` 分流。

    Args:
        tdengine_write: 无参异步写入协程。

    Returns:
        写入成功时返回 True，否则返回 False。
    """
    return bool(await tdengine_write())


def _is_connection_failure(exc: BaseException) -> bool:
    """判断异常是否代表「TDengine 不可达」（而非 SQL/数据错误）。

    只有连接类失败才应该触发全局降级：把 SQL 错误（例如查一个从未上报
    过数据的新节点时子表不存在）也当成"服务不可用"，会让健康实例被误判
    降级 5 分钟，并把后续写入全部改道主库。

    Args:
        exc: 捕获到的异常。

    Returns:
        bool: 连接失败/超时为 True；SQL 或参数错误为 False。
    """
    from asyncio import TimeoutError as AsyncioTimeoutError

    if isinstance(exc, (TDengineConnectionError, AsyncioTimeoutError, TimeoutError)):
        return True
    # aiohttp 未包装的底层传输错误（connector/OS 级）。
    return isinstance(exc, (ConnectionError, OSError)) and not isinstance(
        exc, TDengineQueryError,
    )


async def _read_with_fallback(
    tdengine_read,
    fallback_read,
    *,
    reason: str,
    series_fields: tuple[str, ...] | None = (),
    fallback_exists=None,
) -> list[dict]:
    """读取 TDengine；仅当降级或主库存在未回迁行时才读取并合并主库数据。

    Args:
        tdengine_read: 无参异步读取协程，返回行列表。
        fallback_read: 无参同步读取可调用对象，返回降级表行列表。
        reason: 失败日志与降级原因描述。
        series_fields: 合并去重时与 ``ts`` 组成键的序列字段；为 None 时直接拼接。
        fallback_exists: 可选轻量存在性探针，避免无未回迁行时全表扫描降级表。

    Returns:
        合并并按 ``ts`` 升序排列的行字典列表；两条路径均失败时返回空列表。

    Raises:
        ValueError: 调用方参数校验错误。
    """
    from asgiref.sync import sync_to_async

    try:
        remote_rows = await tdengine_read()
    except ValueError:
        raise
    except (TDengineHistoryBusyError, TDengineHistoryTimeoutError) as exc:
        # Historical admission is intentionally best-effort. Redirecting
        # rejected queries to the business database defeats isolation.
        global _HISTORY_UNAVAILABLE_LAST_LOG
        log_unavailable = False
        with _HISTORY_UNAVAILABLE_LOG_LOCK:
            now = time.monotonic()
            if now - _HISTORY_UNAVAILABLE_LAST_LOG >= 60:
                _HISTORY_UNAVAILABLE_LAST_LOG = now
                log_unavailable = True
        if log_unavailable:
            Log.warning(f"TDengine 历史查询暂不可用: {exc}")
        return []
    except Exception as exc:
        if _is_connection_failure(exc):
            degradation.mark_degraded(f"{reason}: {exc}")
        else:
            Log.warning(f"{reason}: {exc}")
        try:
            return await sync_to_async(fallback_read)()
        except Exception as fallback_exc:
            Log.error(f"TDengine 降级读取主库失败: {fallback_exc}")
            return []

    local_rows: list[dict] = []
    is_degraded = degradation.current_mode().degraded
    if fallback_exists is not None or is_degraded:
        has_local = True
        if fallback_exists is not None and not is_degraded:
            try:
                has_local = bool(await sync_to_async(fallback_exists)())
            except Exception:
                has_local = False
        if has_local:
            try:
                local_rows = await sync_to_async(fallback_read)()
            except Exception as exc:
                Log.error(f"TDengine 降级读取主库失败: {exc}")
                local_rows = []

    if series_fields is None:
        return [*remote_rows, *local_rows]

    has_storage_table = bool(remote_rows and 'storage_table' in remote_rows[0])
    if not local_rows and not has_storage_table:
        if not remote_rows:
            return []
        normalized_rows: list[dict] = []
        for row in remote_rows:
            raw_ts = row.get('ts')
            ts = raw_ts if (isinstance(raw_ts, int) and not isinstance(raw_ts, bool)) else (
                _parse_to_ms(raw_ts) if raw_ts is not None else 0
            )
            if ts is raw_ts:
                normalized_rows.append(row)
            else:
                normalized_rows.append({**row, 'ts': ts})
        return normalized_rows

    merged: dict[tuple[object, ...], dict] = {}
    if has_storage_table:
        remote_rows.sort(key=lambda row: len(row.pop('storage_table', '') or ''))
    for row in (*remote_rows, *local_rows):
        raw_ts = row.get('ts')
        ts = raw_ts if (isinstance(raw_ts, int) and not isinstance(raw_ts, bool)) else (
            _parse_to_ms(raw_ts) if raw_ts is not None else 0
        )
        merged[(ts, *(row.get(field) for field in series_fields))] = {**row, 'ts': ts}
    return sorted(merged.values(), key=lambda row: row['ts'])


async def _write_single_with_fallback(tdengine_write, fallback_write, *, reason: str) -> bool:
    """单条写入的降级包装（``_write_with_fallback`` 的布尔变体）。

    与 ``_write_with_fallback`` 的差别只在于调用方已经做过 ``use_fallback``
    状态分流。失败语义与它一致：**任何失败都补写降级表**（不丢数据），
    只有连接类失败才置全局降级。

    Args:
        tdengine_write: 无参协程，正常返回 bool。
        fallback_write: 无参同步可调用，写主库降级表。
        reason: 降级原因描述。

    Returns:
        bool: 任一写入路径成功即为 True。

    Raises:
        ValueError: 调用方参数非法。
    """
    from asgiref.sync import sync_to_async

    try:
        result = await tdengine_write()
    except ValueError:
        raise
    except Exception as exc:
        if _is_connection_failure(exc):
            degradation.mark_degraded(f"{reason}: {exc}")
        else:
            Log.warning(f"{reason}（非连接类错误，仅补写降级表不置降级）: {exc}")
        try:
            outcome = await sync_to_async(fallback_write)()
            return outcome is not False
        except Exception as fallback_exc:
            Log.error(f"TDengine 降级写入主库失败: {fallback_exc}")
            return False
    if result is False:
        # 软失败：数据未写入 TDengine，必须补写降级表。
        Log.warning(f"{reason}（TDengine 返回软失败，补写降级表）")
        try:
            outcome = await sync_to_async(fallback_write)()
            return outcome is not False
        except Exception as fallback_exc:
            Log.error(f"TDengine 软失败后补写降级表失败: {fallback_exc}")
            return False
    return bool(result)


def _fallback_last_rows(node_uuid: str) -> list[dict]:
    """把降级表"最近一行"包装成行列表，供 ``_read_with_fallback`` 复用。

    Args:
        node_uuid: 节点 UUID。

    Returns:
        list[dict]: 0 或 1 行。
    """
    row = fallback.get_last_node_usage(node_uuid)
    return [row] if row else []


def _fallback_latest_map_rows(node_uuids: list[str]) -> list[dict]:
    """把降级表"多节点最新行字典"摊成行列表（每行自带 node_uuid）。

    Args:
        node_uuids: 节点 UUID 列表。

    Returns:
        list[dict]: 每个有数据的节点一行。
    """
    return list(fallback.get_latest_usage_for_nodes(node_uuids).values())


def _fallback_has_usage_rows(node_uuid: str) -> list[dict]:
    """把降级表存在性判断包装成 ``[{'count': 0|1}]`` 行形状。

    Args:
        node_uuid: 节点 UUID。

    Returns:
        list[dict]: 恒为一行，``count`` 表示是否存在数据。
    """
    return [{"count": 1 if fallback.has_node_usage_data(node_uuid) else 0}]


class TDengineQuery:
    """TDengine 遥测写入与查询门面，透明处理降级分流与读自愈合并。"""

    @staticmethod
    def check_connection() -> bool:
        """检查 TDengine 连接是否正常（探针）。

        Returns:
            bool: 连通且响应有效为 True。

        Raises:
            TDengineConnectionError: 连接失败或请求超时。
            TDengineQueryError: SQL 执行失败。

        注意：本方法**不吞异常**——调用方（设置页环境检查）依赖异常判定
        ``status=fail``，把异常吞成 False 会造成"TDengine 已挂却显示连接
        正常"的假阳性。
        """
        return tdengine_client.insert("SELECT server_version()") is not False

    @staticmethod
    def write_api_call_count(path: str, count: int, current_minute: int) -> bool:
        """写入指定分钟窗口的 API 调用计数。

        Args:
            path: 请求路径标签。
            count: 该分钟内累计调用次数。
            current_minute: Unix 时间戳分钟序号。

        Returns:
            写入成功返回 True，客户端未就绪或异常返回 False。
        """
        normalized_path = _api_call_count_path(path)
        path_value = _escape_tdengine_string(normalized_path)
        subtable = api_call_count_subtable_name(normalized_path)
        ts = int(current_minute) * 60 * 1000
        sql = (
            f"INSERT INTO {subtable} USING st_api_call_count TAGS ('{path_value}') VALUES "
            f"({ts}, {int(count)})"
        )
        try:
            return bool(tdengine_client.insert(sql))
        except AttributeError:
            Log.debug("TDengine 客户端未初始化，跳过 API 调用计数写入")
            return False
        except Exception as e:
            Log.warning(f"TDengine API 调用计数写入失败: {e}")
            return False

    @staticmethod
    async def write_node_usage(
        node_uuid: str,
        cpu_usage: int,
        memory_used: int,
        swap_used: int,
        disk_io_read: int,
        disk_io_write: int,
        loadavg_1m: float,
        loadavg_5m: float,
        loadavg_15m: float,
        timestamp: datetime | None = None,
        *,
        allow_fallback: bool = True,
    ) -> bool:
        """写入单条节点使用率。

        Args:
            node_uuid: 节点 UUID。
            cpu_usage: CPU 总体使用率。
            memory_used: 已用内存字节数。
            swap_used: 已用 Swap 字节数。
            disk_io_read: 磁盘读取字节数。
            disk_io_write: 磁盘写入字节数。
            loadavg_1m: 1 分钟系统负载。
            loadavg_5m: 5 分钟系统负载。
            loadavg_15m: 15 分钟系统负载。
            timestamp: 可选采样时间；缺省取当前 UTC 时刻。
            allow_fallback: 是否允许 TDengine 不可用时降级写主库。回迁
                重放（``recovery``）传 ``False``：此时必须真正写入
                TDengine，否则"回放写回降级表 + 删原行"会丢数据。

        Returns:
            任一目标路径写入成功返回 True，否则返回 False。
        """
        node_uuid = _validate_node_uuid(node_uuid)
        timestamp = _resolve_write_timestamp(timestamp)
        if allow_fallback and degradation.current_mode().use_fallback:
            from asgiref.sync import sync_to_async

            return await sync_to_async(fallback.write_node_usage_batch)(
                node_uuid=node_uuid,
                cpu_usage=cpu_usage,
                memory_used=memory_used,
                swap_used=swap_used,
                disk_io_read=disk_io_read,
                disk_io_write=disk_io_write,
                loadavg_1m=loadavg_1m,
                loadavg_5m=loadavg_5m,
                loadavg_15m=loadavg_15m,
                cpu_cores=None,
                network_io=None,
                accelerators=None,
                timestamp=timestamp,
            )
        uuid_safe = str(node_uuid).replace('-', '_')
        subtable = f"{TD_SUBTABLE_NODE_USAGE}_{uuid_safe}"
        ts = _timestamp_ms_or_now(timestamp)
        sql = (
            f"INSERT INTO {subtable} VALUES "
            f"({ts}, {cpu_usage}, {memory_used}, {swap_used}, "
            f"{disk_io_read}, {disk_io_write}, "
            f"{loadavg_1m}, {loadavg_5m}, {loadavg_15m})"
        )

        async def _write() -> bool:
            """建好节点子表后向 TDengine 写入单条使用率记录。

            Returns:
                TDengine 写入是否成功。
            """
            # 子表 DDL 必须放在降级包装内：冷启动/容器重启后子表缓存为空，
            # 第一条写入必经 DDL；TDengine 不可达时 DDL 先失败，若放在包装
            # 外会直接抛 TDengineSchemaError，永远走不到降级补写。
            await ensure_node_subtables(node_uuid)
            return await tdengine_client.ainsert(sql)

        def _fallback() -> bool:
            """将当前节点使用率补写到主库降级表。"""
            return fallback.write_node_usage_batch(
                node_uuid=node_uuid,
                cpu_usage=cpu_usage,
                memory_used=memory_used,
                swap_used=swap_used,
                disk_io_read=disk_io_read,
                disk_io_write=disk_io_write,
                loadavg_1m=loadavg_1m,
                loadavg_5m=loadavg_5m,
                loadavg_15m=loadavg_15m,
                cpu_cores=None,
                network_io=None,
                accelerators=None,
                timestamp=timestamp,
            )

        if not allow_fallback:
            return await _write()
        return await _write_single_with_fallback(
            _write, _fallback, reason="节点使用率写入失败",
        )

    @staticmethod
    async def write_cpu_core_usage(
        node_uuid: str,
        core_index: int,
        usage: float,
        timestamp: datetime | None = None,
        *,
        allow_fallback: bool = True,
    ) -> bool:
        """写入单条每核 CPU 使用率（``allow_fallback`` 语义同 ``write_node_usage``）。

        Args:
            node_uuid: 节点 UUID。
            core_index: CPU 核心序号。
            usage: 核心使用率百分比。
            timestamp: 可选采样时间；缺省取当前 UTC 时刻。
            allow_fallback: 是否允许 TDengine 不可用时降级写主库。

        Returns:
            任一目标路径写入成功返回 True，否则返回 False。
        """
        node_uuid = _validate_node_uuid(node_uuid)
        timestamp = _resolve_write_timestamp(timestamp)
        if allow_fallback and degradation.current_mode().use_fallback:
            from asgiref.sync import sync_to_async

            return await sync_to_async(fallback.write_node_usage_batch)(
                node_uuid=node_uuid,
                cpu_usage=0,
                memory_used=0,
                swap_used=0,
                disk_io_read=0,
                disk_io_write=0,
                loadavg_1m=0.0,
                loadavg_5m=0.0,
                loadavg_15m=0.0,
                cpu_cores=[{"core_index": int(core_index), "usage": float(usage)}],
                network_io=None,
                accelerators=None,
                timestamp=timestamp,
                write_usage_row=False,
            )
        uuid_safe = str(node_uuid).replace('-', '_')
        subtable = f"{TD_SUBTABLE_NODE_CPU_CORE}_{uuid_safe}_{core_index}"
        ts = _timestamp_ms_or_now(timestamp)
        sql = f"INSERT INTO {subtable} VALUES ({ts}, {usage})"

        async def _write() -> bool:
            """建好 CPU 核心子表后向 TDengine 写入单条记录。

            Returns:
                TDengine 写入是否成功。
            """
            # DDL 在降级包装内：不可达时 ensure 先失败也要能降级（见 write_node_usage 注释）。
            await ensure_cpu_core_subtable(node_uuid, core_index)
            return await tdengine_client.ainsert(sql)

        def _fallback() -> bool:
            """将当前 CPU 核心采样补写到主库降级表。"""
            return fallback.write_node_usage_batch(
                node_uuid=node_uuid,
                cpu_usage=0,
                memory_used=0,
                swap_used=0,
                disk_io_read=0,
                disk_io_write=0,
                loadavg_1m=0.0,
                loadavg_5m=0.0,
                loadavg_15m=0.0,
                cpu_cores=[{"core_index": int(core_index), "usage": float(usage)}],
                network_io=None,
                accelerators=None,
                timestamp=timestamp,
                # 只写 cpu_core 族：造零值 usage 主行会在回迁后覆盖真实数据。
                write_usage_row=False,
            )

        if not allow_fallback:
            return await _write()
        return await _write_single_with_fallback(
            _write, _fallback, reason="每核 CPU 使用率写入失败",
        )

    @staticmethod
    async def write_network_usage(
        node_uuid: str,
        port_name: str,
        bytes_sent: int,
        bytes_recv: int,
        timestamp: datetime | None = None,
        *,
        allow_fallback: bool = True,
    ) -> bool:
        """写入单条网卡收发字节（``allow_fallback`` 语义同 ``write_node_usage``）。

        Args:
            node_uuid: 节点 UUID。
            port_name: 网卡名称。
            bytes_sent: 发送字节数。
            bytes_recv: 接收字节数。
            timestamp: 可选采样时间；缺省取当前 UTC 时刻。
            allow_fallback: 是否允许 TDengine 不可用时降级写主库。

        Returns:
            任一目标路径写入成功返回 True，否则返回 False。
        """
        node_uuid = _validate_node_uuid(node_uuid)
        port_name = _validate_port_name(port_name)
        if allow_fallback and degradation.current_mode().use_fallback:
            from asgiref.sync import sync_to_async

            return await sync_to_async(fallback.write_node_usage_batch)(
                node_uuid=node_uuid,
                cpu_usage=0,
                memory_used=0,
                swap_used=0,
                disk_io_read=0,
                disk_io_write=0,
                loadavg_1m=0.0,
                loadavg_5m=0.0,
                loadavg_15m=0.0,
                cpu_cores=None,
                network_io={port_name: {"bytes_sent": int(bytes_sent), "bytes_recv": int(bytes_recv)}},
                accelerators=None,
                timestamp=timestamp,
                # 只写 network 族：造零值 usage 主行会在回迁后覆盖真实数据。
                write_usage_row=False,
            )
        subtable = network_subtable_name(node_uuid, port_name)
        ts = _timestamp_ms_or_now(timestamp)
        sql = f"INSERT INTO {subtable} VALUES ({ts}, {bytes_sent}, {bytes_recv})"

        async def _write() -> bool:
            """建好网卡子表后向 TDengine 写入单条流量记录。

            Returns:
                TDengine 写入是否成功。
            """
            # DDL 在降级包装内：不可达时 ensure 先失败也要能降级。
            await ensure_network_subtable(node_uuid, port_name)
            return await tdengine_client.ainsert(sql)

        def _fallback() -> bool:
            """将当前网卡流量采样补写到主库降级表。"""
            return fallback.write_node_usage_batch(
                node_uuid=node_uuid,
                cpu_usage=0,
                memory_used=0,
                swap_used=0,
                disk_io_read=0,
                disk_io_write=0,
                loadavg_1m=0.0,
                loadavg_5m=0.0,
                loadavg_15m=0.0,
                cpu_cores=None,
                network_io={port_name: {"bytes_sent": bytes_sent, "bytes_recv": bytes_recv}},
                accelerators=None,
                timestamp=timestamp,
                write_usage_row=False,
            )

        if not allow_fallback:
            return await _write()
        return await _write_single_with_fallback(
            _write, _fallback, reason="网卡流量写入失败",
        )

    @staticmethod
    async def write_plugin_metric(
        *,
        plugin_id: str,
        project_id: str,
        stream: str,
        entity_id: str,
        metric_name: str,
        sequence: int,
        numeric_value: float,
        source: str,
        partition: int,
        timestamp_ms: int | None = None,
        allow_fallback: bool = True,
    ) -> bool:
        """写入一条调用插件所属的高频原始指标。

        ``allow_fallback`` 语义同 ``write_node_usage``：回迁重放传 False。

        Args:
            plugin_id: 插件 ID。
            project_id: 项目 ID。
            stream: 数据流标识。
            entity_id: 实体 ID。
            metric_name: 指标名称。
            sequence: 指标序号（非负）。
            numeric_value: 有限浮点指标值。
            source: 指标来源标识。
            partition: 分区号（非负）。
            timestamp_ms: 可选正整数毫秒时间戳；缺省取当前 UTC 时刻。
            allow_fallback: 是否允许 TDengine 不可用时降级写主库。

        Returns:
            任一目标路径写入成功返回 True，否则返回 False。

        Raises:
            ValueError: 标识符格式、数值范围或时间戳非法。
        """
        safe_plugin_id = _validate_plugin_identifier(plugin_id, 'plugin_id', 100)
        safe_project_id = _validate_plugin_identifier(project_id, 'project_id', 128)
        safe_stream = _validate_plugin_identifier(stream, 'stream', 80)
        safe_entity_id = _validate_plugin_identifier(entity_id, 'entity_id', 128)
        safe_metric_name = _validate_plugin_metric_text(metric_name, 'metric_name', 160)
        safe_source = _validate_plugin_metric_text(source, 'source', 32)
        safe_sequence = int(sequence)
        safe_partition = int(partition)
        safe_numeric_value = float(numeric_value)
        if safe_sequence < 0 or safe_partition < 0 or not math.isfinite(safe_numeric_value):
            raise ValueError('插件指标数值范围非法')
        if timestamp_ms is not None and int(timestamp_ms) <= 0:
            raise ValueError('timestamp_ms 必须为正整数')
        if timestamp_ms is None:
            # 只解析一次：TDengine 与降级表共用同一毫秒值，否则回迁会按
            # 相差数毫秒的不同 ts 重复插入同一条指标。
            timestamp_ms = _timestamp_ms_or_now(None)
        if allow_fallback and degradation.current_mode().use_fallback:
            from asgiref.sync import sync_to_async

            return await sync_to_async(fallback.write_plugin_metric)(
                plugin_id=safe_plugin_id,
                project_id=safe_project_id,
                stream=safe_stream,
                entity_id=safe_entity_id,
                metric_name=safe_metric_name,
                sequence=safe_sequence,
                numeric_value=safe_numeric_value,
                source=safe_source,
                partition=safe_partition,
                timestamp_ms=int(timestamp_ms),
            )
        subtable = plugin_metric_subtable_name(
            safe_plugin_id,
            safe_project_id,
            safe_stream,
            safe_entity_id,
        )
        # 与降级表共用同一个具体毫秒值（不用 'NOW' 字面量），保证回迁幂等。
        timestamp = int(timestamp_ms)
        sample_key = hashlib.sha256(f'{safe_metric_name}:{safe_sequence}:{safe_partition}'.encode()).hexdigest()
        sql = (
            f"INSERT INTO {subtable} VALUES ("
            f"{timestamp}, '{sample_key}', "
            f"'{_escape_tdengine_string(safe_metric_name)}', "
            f"{safe_sequence}, {safe_numeric_value}, "
            f"'{_escape_tdengine_string(safe_source)}', {safe_partition}"
            ")"
        )

        async def _write() -> bool:
            """建好插件指标子表后向 TDengine 写入单条记录。

            Returns:
                TDengine 写入是否成功。
            """
            # DDL 在降级包装内：不可达时 ensure 先失败也要能降级。
            await ensure_plugin_metric_subtable(
                safe_plugin_id,
                safe_project_id,
                safe_stream,
                safe_entity_id,
            )
            return await tdengine_client.ainsert(sql)

        def _fallback_write() -> None:
            """将当前插件指标补写到主库降级表。"""
            fallback.write_plugin_metric(
                plugin_id=safe_plugin_id,
                project_id=safe_project_id,
                stream=safe_stream,
                entity_id=safe_entity_id,
                metric_name=safe_metric_name,
                sequence=safe_sequence,
                numeric_value=safe_numeric_value,
                source=safe_source,
                partition=safe_partition,
                timestamp_ms=int(timestamp_ms) if timestamp_ms is not None else None,
            )

        if not allow_fallback:
            return await _write()
        return await _write_single_with_fallback(
            _write, _fallback_write, reason="插件指标写入失败",
        )

    @staticmethod
    async def write_plugin_metrics(records: list[Mapping[str, object]], *, allow_fallback: bool = True) -> int:
        """批量写入同一插件 Worker 任务中的通用原始指标。

        ``allow_fallback`` 语义同 ``write_node_usage``：回迁重放传 False。

        Args:
            records: 插件指标记录映射列表。
            allow_fallback: 是否允许 TDengine 不可用时降级写主库。

        Returns:
            成功写入的指标条数。

        Raises:
            ValueError: 记录元素不是映射对象或字段校验失败。
        """
        written = 0
        for record in records:
            if not isinstance(record, Mapping):
                raise ValueError('插件指标记录必须是对象')
            if await TDengineQuery.write_plugin_metric(
                plugin_id=str(record.get('plugin_id') or ''),
                project_id=str(record.get('project_id') or ''),
                stream=str(record.get('stream') or ''),
                entity_id=str(record.get('entity_id') or ''),
                metric_name=str(record.get('metric_name') or ''),
                sequence=int(record.get('sequence') or 0),
                numeric_value=float(record.get('numeric_value') or 0),
                source=str(record.get('source') or ''),
                partition=int(record.get('partition') or 0),
                timestamp_ms=int(record['timestamp_ms']) if record.get('timestamp_ms') is not None else None,
                allow_fallback=allow_fallback,
            ):
                written += 1
        return written

    @staticmethod
    def insert_plugin_metrics(records: list[Mapping[str, object]]) -> int:
        """在同步 Worker 中批量写入通用插件原始指标。

        走宿主常驻后台事件循环，而不是 ``async_to_sync``：后者依赖 asgiref
        的全局线程池，在插件沙箱线程池或池关闭阶段会抛
        ``cannot schedule new futures after interpreter shutdown``。

        Args:
            records: 插件指标记录映射列表。

        Returns:
            成功写入的指标条数。
        """
        from src.util.background_loop import run_in_background_loop

        return int(
            run_in_background_loop(
                TDengineQuery.write_plugin_metrics(records),
                timeout=30,
            )
        )

    @staticmethod
    async def write_node_usage_batch(
        node_uuid: str,
        cpu_usage: int,
        memory_used: int,
        swap_used: int,
        disk_io_read: int,
        disk_io_write: int,
        loadavg_1m: float,
        loadavg_5m: float,
        loadavg_15m: float,
        cpu_cores: list[dict],
        network_io: dict,
        accelerators: list[dict] | None = None,
        timestamp: datetime | None = None,
        *,
        allow_fallback: bool = True,
        write_usage_row: bool = True,
    ) -> bool:
        """批量写入一批节点遥测（``allow_fallback`` 语义同 ``write_node_usage``）。

        Args:
            node_uuid: 节点 UUID。
            cpu_usage: CPU 总体使用率。
            memory_used: 已用内存字节数。
            swap_used: 已用 Swap 字节数。
            disk_io_read: 磁盘读取字节数。
            disk_io_write: 磁盘写入字节数。
            loadavg_1m: 1 分钟系统负载。
            loadavg_5m: 5 分钟系统负载。
            loadavg_15m: 15 分钟系统负载。
            cpu_cores: 每核 CPU 使用率列表。
            network_io: 按网卡名映射的收发字节字典。
            accelerators: 可选加速器遥测样本列表。
            timestamp: 可选采样时间；缺省取当前 UTC 时刻。
            allow_fallback: 是否允许 TDengine 不可用时降级写主库。
            write_usage_row: 是否写 ``st_node_usage`` 主行。仅回迁某单族的
                （如 accelerator）行时必须传 False：TDengine 同 ts INSERT 会
                覆盖整行，用零值 usage 回放会把该时刻的真实 CPU/内存/负载
                数据写成 0。

        Returns:
            任一目标路径写入成功返回 True，否则返回 False。
        """
        node_uuid = _validate_node_uuid(node_uuid)
        # 时间戳在此处 **只解析一次**，TDengine 与降级表共用同一个值。
        timestamp = _resolve_write_timestamp(timestamp)
        mode = degradation.current_mode()
        if allow_fallback and mode.use_fallback:
            # 未配置 TDengine 或已降级：写主库降级表（同步 ORM 包 sync_to_async
            # 由调用方在异步上下文提供；此处直接 await 保持原有异步签名）。
            from asgiref.sync import sync_to_async

            return await sync_to_async(fallback.write_node_usage_batch)(
                node_uuid=node_uuid,
                cpu_usage=cpu_usage,
                memory_used=memory_used,
                swap_used=swap_used,
                disk_io_read=disk_io_read,
                disk_io_write=disk_io_write,
                loadavg_1m=loadavg_1m,
                loadavg_5m=loadavg_5m,
                loadavg_15m=loadavg_15m,
                cpu_cores=cpu_cores,
                network_io=network_io,
                accelerators=accelerators,
                timestamp=timestamp,
                write_usage_row=write_usage_row,
            )

        async def _tdengine_write() -> bool:
            """调用底层批量写入方法向 TDengine 写入本批节点遥测。

            Returns:
                全部子批次均写入成功时返回 True。
            """
            return await TDengineQuery._insert_node_usage_batch_tdengine(
                node_uuid=node_uuid,
                cpu_usage=cpu_usage,
                memory_used=memory_used,
                swap_used=swap_used,
                disk_io_read=disk_io_read,
                disk_io_write=disk_io_write,
                loadavg_1m=loadavg_1m,
                loadavg_5m=loadavg_5m,
                loadavg_15m=loadavg_15m,
                cpu_cores=cpu_cores,
                network_io=network_io,
                accelerators=accelerators,
                timestamp=timestamp,
                write_usage_row=write_usage_row,
            )

        async def _fallback_write() -> bool:
            """将本批节点遥测异步桥接写入主库降级表。

            Returns:
                降级写入完成时返回 True。
            """
            from asgiref.sync import sync_to_async

            return await sync_to_async(fallback.write_node_usage_batch)(
                node_uuid=node_uuid,
                cpu_usage=cpu_usage,
                memory_used=memory_used,
                swap_used=swap_used,
                disk_io_read=disk_io_read,
                disk_io_write=disk_io_write,
                loadavg_1m=loadavg_1m,
                loadavg_5m=loadavg_5m,
                loadavg_15m=loadavg_15m,
                cpu_cores=cpu_cores,
                network_io=network_io,
                accelerators=accelerators,
                timestamp=timestamp,
                write_usage_row=write_usage_row,
            )

        if allow_fallback:
            return await _write_with_fallback(
                _tdengine_write, _fallback_write, reason="节点遥测批量写入失败",
            )
        # 回迁重放：直连 TDengine，失败抛错由 recovery 中止本轮（保留降级行）。
        return await _write_to_tdengine_only(_tdengine_write)

    @staticmethod
    async def _insert_node_usage_batch_tdengine(
        *,
        node_uuid: str,
        cpu_usage: int,
        memory_used: int,
        swap_used: int,
        disk_io_read: int,
        disk_io_write: int,
        loadavg_1m: float,
        loadavg_5m: float,
        loadavg_15m: float,
        cpu_cores: list[dict],
        network_io: dict,
        accelerators: list[dict] | None,
        timestamp: datetime | None,
        write_usage_row: bool = True,
    ) -> bool:
        """向 TDengine 写入一批节点遥测（原 INSERT 实现）。

        Args:
            node_uuid: 节点 UUID。
            cpu_usage: CPU 总体使用率。
            memory_used: 已用内存字节数。
            swap_used: 已用 Swap 字节数。
            disk_io_read: 磁盘读取字节数。
            disk_io_write: 磁盘写入字节数。
            loadavg_1m: 1 分钟系统负载。
            loadavg_5m: 5 分钟系统负载。
            loadavg_15m: 15 分钟系统负载。
            cpu_cores: 每核 CPU 使用率列表。
            network_io: 按网卡名映射的收发字节字典。
            accelerators: 可选加速器遥测样本列表。
            timestamp: 可选采样时间；缺省取当前 UTC 时刻。
            write_usage_row: 是否写 ``st_node_usage`` 主行；False 时只写
                cpu_core / network / accelerator 三族（供单族回迁使用，
                避免零值覆盖真实 usage 行）。

        Returns:
            全部子表写入成功时返回 True。
        """
        ts = _timestamp_ms_or_now(timestamp)
        uuid_safe = str(node_uuid).replace('-', '_')
        validated_network_io = [
            (_validate_port_name(port_name), io_data)
            for port_name, io_data in (network_io or {}).items()
        ]

        results = []

        if write_usage_row:
            await ensure_node_subtables(node_uuid)
            subtable = f"{TD_SUBTABLE_NODE_USAGE}_{uuid_safe}"
            sql = (
                f"INSERT INTO {subtable} VALUES "
                f"({ts}, {cpu_usage}, {memory_used}, {swap_used}, "
                f"{disk_io_read}, {disk_io_write}, "
                f"{loadavg_1m}, {loadavg_5m}, {loadavg_15m})"
            )
            results.append(await tdengine_client.ainsert(sql))

        if cpu_cores:
            core_inserts = []
            for core_data in cpu_cores:
                core_index = core_data['core_index']
                usage = core_data['usage']
                await ensure_cpu_core_subtable(node_uuid, core_index)
                core_subtable = f"{TD_SUBTABLE_NODE_CPU_CORE}_{uuid_safe}_{core_index}"
                core_inserts.append(f"{core_subtable} VALUES ({ts}, {usage})")
            if core_inserts:
                sql = "INSERT INTO " + " ".join(core_inserts)
                results.append(await tdengine_client.ainsert(sql))

        if validated_network_io:
            net_inserts = []
            for port_name, io_data in validated_network_io:
                await ensure_network_subtable(node_uuid, port_name)
                net_subtable = network_subtable_name(node_uuid, port_name)
                bytes_sent = io_data['bytes_sent'] if isinstance(io_data, dict) else io_data
                bytes_recv = io_data.get('bytes_recv', 0) if isinstance(io_data, dict) else 0
                net_inserts.append(f"{net_subtable} VALUES ({ts}, {bytes_sent}, {bytes_recv})")
            if net_inserts:
                sql = "INSERT INTO " + " ".join(net_inserts)
                results.append(await tdengine_client.ainsert(sql))

        if accelerators:
            accelerator_inserts = []
            for item in accelerators:
                if not isinstance(item, dict):
                    continue
                accelerator_id = _accelerator_id(item)
                accelerator_type = str(item.get('type') or '')
                vendor = str(item.get('vendor') or '')
                name = str(item.get('name') or accelerator_id)
                await ensure_accelerator_subtable(node_uuid, accelerator_id, accelerator_type, vendor, name)
                subtable = accelerator_subtable_name(node_uuid, accelerator_id)
                memory = item.get('memory') if isinstance(item.get('memory'), dict) else {}
                accelerator_inserts.append(
                    f"{subtable} VALUES ("
                    f"{ts}, "
                    f"{_sql_number(item.get('usage'), 'DOUBLE')}, "
                    f"{_sql_number(memory.get('total'), 'BIGINT')}, "
                    f"{_sql_number(memory.get('used'), 'BIGINT')}, "
                    f"{_sql_number(memory.get('usage'), 'DOUBLE')}, "
                    f"{_sql_number(item.get('temperature'), 'DOUBLE')}, "
                    f"{_sql_number(item.get('power'), 'DOUBLE')}, "
                    f"{_sql_number(item.get('index'), 'INT')}"
                    f")"
                )
            if accelerator_inserts:
                sql = "INSERT INTO " + " ".join(accelerator_inserts)
                results.append(await tdengine_client.ainsert(sql))

        return all(results) if results else True

    @staticmethod
    async def query_node_usage(
        node_uuid: str,
        start_time: str,
        end_time: str,
        *,
        interval: str | None = None,
        bucket_ms: int | None = None,
    ) -> list[dict]:
        """查询单节点在时间窗口内的使用率时序。

        Args:
            node_uuid: 节点 UUID。
            start_time: 窗口起点，毫秒数或 ISO 时间字符串。
            end_time: 窗口终点，毫秒数或 ISO 时间字符串。
            interval: 可选 TDengine 降采样窗口表达式（如 ``"5m"``）。
            bucket_ms: 可选降级表降采样桶宽（毫秒）。

        Returns:
            按 ``ts`` 升序排列并附带 ``timestamp`` 字符串的行字典列表。
        """
        from src.apps.tdengine.models import TelemetryNodeUsage

        node_uuid = _validate_node_uuid(node_uuid)
        if degradation.current_mode().use_fallback:
            from asgiref.sync import sync_to_async

            return await sync_to_async(fallback.query_node_usage)(
                node_uuid, start_time, end_time, bucket_ms=bucket_ms,
            )
        start_ts = _parse_to_ms(start_time)
        end_ts = _parse_to_ms(end_time)
        safe_uuid = _escape_tdengine_string(node_uuid)
        if interval:
            sql = (
                f"SELECT _WSTART AS ts, "
                f"AVG(cpu_usage) AS cpu_usage, "
                f"AVG(memory_used) AS memory_used, "
                f"AVG(swap_used) AS swap_used, "
                f"AVG(disk_io_read) AS disk_io_read, "
                f"AVG(disk_io_write) AS disk_io_write, "
                f"AVG(loadavg_1m) AS loadavg_1m, "
                f"AVG(loadavg_5m) AS loadavg_5m, "
                f"AVG(loadavg_15m) AS loadavg_15m "
                f"FROM st_node_usage "
                f"WHERE node_uuid='{safe_uuid}' "
                f"AND ts >= {start_ts} AND ts <= {end_ts} "
                f"INTERVAL({interval}) "
                f"ORDER BY ts ASC"
            )
        else:
            sql = (
                f"SELECT ts, cpu_usage, memory_used, swap_used, "
                f"disk_io_read, disk_io_write, "
                f"loadavg_1m, loadavg_5m, loadavg_15m "
                f"FROM st_node_usage "
                f"WHERE node_uuid='{safe_uuid}' "
                f"AND ts >= {start_ts} AND ts <= {end_ts} "
                f"ORDER BY ts ASC"
            )

        async def _read() -> list[dict]:
            """执行节点使用率查询 SQL。

            Returns:
                TDengine 返回的行字典列表。
            """
            return await tdengine_client.aquery(sql)

        rows = await _read_with_fallback(
            _read,
            lambda: fallback.query_node_usage(node_uuid, start_time, end_time, bucket_ms=bucket_ms),
            reason="节点使用率查询失败",
            fallback_exists=lambda: fallback.has_fallback_rows(
                TelemetryNodeUsage, node_uuid=node_uuid, start_ms=start_ts, end_ms=end_ts,
            ),
        )
        for row in rows:
            if interval:
                for int_field in ("cpu_usage", "memory_used", "swap_used", "disk_io_read", "disk_io_write"):
                    val = row.get(int_field)
                    if isinstance(val, float):
                        row[int_field] = int(round(val))
            row['timestamp'] = _ms_to_datetime(row.get('ts', 0))
        return rows

    @staticmethod
    async def query_cpu_core_usage(
        node_uuid: str,
        start_time: str,
        end_time: str,
        *,
        interval: str | None = None,
        bucket_ms: int | None = None,
    ) -> list[dict]:
        """查询单节点每核 CPU 使用率时序。

        Args:
            node_uuid: 节点 UUID。
            start_time: 窗口起点，毫秒数或 ISO 时间字符串。
            end_time: 窗口终点，毫秒数或 ISO 时间字符串。
            interval: 可选 TDengine 降采样窗口表达式。
            bucket_ms: 可选降级表降采样桶宽（毫秒）。

        Returns:
            按时间戳与核心序号升序排列的行字典列表。
        """
        from src.apps.tdengine.models import TelemetryCpuCoreUsage

        node_uuid = _validate_node_uuid(node_uuid)
        if degradation.current_mode().use_fallback:
            from asgiref.sync import sync_to_async

            return await sync_to_async(fallback.query_cpu_core_usage)(
                node_uuid, start_time, end_time, bucket_ms=bucket_ms,
            )
        start_ts = _parse_to_ms(start_time)
        end_ts = _parse_to_ms(end_time)
        safe_uuid = _escape_tdengine_string(node_uuid)
        if interval:
            sql = (
                f"SELECT _WSTART AS ts, core_index, AVG(usage) AS usage "
                f"FROM st_node_cpu_core "
                f"WHERE node_uuid='{safe_uuid}' "
                f"AND ts >= {start_ts} AND ts <= {end_ts} "
                f"PARTITION BY core_index INTERVAL({interval})"
            )
        else:
            sql = (
                f"SELECT ts, core_index, usage "
                f"FROM st_node_cpu_core "
                f"WHERE node_uuid='{safe_uuid}' "
                f"AND ts >= {start_ts} AND ts <= {end_ts} "
                f"ORDER BY ts ASC"
            )

        async def _read() -> list[dict]:
            """执行每核 CPU 使用率查询 SQL。

            Returns:
                TDengine 返回的行字典列表。
            """
            return await tdengine_client.aquery(sql)

        rows = await _read_with_fallback(
            _read,
            lambda: fallback.query_cpu_core_usage(node_uuid, start_time, end_time, bucket_ms=bucket_ms),
            reason="每核 CPU 使用率查询失败",
            series_fields=('core_index',),
            fallback_exists=lambda: fallback.has_fallback_rows(
                TelemetryCpuCoreUsage, node_uuid=node_uuid, start_ms=start_ts, end_ms=end_ts,
            ),
        )
        if interval and len(rows) > 1:
            rows.sort(key=lambda r: (r.get('ts', 0), r.get('core_index', 0)))
        return rows

    @staticmethod
    async def query_network_usage(
        node_uuid: str,
        start_time: str,
        end_time: str,
        *,
        interval: str | None = None,
        bucket_ms: int | None = None,
    ) -> list[dict]:
        """查询单节点各网卡收发字节时序。

        Args:
            node_uuid: 节点 UUID。
            start_time: 窗口起点，毫秒数或 ISO 时间字符串。
            end_time: 窗口终点，毫秒数或 ISO 时间字符串。
            interval: 可选 TDengine 降采样窗口表达式。
            bucket_ms: 可选降级表降采样桶宽（毫秒）。

        Returns:
            按时间戳与网卡名升序排列的行字典列表。
        """
        from src.apps.tdengine.models import TelemetryNetworkUsage

        node_uuid = _validate_node_uuid(node_uuid)
        if degradation.current_mode().use_fallback:
            from asgiref.sync import sync_to_async

            return await sync_to_async(fallback.query_network_usage)(
                node_uuid, start_time, end_time, bucket_ms=bucket_ms,
            )
        start_ts = _parse_to_ms(start_time)
        end_ts = _parse_to_ms(end_time)
        safe_uuid = _escape_tdengine_string(node_uuid)
        if interval:
            sql = (
                f"SELECT _WSTART AS ts, port_name, "
                f"AVG(bytes_sent) AS bytes_sent, AVG(bytes_recv) AS bytes_recv "
                f"FROM st_node_network "
                f"WHERE node_uuid='{safe_uuid}' "
                f"AND ts >= {start_ts} AND ts <= {end_ts} "
                f"PARTITION BY port_name INTERVAL({interval})"
            )
        else:
            sql = (
                f"SELECT ts, port_name, bytes_sent, bytes_recv, TBNAME AS storage_table "
                f"FROM st_node_network "
                f"WHERE node_uuid='{safe_uuid}' "
                f"AND ts >= {start_ts} AND ts <= {end_ts} "
                f"ORDER BY ts ASC"
            )

        async def _read() -> list[dict]:
            """执行网卡流量查询 SQL。

            Returns:
                TDengine 返回的行字典列表。
            """
            return await tdengine_client.aquery(sql)

        rows = await _read_with_fallback(
            _read,
            lambda: fallback.query_network_usage(node_uuid, start_time, end_time, bucket_ms=bucket_ms),
            reason="网卡流量查询失败",
            series_fields=('port_name',),
            fallback_exists=lambda: fallback.has_fallback_rows(
                TelemetryNetworkUsage, node_uuid=node_uuid, start_ms=start_ts, end_ms=end_ts,
            ),
        )
        if interval:
            for row in rows:
                for int_field in ("bytes_sent", "bytes_recv"):
                    val = row.get(int_field)
                    if isinstance(val, float):
                        row[int_field] = int(round(val))
            if len(rows) > 1:
                rows.sort(key=lambda r: (r.get('ts', 0), str(r.get('port_name') or '')))
        return rows

    @staticmethod
    async def query_accelerator_usage(
        node_uuid: str,
        start_time: str,
        end_time: str,
        *,
        interval: str | None = None,
        bucket_ms: int | None = None,
    ) -> list[dict]:
        """查询单节点加速器指标时序。

        Args:
            node_uuid: 节点 UUID。
            start_time: 窗口起点，毫秒数或 ISO 时间字符串。
            end_time: 窗口终点，毫秒数或 ISO 时间字符串。
            interval: 可选 TDengine 降采样窗口表达式。
            bucket_ms: 可选降级表降采样桶宽（毫秒）。

        Returns:
            按时间戳与加速器 ID 升序排列的行字典列表。
        """
        from src.apps.tdengine.models import TelemetryAcceleratorUsage

        node_uuid = _validate_node_uuid(node_uuid)
        if degradation.current_mode().use_fallback:
            from asgiref.sync import sync_to_async

            return await sync_to_async(fallback.query_accelerator_usage)(
                node_uuid, start_time, end_time, bucket_ms=bucket_ms,
            )
        start_ts = _parse_to_ms(start_time)
        end_ts = _parse_to_ms(end_time)
        safe_uuid = _escape_tdengine_string(node_uuid)
        if interval:
            sql = (
                f"SELECT _WSTART AS ts, accelerator_id, accelerator_type, vendor, name, "
                f"AVG(usage) AS usage, LAST(memory_total) AS memory_total, "
                f"AVG(memory_used) AS memory_used, AVG(memory_usage) AS memory_usage, "
                f"AVG(temperature) AS temperature, AVG(power) AS power, "
                f"LAST(device_index) AS device_index "
                f"FROM st_node_accelerator "
                f"WHERE node_uuid='{safe_uuid}' "
                f"AND ts >= {start_ts} AND ts <= {end_ts} "
                f"PARTITION BY accelerator_id, accelerator_type, vendor, name INTERVAL({interval})"
            )
        else:
            sql = (
                f"SELECT ts, accelerator_id, accelerator_type, vendor, name, "
                f"usage, memory_total, memory_used, memory_usage, temperature, power, device_index, TBNAME AS storage_table "
                f"FROM st_node_accelerator "
                f"WHERE node_uuid='{safe_uuid}' "
                f"AND ts >= {start_ts} AND ts <= {end_ts} "
                f"ORDER BY ts ASC"
            )

        async def _read() -> list[dict]:
            """执行加速器时序查询 SQL。

            Returns:
                TDengine 返回的行字典列表。
            """
            return await tdengine_client.aquery(sql)

        rows = await _read_with_fallback(
            _read,
            lambda: fallback.query_accelerator_usage(node_uuid, start_time, end_time, bucket_ms=bucket_ms),
            reason="加速器时序查询失败",
            series_fields=('accelerator_id',),
            fallback_exists=lambda: fallback.has_fallback_rows(
                TelemetryAcceleratorUsage, node_uuid=node_uuid, start_ms=start_ts, end_ms=end_ts,
            ),
        )
        if interval:
            for row in rows:
                for int_field in ("memory_total", "memory_used", "device_index"):
                    val = row.get(int_field)
                    if isinstance(val, float):
                        row[int_field] = int(round(val))
            if len(rows) > 1:
                rows.sort(key=lambda r: (r.get('ts', 0), str(r.get('accelerator_id') or '')))
        return rows

    @staticmethod
    async def write_accelerator_process_batch(
        node_uuid: str,
        samples: list[dict],
        *,
        allow_fallback: bool = True,
    ) -> int:
        """批量写入按进程的加速器采样（``st_node_accelerator_process``）。

        每个样本必须携带 ``process_start_time_ns``，否则无法与 PID 复用区分，
        该样本会被跳过而不是写入错误归属的数据。

        Args:
            node_uuid: 节点 UUID。
            samples: 已由 Panel 侧白名单校验过的样本列表。
            allow_fallback: 是否允许降级写主库（语义同 ``write_node_usage``）。

        Returns:
            实际写入的样本条数。
        """
        from src.apps.tdengine.schema import (
            ensure_accelerator_process_subtable,
            per_process_gpu_subtable_name,
        )

        node_uuid = _validate_node_uuid(node_uuid)
        if allow_fallback and degradation.current_mode().use_fallback:
            from asgiref.sync import sync_to_async

            return await sync_to_async(fallback.write_accelerator_process_batch)(node_uuid, samples)
        inserts: list[str] = []
        pending_subtables: list[tuple[str, str, int, str, int]] = []
        for sample in samples or []:
            if not isinstance(sample, dict):
                continue
            try:
                accelerator_id = str(sample['accelerator_id'])[:80]
                pid = int(sample['pid'])
                container_id = str(sample.get('container_id') or 'host')[:128]
                process_start_time_ns = int(sample['process_start_time_ns'])
                ts = int(sample['ts'])
            except (KeyError, TypeError, ValueError):
                continue
            if not accelerator_id or pid <= 0 or process_start_time_ns <= 0 or ts <= 0:
                continue
            pending_subtables.append(
                (accelerator_id, container_id, pid, node_uuid, process_start_time_ns),
            )
            subtable = per_process_gpu_subtable_name(
                node_uuid, accelerator_id, pid, process_start_time_ns,
            )
            job_id_hint = _escape_tdengine_string(str(sample.get('job_id_hint') or '')[:128])
            inserts.append(
                f"{subtable} VALUES ("
                f"{ts}, "
                f"{_sql_number(sample.get('gpu_mem_used_bytes'), 'BIGINT')}, "
                f"{_sql_number(sample.get('sm_util_pct'), 'DOUBLE')}, "
                f"{_sql_number(sample.get('enc_util_pct'), 'DOUBLE')}, "
                f"{_sql_number(sample.get('dec_util_pct'), 'DOUBLE')}, "
                f"'{job_id_hint}')"
            )
        if not inserts:
            return 0
        sql = "INSERT INTO " + " ".join(inserts)

        async def _write() -> int:
            """确保子表就绪后批量写入按进程加速器采样。

            Returns:
                成功写入的样本条数；TDengine 软失败时返回 0。
            """
            # DDL 在降级包装内：不可达时 ensure 先失败也要能降级。
            for accelerator_id, container_id, pid, uuid_text, start_ns in pending_subtables:
                await ensure_accelerator_process_subtable(
                    uuid_text, accelerator_id, pid, container_id, start_ns,
                )
            inserted = await tdengine_client.ainsert(sql)
            return len(inserts) if inserted else 0

        if not allow_fallback:
            return await _write()
        try:
            written = await _write()
        except ValueError:
            raise
        except Exception as exc:
            if _is_connection_failure(exc):
                degradation.mark_degraded(f"按进程加速器采样写入失败: {exc}")
            else:
                Log.warning(f"按进程加速器采样写入失败（仅补写降级表不置降级）: {exc}")
            from asgiref.sync import sync_to_async

            # 任何失败都补写降级表：数据不能丢。
            try:
                return int(await sync_to_async(fallback.write_accelerator_process_batch)(
                    node_uuid, samples,
                ))
            except Exception as fallback_exc:
                Log.error(f"TDengine 降级写入按进程加速器采样失败: {fallback_exc}")
                return 0
        if written == 0:
            # 软失败（ainsert 返回 False）：该批样本没进 TDengine，必须补写，
            # 否则这批数据彻底消失（此前这里直接返回 0，与其它写路径不一致）。
            Log.warning("按进程加速器采样写入软失败（补写降级表）")
            from asgiref.sync import sync_to_async

            try:
                return int(await sync_to_async(fallback.write_accelerator_process_batch)(
                    node_uuid, samples,
                ))
            except Exception as fallback_exc:
                Log.error(f"TDengine 软失败后补写降级表失败: {fallback_exc}")
                return 0
        return written


    @staticmethod
    def insert_accelerator_process_batch(node_uuid: str, samples: list[dict]) -> int:
        """在同步 Worker 中批量写入按进程加速器采样。

        与 ``insert_plugin_metrics`` 一样走宿主常驻后台事件循环，避免在
        插件沙箱线程池或解释器关闭阶段使用一次性 ``asyncio.run``。

        Args:
            node_uuid: 节点 UUID。
            samples: 按进程加速器样本字典列表。

        Returns:
            成功写入的样本条数。
        """
        from src.util.background_loop import run_in_background_loop

        return int(
            run_in_background_loop(
                TDengineQuery.write_accelerator_process_batch(node_uuid, samples),
                timeout=30,
            )
        )

    @staticmethod
    async def get_last_node_usage(node_uuid: str) -> dict | None:
        """获取节点最近一条使用率记录。

        Args:
            node_uuid: 节点 UUID。

        Returns:
            dict | None: 行字典（含 ``timestamp``）；降级时读主库降级表，
            两条路径都无数据或查询失败时返回 None。
        """
        node_uuid = _validate_node_uuid(node_uuid)
        if degradation.current_mode().use_fallback:
            from asgiref.sync import sync_to_async

            return await sync_to_async(fallback.get_last_node_usage)(node_uuid)
        uuid_safe = str(node_uuid).replace('-', '_')
        subtable = f"{TD_SUBTABLE_NODE_USAGE}_{uuid_safe}"
        sql = f"SELECT LAST_ROW(*) FROM {subtable}"

        async def _read() -> list[dict]:
            """查询节点最近一行并去除 ``last_row(...)`` 列名前缀。

            Returns:
                列名规约后的行字典列表。
            """
            rows = await tdengine_client.aquery(sql)
            return [{key.removeprefix('last_row(').removesuffix(')'): value for key, value in row.items()} for row in rows]

        # get_last_node_usage 语义是"可能没有"，读失败不该抛给调用方，
        # 因此这里用 _read_with_fallback 后取首行而不是直接上抛。
        rows = await _read_with_fallback(
            _read,
            lambda: _fallback_last_rows(node_uuid),
            reason="节点最新使用率查询失败",
            fallback_exists=lambda: fallback.has_node_usage_data(node_uuid),
        )
        if not rows:
            return None
        row = rows[-1]
        row['timestamp'] = _ms_to_datetime(row.get('ts', 0))
        return row

    @staticmethod
    async def get_latest_usage_for_nodes(node_uuids: list[str]) -> dict[str, dict]:
        """批量获取多个节点的最新使用数据（单次查询，避免 N+1）。

        Args:
            node_uuids: 节点 UUID 列表。

        Returns:
            dict[str, dict]: node_uuid -> 最新指标字典；降级时读主库降级表，
            查询失败或非法 UUID 被跳过，返回空 dict 表示没有可用数据。
        """
        if not node_uuids:
            return {}
        safe_uuids = []
        for uid in node_uuids:
            try:
                safe_uuids.append(_validate_node_uuid(uid))
            except ValueError:
                continue
        if not safe_uuids:
            return {}
        if degradation.current_mode().use_fallback:
            from asgiref.sync import sync_to_async

            # 降级直读返回的本来就是 {uuid: row} 字典，直接透传；
            # 不能走 _fallback_latest_map_rows（那是给"行列表"形态的自愈路径用的）。
            return await sync_to_async(fallback.get_latest_usage_for_nodes)(safe_uuids)
        in_clause = ", ".join(f"'{_escape_tdengine_string(u)}'" for u in safe_uuids)
        sql = (
            f"SELECT node_uuid, LAST_ROW(ts) AS ts, "
            f"LAST_ROW(cpu_usage) AS cpu_usage, "
            f"LAST_ROW(memory_used) AS memory_used, "
            f"LAST_ROW(swap_used) AS swap_used, "
            f"LAST_ROW(disk_io_read) AS disk_io_read, "
            f"LAST_ROW(disk_io_write) AS disk_io_write, "
            f"LAST_ROW(loadavg_1m) AS loadavg_1m, "
            f"LAST_ROW(loadavg_5m) AS loadavg_5m, "
            f"LAST_ROW(loadavg_15m) AS loadavg_15m "
            f"FROM st_node_usage "
            f"WHERE node_uuid IN ({in_clause}) "
            f"GROUP BY node_uuid"
        )

        async def _read() -> list[dict]:
            """执行多节点最新使用率分组查询 SQL。

            Returns:
                TDengine 返回的行字典列表。
            """
            return await tdengine_client.aquery(sql)

        from src.apps.tdengine.models import TelemetryNodeUsage

        rows = await _read_with_fallback(
            _read,
            lambda: _fallback_latest_map_rows(safe_uuids),
            reason="节点最新使用率批量查询失败",
            series_fields=('node_uuid',),
            fallback_exists=lambda: fallback.has_fallback_rows(
                TelemetryNodeUsage, node_uuids=safe_uuids,
            ),
        )
        result = {}
        for row in rows:
            uuid = row.get('node_uuid', '')
            if uuid:
                row['timestamp'] = _ms_to_datetime(row.get('ts', 0))
                result[uuid] = row
        return result

    @staticmethod
    async def write_disk_health_samples(
        node_uuid: str,
        samples: list[Mapping[str, object]],
        timestamp: datetime | None = None,
        *,
        allow_fallback: bool = True,
    ) -> bool:
        """写入一批磁盘健康采样（温度、寿命、坏道、状态码）。

        Args:
            node_uuid: 节点 UUID。
            samples: 每项须含 ``device_fingerprint``；其余字段可缺失。
            timestamp: 采样时间；缺省取当前时间。
            allow_fallback: 是否允许降级写主库；回迁重放必须传 False。

        Returns:
            任一目标路径写入成功或无有效样本时返回 True，否则返回 False。
        """
        node_uuid = _validate_node_uuid(node_uuid)
        timestamp = _resolve_write_timestamp(timestamp)
        prepared = [dict(sample) for sample in samples if isinstance(sample, Mapping)]
        if not prepared:
            return True
        if allow_fallback and degradation.current_mode().use_fallback:
            from asgiref.sync import sync_to_async

            return await sync_to_async(fallback.write_disk_health_batch)(
                node_uuid=node_uuid, samples=prepared, timestamp=timestamp,
            )
        ts = _timestamp_ms_or_now(timestamp)
        uuid_safe = str(node_uuid).replace('-', '_')
        statements: list[str] = []
        for sample in prepared:
            fingerprint = str(sample.get("device_fingerprint") or "").strip()
            if not fingerprint:
                continue
            subtable = (
                f"{TD_SUBTABLE_NODE_DISK_HEALTH}_{uuid_safe}_"
                f"{_disk_subtable_suffix(fingerprint)}"
            )
            statements.append(
                f"INSERT INTO {subtable} USING st_node_disk_health TAGS "
                f"('{_escape_tdengine_string(node_uuid)}', '{_escape_tdengine_string(fingerprint[:128])}') VALUES ("
                f"{ts}, {_sql_number(sample.get('temperature_c'), 'INT')}, "
                f"{_sql_number(sample.get('wear_level_percent'), 'INT')}, "
                f"{_sql_number(sample.get('power_on_hours'), 'BIGINT')}, "
                f"{_sql_number(sample.get('reallocated_sectors'), 'BIGINT')}, "
                f"{_sql_number(sample.get('status_code'), 'INT')})"
            )
        if not statements:
            return True

        async def _write() -> bool:
            """逐条向 TDengine 写入磁盘健康采样语句。

            Returns:
                全部语句均写入成功返回 True，任一软失败返回 False。
            """
            for statement in statements:
                if not await tdengine_client.ainsert(statement):
                    return False
            return True

        def _fallback() -> bool:
            """将本批磁盘健康采样补写到主库降级表。"""
            return fallback.write_disk_health_batch(
                node_uuid=node_uuid, samples=prepared, timestamp=timestamp,
            )

        if not allow_fallback:
            return await _write()
        return await _write_single_with_fallback(
            _write, _fallback, reason="磁盘健康写入失败",
        )

    async def has_node_usage_data(node_uuid: str) -> bool:
        """判断节点是否已有任何遥测数据（子表存在且有行）。

        降级/未配置模式下检查主库降级表，避免"时序库空但主库有数据"时
        误判为无数据。

        Args:
            node_uuid: 节点 UUID。

        Returns:
            bool: 有数据为 True；无数据或查询失败为 False。
        """
        node_uuid = _validate_node_uuid(node_uuid)
        if degradation.current_mode().use_fallback:
            from asgiref.sync import sync_to_async

            return await sync_to_async(fallback.has_node_usage_data)(node_uuid)
        uuid_safe = str(node_uuid).replace('-', '_')
        subtable = f"{TD_SUBTABLE_NODE_USAGE}_{uuid_safe}"
        sql = f"SELECT COUNT(*) FROM {subtable} LIMIT 1"

        async def _read() -> list[dict]:
            """执行节点遥测行存在性计数查询 SQL。

            Returns:
                TDengine 返回的行字典列表。
            """
            return await tdengine_client.aquery(sql)

        rows = await _read_with_fallback(
            _read,
            lambda: _fallback_has_usage_rows(node_uuid),
            reason="节点遥测存在性查询失败",
            series_fields=None,
            fallback_exists=lambda: fallback.has_node_usage_data(node_uuid),
        )
        return any(isinstance(value, (int, float)) and value > 0 for row in rows for value in row.values())

    @staticmethod
    async def query_node_usage_multi(
        node_uuids: list[str],
        start_time: str,
        end_time: str,
    ) -> list[dict]:
        """多节点窗口查询节点遥测主行（大屏/多节点趋势场景）。

        TDengine 路径按 ``node_uuid IN (...)`` 一次取回所有节点，降级路径读
        主库降级表；两条路径返回行形状一致（``ts`` 毫秒 + ``node_uuid`` 为
        调用方传入的原始形态）。

        Args:
            node_uuids: 节点 UUID 列表（带连字符的标准形态）。
            start_time: 窗口起点，毫秒 int 或 ISO 字符串。
            end_time: 窗口终点，毫秒 int 或 ISO 字符串。

        Returns:
            查询行列表，按 ts 升序；无数据或查询失败返回空列表。
        """
        normalized = [_validate_node_uuid(uid) for uid in node_uuids or []]
        if not normalized:
            return []
        if degradation.current_mode().use_fallback:
            from asgiref.sync import sync_to_async

            start_ms = _parse_to_ms(start_time)
            end_ms = _parse_to_ms(end_time)
            return await sync_to_async(fallback.query_node_usage_multi)(
                normalized, start_ms, end_ms,
            )
        start_ts = _parse_to_ms(start_time)
        end_ts = _parse_to_ms(end_time)
        in_clause = ", ".join(f"'{_escape_tdengine_string(uid)}'" for uid in normalized)
        sql = (
            f"SELECT ts, node_uuid, cpu_usage, memory_used, swap_used, "
            f"disk_io_read, disk_io_write, "
            f"loadavg_1m, loadavg_5m, loadavg_15m "
            f"FROM st_node_usage "
            f"WHERE node_uuid IN ({in_clause}) "
            f"AND ts >= {start_ts} AND ts <= {end_ts} "
            f"ORDER BY ts ASC"
        )

        async def _read() -> list[dict]:
            """执行多节点遥测趋势查询 SQL。

            Returns:
                TDengine 返回的行字典列表。
            """
            return await tdengine_client.aquery(sql)

        from src.apps.tdengine.models import TelemetryNodeUsage

        return await _read_with_fallback(
            _read,
            lambda: fallback.query_node_usage_multi(normalized, start_ts, end_ts),
            reason="多节点遥测趋势查询失败",
            series_fields=('node_uuid',),
            fallback_exists=lambda: fallback.has_fallback_rows(
                TelemetryNodeUsage, node_uuids=normalized, start_ms=start_ts, end_ms=end_ts,
            ),
        )

    @staticmethod
    async def query_network_usage_multi(
        node_uuids: list[str],
        start_time: str,
        end_time: str,
    ) -> list[dict]:
        """多节点窗口查询每网卡流量（大屏网络趋势场景）。

        Args:
            node_uuids: 节点 UUID 列表（带连字符的标准形态）。
            start_time: 窗口起点，毫秒 int 或 ISO 字符串。
            end_time: 窗口终点，毫秒 int 或 ISO 字符串。

        Returns:
            查询行列表，按 ts 升序；无数据或查询失败返回空列表。
        """
        normalized = [_validate_node_uuid(uid) for uid in node_uuids or []]
        if not normalized:
            return []
        if degradation.current_mode().use_fallback:
            from asgiref.sync import sync_to_async

            start_ms = _parse_to_ms(start_time)
            end_ms = _parse_to_ms(end_time)
            return await sync_to_async(fallback.query_network_multi)(
                normalized, start_ms, end_ms,
            )
        start_ts = _parse_to_ms(start_time)
        end_ts = _parse_to_ms(end_time)
        in_clause = ", ".join(f"'{_escape_tdengine_string(uid)}'" for uid in normalized)
        sql = (
            f"SELECT ts, node_uuid, port_name, bytes_sent, bytes_recv, TBNAME AS storage_table "
            f"FROM st_node_network "
            f"WHERE node_uuid IN ({in_clause}) "
            f"AND ts >= {start_ts} AND ts <= {end_ts} "
            f"ORDER BY ts ASC"
        )

        async def _read() -> list[dict]:
            """执行多节点网卡流量趋势查询 SQL。

            Returns:
                TDengine 返回的行字典列表。
            """
            return await tdengine_client.aquery(sql)

        from src.apps.tdengine.models import TelemetryNetworkUsage

        return await _read_with_fallback(
            _read,
            lambda: fallback.query_network_multi(normalized, start_ts, end_ts),
            reason="多节点网络趋势查询失败",
            series_fields=('node_uuid', 'port_name'),
            fallback_exists=lambda: fallback.has_fallback_rows(
                TelemetryNetworkUsage, node_uuids=normalized, start_ms=start_ts, end_ms=end_ts,
            ),
        )

    @staticmethod
    async def query_performance_record(
        node_uuid: str,
        start_time: str,
        end_time: str,
        device: str = "_all",
        processor_count: int = 0,
        memory_total: int = 0,
    ) -> list[dict]:
        """聚合查询节点性能监控记录，按窗口跨度自动降采样。

        Args:
            node_uuid: 节点 UUID。
            start_time: 窗口起点，毫秒数或 ISO 时间字符串。
            end_time: 窗口终点，毫秒数或 ISO 时间字符串。
            device: 监控维度（``"_all"``、``"cpu"``、``"memory"``、``"disk_io"``、
                ``"network"``、``"loadavg"`` 或 ``"accelerator"``）。
            processor_count: 节点逻辑处理器数量。
            memory_total: 节点总内存字节数。

        Returns:
            按时间升序排列的性能记录字典列表。
        """
        node_uuid = _validate_node_uuid(node_uuid)
        start_ts = _parse_to_ms(start_time)
        end_ts = _parse_to_ms(end_time)
        interval, bucket_ms = _select_downsample_interval(start_ts, end_ts)

        need_cpu = device in ("_all", "cpu")
        need_network = device in ("_all", "network")
        need_accelerator = device in ("_all", "accelerator")

        if degradation.current_mode().use_fallback:
            from asgiref.sync import sync_to_async

            def _query_fallback_all() -> tuple[list[dict], list[dict], list[dict], list[dict]]:
                """在降级模式下按需查询主库中的全部性能子族数据。

                Returns:
                    依次为 usage、cpu_core、network、accelerator 行列表的四元组。
                """
                u_rows = fallback.query_node_usage(node_uuid, start_ts, end_ts, bucket_ms=bucket_ms)
                if not u_rows:
                    return [], [], [], []
                c_rows = (
                    fallback.query_cpu_core_usage(node_uuid, start_ts, end_ts, bucket_ms=bucket_ms)
                    if need_cpu else []
                )
                n_rows = (
                    fallback.query_network_usage(node_uuid, start_ts, end_ts, bucket_ms=bucket_ms)
                    if need_network else []
                )
                a_rows = (
                    fallback.query_accelerator_usage(node_uuid, start_ts, end_ts, bucket_ms=bucket_ms)
                    if need_accelerator else []
                )
                return u_rows, c_rows, n_rows, a_rows

            usage_rows, cpu_core_rows, net_rows, accelerator_rows = await sync_to_async(
                _query_fallback_all,
            )()
        else:
            async def _empty() -> list[dict]:
                """返回空结果列表的异步占位协程。

                Returns:
                    空列表。
                """
                return []

            usage_rows, cpu_core_rows, net_rows, accelerator_rows = await asyncio.gather(
                TDengineQuery.query_node_usage(
                    node_uuid, start_ts, end_ts, interval=interval, bucket_ms=bucket_ms,
                ),
                TDengineQuery.query_cpu_core_usage(
                    node_uuid, start_ts, end_ts, interval=interval, bucket_ms=bucket_ms,
                ) if need_cpu else _empty(),
                TDengineQuery.query_network_usage(
                    node_uuid, start_ts, end_ts, interval=interval, bucket_ms=bucket_ms,
                ) if need_network else _empty(),
                TDengineQuery.query_accelerator_usage(
                    node_uuid, start_ts, end_ts, interval=interval, bucket_ms=bucket_ms,
                ) if need_accelerator else _empty(),
            )
        if not usage_rows:
            return []

        cpu_core_map: dict[int, list[dict]] = {}
        net_map: dict[int, list[dict]] = {}
        accelerator_map: dict[int, list[dict]] = {}

        if need_cpu:
            for r in cpu_core_rows:
                ts = r.get('ts', 0)
                if ts not in cpu_core_map:
                    cpu_core_map[ts] = []
                cpu_core_map[ts].append({
                    "core": r.get('core_index', 0),
                    "usage": r.get('usage', 0),
                })

        if need_network:
            for r in net_rows:
                ts = r.get('ts', 0)
                if ts not in net_map:
                    net_map[ts] = []
                net_map[ts].append({
                    "name": r.get('port_name', ''),
                    "bytes_sent": r.get('bytes_sent', 0),
                    "bytes_recv": r.get('bytes_recv', 0),
                })

        if need_accelerator:
            for r in accelerator_rows:
                ts = r.get('ts', 0)
                if ts not in accelerator_map:
                    accelerator_map[ts] = []
                memory = {
                    key: r.get(source_key)
                    for key, source_key in (
                        ('total', 'memory_total'),
                        ('used', 'memory_used'),
                        ('usage', 'memory_usage'),
                    )
                    if r.get(source_key) is not None
                }
                accelerator_map[ts].append({
                    "id": r.get('accelerator_id', ''),
                    "type": r.get('accelerator_type', ''),
                    "vendor": r.get('vendor', ''),
                    "name": r.get('name', ''),
                    # 物理索引用于区分同一节点的多张加速器，前端画线依赖它。
                    "index": r.get('device_index'),
                    "usage": r.get('usage'),
                    "memory": memory,
                    "temperature": r.get('temperature'),
                    "power": r.get('power'),
                })

        result = []
        for row in usage_rows:
            ts = row.get('ts', 0)
            if device == "network" and ts not in net_map:
                continue
            item = {"timestamp": row['timestamp']}

            if device == "_all" or device == "cpu":
                item["cpu_usage"] = row.get('cpu_usage', 0)
                item["cpu_cores_usage"] = cpu_core_map.get(ts, [])
            if device == "_all" or device == "memory":
                item["memory_total"] = memory_total
                item["memory_used"] = row.get('memory_used', 0)
            if device == "_all" or device == "disk_io":
                item["disk_io_read_bytes"] = row.get('disk_io_read', 0)
                item["disk_io_write_bytes"] = row.get('disk_io_write', 0)
            if device == "_all" or device == "network":
                item["network_usage"] = net_map.get(ts, [])
            if device == "_all" or device == "loadavg":
                item["system_loadavg"] = {
                    "processor_count": processor_count,
                    "one_minute": row.get('loadavg_1m', 0),
                    "five_minute": row.get('loadavg_5m', 0),
                    "fifteen_minute": row.get('loadavg_15m', 0),
                }
            if device == "_all" or device == "accelerator":
                item["accelerator_usage"] = accelerator_map.get(ts, [])
            result.append(item)

        return result


_HOUR_MS = 3_600_000


def _select_downsample_interval(start_ms: int, end_ms: int) -> tuple[str | None, int | None]:
    """按查询跨度选择降采样时间桶，目标每序列 ~200–400 点。

    Args:
        start_ms: 窗口起始毫秒时间戳。
        end_ms: 窗口结束毫秒时间戳。

    Returns:
        ``(TDengine INTERVAL 字符串, 降级表桶宽毫秒)``；短跨度返回 ``(None, None)``。
    """
    span_ms = max(0, int(end_ms) - int(start_ms))
    if span_ms <= 2 * _HOUR_MS:
        return None, None
    if span_ms <= 12 * _HOUR_MS:
        return "1m", 60_000
    if span_ms <= 48 * _HOUR_MS:
        return "5m", 300_000
    if span_ms <= 7 * 24 * _HOUR_MS:
        return "30m", 1_800_000
    return "2h", 7_200_000


def _parse_to_ms(time_str: str | int | float) -> int:
    """把时间参数解析为 Unix 毫秒。

    接受毫秒整数（调用方已换算好的窗口边界）与可解析的 ISO 字符串两种
    形态；ISO 字符串优先走 C 级 ``datetime.fromisoformat`` 快速路径。

    Args:
        time_str: 毫秒数值、数字字符串或 ISO 时间字符串。

    Returns:
        正整数 Unix 毫秒时间戳。

    Raises:
        ValueError: 参数为空、布尔、非有限数、非正数或格式非法。
    """
    if isinstance(time_str, bool):
        raise ValueError(f"无效的 TDengine 时间格式: {time_str}")
    if isinstance(time_str, int):
        if time_str <= 0:
            raise ValueError(f"无效的 TDengine 时间格式: {time_str}")
        return time_str
    if isinstance(time_str, float):
        if not math.isfinite(time_str) or time_str <= 0:
            raise ValueError(f"无效的 TDengine 时间格式: {time_str}")
        return int(time_str)
    if not time_str:
        raise ValueError("TDengine 时间参数不能为空")
    text = time_str.strip() if isinstance(time_str, str) else str(time_str).strip()
    if not text:
        raise ValueError("TDengine 时间参数不能为空")
    # 纯数字字符串按毫秒时间戳处理（查询参数经 URL 传递后都是字符串）。
    # 只认 >= 12 位：8 位 "20251114" 这类紧凑日期必须继续走 ISO 解析，
    # 否则会被当成 1970 年的毫秒数，静默把窗口挪到 55 年前。
    if text.isdigit() and len(text) >= 12:
        value = int(text)
        if value <= 0:
            raise ValueError(f"无效的 TDengine 时间格式: {text}")
        return value
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        try:
            return datetime_to_unix_milliseconds(text)
        except ValueError as exc:
            raise ValueError(f"无效的 TDengine 时间格式: {text}") from exc
    if parsed.tzinfo is None:
        from django.utils import timezone as dj_timezone

        parsed = parsed.replace(tzinfo=dj_timezone.get_default_timezone())
    return int(parsed.timestamp() * 1000)


def _ms_to_datetime(ms) -> str:
    """将毫秒时间戳或 ISO 时间字符串规约为 UTC ISO 8601 字符串。

    Args:
        ms: 毫秒时间戳或可解析的时间字符串。

    Returns:
        UTC ISO 8601 字符串；为空或转换失败时返回空串。
    """
    if not ms:
        return ''
    try:
        if isinstance(ms, str):
            dt = parse_datetime_as_aware(ms)
            return dt.astimezone(datetime_timezone.utc).isoformat() if dt else ''
        dt = datetime.fromtimestamp(ms / 1000, tz=datetime_timezone.utc)
        return dt.isoformat()
    except Exception:
        return ''


def _accelerator_id(item: dict) -> str:
    """从加速器上报字典提取或合成稳定标识。

    Args:
        item: 加速器样本字典。

    Returns:
        加速器唯一标识字符串。
    """
    for key in ('uuid', 'id'):
        value = item.get(key)
        if value:
            return str(value)
    vendor = str(item.get('vendor') or 'unknown')
    kind = str(item.get('type') or 'accelerator')
    index = item.get('index', 0)
    return f"{vendor}_{kind}_{index}"


def _disk_subtable_suffix(fingerprint: str) -> str:
    """把设备指纹转成合法子表后缀。

    指纹是 32 位十六进制，但允许调用方传入任意字符串，因此统一做字符白名单
    与哈希兜底，避免把非法字符拼进 SQL 标识符。

    Args:
        fingerprint: 磁盘设备指纹字符串。

    Returns:
        安全且带 SHA-1 短摘要的子表后缀。
    """
    safe = re.sub(r"[^A-Za-z0-9_]", "_", str(fingerprint or ""))[:48]
    if not safe:
        safe = "unknown"
    digest = hashlib.sha1(str(fingerprint or "").encode("utf-8"), usedforsecurity=False).hexdigest()[:8]
    return f"{safe}_{digest}"


def _sql_number(value, number_type: str = 'DOUBLE') -> str:
    """把数值安全转为 SQL 字面量，非有限值一律写 NULL。

    TDengine 不接受 ``nan`` / ``inf`` 字面量，一条坏样本会让整批 INSERT
    失败；这里统一降级为 NULL，避免单点噪声连累整批数据。

    Args:
        value: 待格式化的数值。
        number_type: 目标 SQL 数值类型（``INT``、``BIGINT`` 或 ``DOUBLE``）。

    Returns:
        数值 SQL 字面量字符串或 ``"NULL"``。
    """
    if value is None:
        return "NULL"
    try:
        number = float(value)
    except (TypeError, ValueError):
        return "NULL"
    if not math.isfinite(number):
        return "NULL"
    if number_type in {'BIGINT', 'INT'}:
        return str(int(number))
    return str(number)
