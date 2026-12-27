import hashlib
from collections import OrderedDict

from src.apps.tdengine.client import TDengineClient, tdengine_client
from src.apps.tdengine.exceptions import TDengineConnectionError, TDengineQueryError, TDengineSchemaError
from src.util.cache_keys import (
    TD_SUBTABLE_NODE_USAGE, TD_SUBTABLE_NODE_CPU_CORE, TD_SUBTABLE_NODE_NETWORK,
    TD_SUBTABLE_NODE_ACCELERATOR, TD_SUBTABLE_NODE_ACCELERATOR_PROCESS,
    TD_SUBTABLE_NODE_DISK_HEALTH,
    TD_SUBTABLE_PLUGIN_METRIC,
)
from src.util.logger import Log

_SUBTABLE_MAX_CACHE = 10000
_SUBTABLE_CREATED: OrderedDict[str, None] = OrderedDict()
PLUGIN_METRIC_SAMPLES_TABLE = 'st_plugin_metric_samples'
PLUGIN_METRIC_COLUMNS = (
    'ts, plugin_id, project_id, `stream`, entity_id, metric_name, sequence, '
    'numeric_value, source, `partition`'
)

_STABLE_DEFINITIONS = {
    'st_node_usage': {
        'sql': (
            "CREATE STABLE IF NOT EXISTS st_node_usage ("
            "ts TIMESTAMP, "
            "cpu_usage BIGINT, "
            "memory_used BIGINT, "
            "swap_used BIGINT, "
            "disk_io_read BIGINT, "
            "disk_io_write BIGINT, "
            "loadavg_1m DOUBLE, "
            "loadavg_5m DOUBLE, "
            "loadavg_15m DOUBLE"
            ") TAGS (node_uuid NCHAR(36))"
        ),
        'subtable_prefix': f'{TD_SUBTABLE_NODE_USAGE}_',
        'tag_template': "(node_uuid)",
    },
    'st_node_cpu_core': {
        'sql': (
            "CREATE STABLE IF NOT EXISTS st_node_cpu_core ("
            "ts TIMESTAMP, "
            "usage DOUBLE"
            ") TAGS (node_uuid NCHAR(36), core_index INT)"
        ),
        'subtable_prefix': f'{TD_SUBTABLE_NODE_CPU_CORE}_',
        'tag_template': "(node_uuid, core_index)",
    },
    'st_node_network': {
        'sql': (
            "CREATE STABLE IF NOT EXISTS st_node_network ("
            "ts TIMESTAMP, "
            "bytes_sent BIGINT, "
            "bytes_recv BIGINT"
            ") TAGS (node_uuid NCHAR(36), port_name NCHAR(50))"
        ),
        'subtable_prefix': f'{TD_SUBTABLE_NODE_NETWORK}_',
        'tag_template': "(node_uuid, port_name)",
    },
    'st_node_accelerator': {
        'sql': (
            "CREATE STABLE IF NOT EXISTS st_node_accelerator ("
            "ts TIMESTAMP, "
            "usage DOUBLE, "
            "memory_total BIGINT, "
            "memory_used BIGINT, "
            "memory_usage DOUBLE, "
            "temperature DOUBLE, "
            "power DOUBLE, "
            "device_index INT"
            ") TAGS ("
            "node_uuid NCHAR(36), "
            "accelerator_id NCHAR(80), "
            "accelerator_type NCHAR(20), "
            "vendor NCHAR(50), "
            "name NCHAR(120)"
            ")"
        ),
        'subtable_prefix': f'{TD_SUBTABLE_NODE_ACCELERATOR}_',
        'tag_template': "(node_uuid, accelerator_id, accelerator_type, vendor, name)",
    },
    'st_node_accelerator_process': {
        'sql': (
            "CREATE STABLE IF NOT EXISTS st_node_accelerator_process ("
            "ts TIMESTAMP, "
            "gpu_mem_used_bytes BIGINT, "
            "sm_util_pct DOUBLE, "
            "enc_util_pct DOUBLE, "
            "dec_util_pct DOUBLE, "
            "job_id_hint NCHAR(128)"
            ") TAGS ("
            "node_uuid NCHAR(36), "
            "accelerator_id NCHAR(80), "
            "pid INT, "
            "container_id NCHAR(128), "
            "process_start_time_ns BIGINT"
            ") KEEP 7d"
        ),
        'subtable_prefix': f'{TD_SUBTABLE_NODE_ACCELERATOR_PROCESS}_',
        'tag_template': "(node_uuid, accelerator_id, pid, container_id, process_start_time_ns)",
    },
    'st_node_disk_health': {
        # 磁盘温度与寿命的趋势族；按设备指纹而不是设备名打标签，
        # 这样重启或换插槽后曲线仍连续。
        'sql': (
            "CREATE STABLE IF NOT EXISTS st_node_disk_health ("
            "ts TIMESTAMP, "
            "temperature_c INT, "
            "wear_level_percent INT, "
            "power_on_hours BIGINT, "
            "reallocated_sectors BIGINT, "
            "status_code INT"
            ") TAGS ("
            "node_uuid NCHAR(36), "
            "device_fingerprint NCHAR(128)"
            ") KEEP 180d"
        ),
        'subtable_prefix': f'{TD_SUBTABLE_NODE_DISK_HEALTH}_',
        'tag_template': "(node_uuid, device_fingerprint)",
    },
    'st_api_call_count': {
        # 每个 API 路径是一个稳定的子表，避免把同一分钟的不同路径写进
        # 同一个以 timestamp 为主键的普通表而互相覆盖。
        'sql': (
            "CREATE STABLE IF NOT EXISTS st_api_call_count ("
            "ts TIMESTAMP, "
            "`count` BIGINT"
            ") TAGS (path NCHAR(256))"
        ),
        'subtable_prefix': 'd_api_call_count_',
        'tag_template': "(path)",
    },
    'st_plugin_metric': {
        'sql': (
            "CREATE STABLE IF NOT EXISTS st_plugin_metric ("
            "ts TIMESTAMP, "
            "metric_name NCHAR(160), "
            "sequence BIGINT, "
            "numeric_value DOUBLE, "
            "source NCHAR(32), "
            "`partition` INT"
            ") TAGS ("
            "plugin_id NCHAR(100), "
            "project_id NCHAR(128), "
            "`stream` NCHAR(80), "
            "entity_id NCHAR(128)"
            ")"
        ),
        'subtable_prefix': f'{TD_SUBTABLE_PLUGIN_METRIC}_',
        'tag_template': "(plugin_id, project_id, stream, entity_id)",
    },
}
_legacy_metric_definition = _STABLE_DEFINITIONS['st_plugin_metric']
_STABLE_DEFINITIONS[PLUGIN_METRIC_SAMPLES_TABLE] = {
    **_legacy_metric_definition,
    'sql': _legacy_metric_definition['sql'].replace('st_plugin_metric (', f'{PLUGIN_METRIC_SAMPLES_TABLE} (').replace(
        'ts TIMESTAMP, ', 'ts TIMESTAMP, sample_key VARCHAR(64) PRIMARY KEY, ',
    ),
    'subtable_prefix': f'{TD_SUBTABLE_PLUGIN_METRIC}_samples_',
}


async def ensure_stables(*, client: TDengineClient | None = None) -> None:
    """建好超级表并补齐新增列（幂等）。

    Args:
        client: 可选的 TDengine 客户端实例；缺省使用全局 ``tdengine_client``。

    Raises:
        TDengineConnectionError: TDengine 不可达——原样上抛，让上层降级。
        TDengineSchemaError: DDL 语法/权限类错误。
    """
    client = client if client is not None else tdengine_client
    for name, defn in _STABLE_DEFINITIONS.items():
        try:
            await client.aexecute(defn['sql'])
            Log.debug(f"TDengine: 超级表 {name} 已就绪")
        except TDengineConnectionError:
            # 连接类失败必须保留原始类型，否则上层无法区分"不可达"与"DDL 错误"，
            # 降级判定会失效。
            raise
        except TDengineQueryError as e:
            if name == PLUGIN_METRIC_SAMPLES_TABLE:
                Log.warning(f"TDengine 插件指标样本表未就绪: {e}")
                continue
            raise TDengineSchemaError(f"创建超级表 {name} 失败: {e}") from e
        except Exception as e:
            raise TDengineSchemaError(f"创建超级表 {name} 失败: {e}")
    try:
        columns = await client.aquery("DESCRIBE st_node_accelerator")
        if not any(row.get('field') == 'device_index' for row in columns):
            await client.aexecute(
                "ALTER STABLE st_node_accelerator ADD COLUMN device_index INT"
            )
    except TDengineConnectionError:
        raise
    except Exception as e:
        raise TDengineSchemaError(f"升级超级表 st_node_accelerator 失败: {e}")


def invalidate_subtable_cache() -> None:
    """清空进程级子表创建缓存。

    库被 DROP / 容器重建后，``_SUBTABLE_CREATED`` 里记的"已创建"全部失效；
    不清空则 ``ensure_subtable`` 会一直短路返回，DDL 永不再发，写入持续
    失败且不会自愈。由 ``TDengineClient._forget_initialization_if_schema_lost``
    在检测到 schema 丢失类错误时调用。
    """
    _SUBTABLE_CREATED.clear()
    Log.info("TDengine 子表创建缓存已清空（schema 丢失后重建）")


def _subtable_key(stable: str, subtable_name: str) -> str:
    """生成子表创建缓存的唯一键。

    Args:
        stable: 超级表名称。
        subtable_name: 子表名称。

    Returns:
        形如 ``"<stable>:<subtable_name>"`` 的缓存键。
    """
    return f"{stable}:{subtable_name}"


async def ensure_subtable(stable: str, subtable_name: str, tags_sql: str):
    """确保指定超级表下的子表已存在，并写入进程级缓存。

    Args:
        stable: 超级表名称。
        subtable_name: 子表名称。
        tags_sql: 已转义的 ``TAGS (...)`` SQL 片段。

    Raises:
        TDengineConnectionError: TDengine 连接不可用。
        TDengineSchemaError: 超级表未定义或创建子表失败。
    """
    key = _subtable_key(stable, subtable_name)
    if key in _SUBTABLE_CREATED:
        return
    defn = _STABLE_DEFINITIONS.get(stable)
    if not defn:
        raise TDengineSchemaError(f"未知超级表: {stable}")
    sql = f"CREATE TABLE IF NOT EXISTS {subtable_name} USING {stable} TAGS {tags_sql}"
    try:
        await tdengine_client.aexecute(sql)
        _SUBTABLE_CREATED[key] = None
        if len(_SUBTABLE_CREATED) > _SUBTABLE_MAX_CACHE:
            _SUBTABLE_CREATED.popitem(last=False)
    except TDengineConnectionError:
        # 连接类失败必须保留原始类型：调用方靠它区分「服务不可达（应降级）」
        # 与「DDL 语法错误」。包成 TDengineSchemaError 会让降级判定失效。
        raise
    except Exception as e:
        raise TDengineSchemaError(f"创建子表 {subtable_name} 失败: {e}")


async def ensure_node_subtables(node_uuid: str):
    """确保节点使用率子表已存在。

    Args:
        node_uuid: 节点 UUID。
    """
    uuid_safe = str(node_uuid).replace('-', '_')
    subtable_name = f"{TD_SUBTABLE_NODE_USAGE}_{uuid_safe}"
    await ensure_subtable(
        'st_node_usage',
        subtable_name,
        f"('{_escape_tag(str(node_uuid)[:36])}')",
    )


async def ensure_cpu_core_subtable(node_uuid: str, core_index: int):
    """确保节点指定 CPU 核心的子表已存在。

    Args:
        node_uuid: 节点 UUID。
        core_index: CPU 核心序号。
    """
    uuid_safe = str(node_uuid).replace('-', '_')
    subtable_name = f"{TD_SUBTABLE_NODE_CPU_CORE}_{uuid_safe}_{core_index}"
    await ensure_subtable(
        'st_node_cpu_core',
        subtable_name,
        f"('{_escape_tag(str(node_uuid)[:36])}', {int(core_index)})",
    )


def _network_port_identifier(port_name: str) -> str:
    """将网卡名称规范化为安全的 SQL 标识符片段。

    Args:
        port_name: 原始网卡名。

    Returns:
        仅含字母、数字和下划线的网卡标识符；为空时回退为 ``'unknown'``。
    """
    port_safe = str(port_name).replace('.', '_').replace('-', '_').replace(' ', '_')[:40]
    return ''.join(ch if ch.isalnum() or ch == '_' else '_' for ch in port_safe).strip('_') or 'unknown'


def network_subtable_name(node_uuid: str, port_name: str) -> str:
    """以原始网卡名区分规范化后同名的网卡。

    Args:
        node_uuid: 节点 UUID。
        port_name: 原始网卡名。

    Returns:
        带 SHA-256 短摘要的确定性子表名。
    """
    uuid_safe = str(node_uuid).replace('-', '_')
    digest = hashlib.sha256(port_name.encode()).hexdigest()[:16]
    return f"{TD_SUBTABLE_NODE_NETWORK}_{uuid_safe}_{_network_port_identifier(port_name)}_{digest}"


async def ensure_network_subtable(node_uuid: str, port_name: str):
    """确保节点指定网卡的流量子表已存在。

    Args:
        node_uuid: 节点 UUID。
        port_name: 原始网卡名。
    """
    subtable_name = network_subtable_name(node_uuid, port_name)
    await ensure_subtable(
        'st_node_network',
        subtable_name,
        f"('{_escape_tag(str(node_uuid)[:36])}', '{_escape_tag(str(port_name)[:50])}')",
    )


def _safe_identifier(value: str, max_length: int = 60) -> str:
    """将任意文本清洗为安全且长度有界的 SQL 标识符片段。

    Args:
        value: 原始标识文本。
        max_length: 返回字符串的最大长度。

    Returns:
        仅含字母、数字与下划线的截断标识符；为空时回退为 ``'unknown'``。
    """
    safe = ''.join(ch if ch.isalnum() else '_' for ch in str(value))
    safe = safe.strip('_') or 'unknown'
    return safe[:max_length]


def _escape_tag(value: str) -> str:
    """转义 TDengine 标签字符串中的单引号。

    Args:
        value: 原始标签值。

    Returns:
        单引号按 SQL 标准双写转义后的字符串。
    """
    return str(value).replace("'", "''")


def accelerator_subtable_name(node_uuid: str, accelerator_id: str) -> str:
    """以原始加速器标识派生稳定的遥测子表名。

    Args:
        node_uuid: 节点 UUID。
        accelerator_id: 加速器唯一标识。

    Returns:
        带 SHA-256 短摘要的确定性子表名。
    """
    uuid_safe = str(node_uuid).replace('-', '_')
    digest = hashlib.sha256(accelerator_id.encode()).hexdigest()[:16]
    return f'{TD_SUBTABLE_NODE_ACCELERATOR}_{uuid_safe}_{_safe_identifier(accelerator_id, 60)}_{digest}'


async def ensure_accelerator_subtable(
        node_uuid: str,
        accelerator_id: str,
        accelerator_type: str = '',
        vendor: str = '',
        name: str = '',
):
    """确保节点指定加速器的遥测子表已存在。

    Args:
        node_uuid: 节点 UUID。
        accelerator_id: 加速器唯一标识。
        accelerator_type: 加速器类型标签。
        vendor: 厂商标签。
        name: 设备名称标签。
    """
    subtable_name = accelerator_subtable_name(node_uuid, accelerator_id)
    await ensure_subtable(
        'st_node_accelerator',
        subtable_name,
        (
            f"('{_escape_tag(str(node_uuid)[:36])}', "
            f"'{_escape_tag(str(accelerator_id)[:80])}', "
            f"'{_escape_tag(str(accelerator_type)[:20])}', "
            f"'{_escape_tag(str(vendor)[:50])}', "
            f"'{_escape_tag(str(name)[:120])}')"
        ),
    )


def per_process_gpu_subtable_name(
        node_uuid: str,
        accelerator_id: str,
        pid: int,
        process_start_time_ns: int,
) -> str:
    """派生按进程加速器采样的确定性子表名。

    Args:
        node_uuid: 节点 UUID。
        accelerator_id: 加速器唯一标识。
        pid: 进程 ID。
        process_start_time_ns: 进程启动时间戳（纳秒），用于区分 PID 复用。

    Returns:
        带 SHA-1 短摘要的子表名。
    """
    uuid_safe = _safe_identifier(str(node_uuid).replace('-', '_'), 48)
    accelerator_safe = _safe_identifier(accelerator_id, 40)
    raw = f"{node_uuid}:{accelerator_id}:{int(pid)}:{int(process_start_time_ns)}"
    digest = hashlib.sha1(raw.encode("utf-8"), usedforsecurity=False).hexdigest()[:12]
    return (
        f"{TD_SUBTABLE_NODE_ACCELERATOR_PROCESS}_"
        f"{uuid_safe}_{accelerator_safe}_{int(pid)}_{digest}"
    )


async def ensure_accelerator_process_subtable(
        node_uuid: str,
        accelerator_id: str,
        pid: int,
        container_id: str = '',
        process_start_time_ns: int = 0,
):
    """确保按进程加速器采样子表已存在。

    Args:
        node_uuid: 节点 UUID。
        accelerator_id: 加速器唯一标识。
        pid: 进程 ID。
        container_id: 容器 ID 标签。
        process_start_time_ns: 进程启动时间戳（纳秒）。
    """
    subtable_name = per_process_gpu_subtable_name(
        node_uuid=node_uuid,
        accelerator_id=accelerator_id,
        pid=pid,
        process_start_time_ns=process_start_time_ns,
    )
    await ensure_subtable(
        'st_node_accelerator_process',
        subtable_name,
        (
            f"('{_escape_tag(str(node_uuid)[:36])}', "
            f"'{_escape_tag(str(accelerator_id)[:80])}', "
            f"{int(pid)}, "
            f"'{_escape_tag(str(container_id)[:128])}', "
            f"{int(process_start_time_ns)})"
        ),
    )


def plugin_metric_subtable_name(
    plugin_id: str,
    project_id: str,
    stream: str,
    entity_id: str,
) -> str:
    """返回由通用插件指标标签派生的稳定子表名。

    Args:
        plugin_id: 插件 ID。
        project_id: 项目 ID。
        stream: 数据流标识。
        entity_id: 实体 ID。

    Returns:
        带 SHA-1 短摘要的插件指标子表名。
    """
    plugin_safe = _safe_identifier(plugin_id, 32)
    raw = f'{plugin_id}:{project_id}:{stream}:{entity_id}'
    digest = hashlib.sha1(raw.encode('utf-8'), usedforsecurity=False).hexdigest()[:16]
    return f'{TD_SUBTABLE_PLUGIN_METRIC}_samples_{plugin_safe}_{digest}'


async def ensure_plugin_metric_subtable(
    plugin_id: str,
    project_id: str,
    stream: str,
    entity_id: str,
) -> None:
    """确保调用插件的通用指标子表存在。

    Args:
        plugin_id: 插件 ID。
        project_id: 项目 ID。
        stream: 数据流标识。
        entity_id: 实体 ID。
    """
    subtable_name = plugin_metric_subtable_name(plugin_id, project_id, stream, entity_id)
    await ensure_subtable(
        PLUGIN_METRIC_SAMPLES_TABLE,
        subtable_name,
        (
            f"('{_escape_tag(str(plugin_id)[:100])}', "
            f"'{_escape_tag(str(project_id)[:128])}', "
            f"'{_escape_tag(str(stream)[:80])}', "
            f"'{_escape_tag(str(entity_id)[:128])}')"
        ),
    )


def get_stable_definition(stable: str) -> dict | None:
    """获取指定超级表的定义字典。

    Args:
        stable: 超级表名称。

    Returns:
        包含 SQL 与标签模板的定义字典；未知超级表返回 None。
    """
    return _STABLE_DEFINITIONS.get(stable)


def get_known_super_tables() -> tuple[str, ...]:
    """返回所有已注册超级表的排序元组。

    Returns:
        按名称升序排列的超级表名元组。
    """
    return tuple(sorted(_STABLE_DEFINITIONS.keys()))
