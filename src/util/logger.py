import glob
import os
import sys
import time
from pathlib import Path

from loguru import logger as Log

# 文件日志目录（基于仓库根解析的绝对路径，不随进程工作目录变化）。
LOG_DIR = str(Path(__file__).resolve().parents[2] / 'logs')
# Loguru 文件 sink 的日期命名格式。
LOG_DATE_FORMAT = '%Y-%m-%d'
# manage.py runserver 入口标记：进程 argv 含该词即为 runserver 进程实例。
RUNSERVER_ARGV_MARKER = 'runserver'
# 日志保留天数：与文件 sink 的 retention / 目录清扫共用同一口径。
LOG_RETENTION_DAYS = 30
# 单日志文件大小上限（字节）：防止异常高频日志导致单文件无限膨胀撑爆磁盘。
LOG_MAX_FILE_BYTES_ENV = 'LOG_MAX_FILE_BYTES'
DEFAULT_LOG_MAX_FILE_BYTES = 50 * 1024 * 1024  # 50 MB
# 日志总容量上限（字节）：与单文件轮换配合，防止高频轮换切出海量文件写满磁盘。
LOG_MAX_TOTAL_BYTES_ENV = 'LOG_MAX_TOTAL_BYTES'
DEFAULT_LOG_MAX_TOTAL_BYTES = 500 * 1024 * 1024  # 500 MB
# 可选的日志等级（从低到高），用于校验 LOG_LEVEL 环境变量。
_VALID_LOG_LEVELS = ('TRACE', 'DEBUG', 'INFO', 'SUCCESS', 'WARNING', 'ERROR', 'CRITICAL')
# 日志等级读取的环境变量名；未设置或非法值时回退 INFO。
LOG_LEVEL_ENV = 'LOG_LEVEL'
# 默认日志等级：文件与控制台同口径，DEBUG 默认不进控制台——高频协议追踪类
# debug 由 LOG_LEVEL=DEBUG 显式开启，避免 production/dev 控制台被刷屏。
DEFAULT_LOG_LEVEL = 'INFO'
# 等级规范化只在 import 时告警一次，提示拼错的环境变量值而不是静默吞掉。
_LEVEL_WARNING_EMITTED = False


def _log_file_name() -> str:
    """计算 Loguru 文件 sink 的目标日志文件名。

    runserver 进程使用按进程实例独立的文件名 ``logs/{日期}.{pid}.log``，避免
    重启后覆盖或混写旧实例日志；其余进程保持共享的 ``logs/{日期}.log``。
    跨 pid/跨日旧文件由 ``_sweep_expired_logs`` 在进程启动时清理。

    Returns:
        目标日志文件绝对路径字符串。
    """
    date_str = time.strftime(LOG_DATE_FORMAT, time.localtime())
    if RUNSERVER_ARGV_MARKER in sys.argv:
        return f"{LOG_DIR}/{date_str}.{os.getpid()}.log"
    return f"{LOG_DIR}/{date_str}.log"


def resolve_log_level() -> str:
    """解析生效的日志等级（读取 ``LOG_LEVEL`` 环境变量，大小写不敏感）。

    非法值回退至 ``DEFAULT_LOG_LEVEL`` 且仅告警一次。``Tenon.settings`` 同样
    复用此函数以保持标准库与 Loguru 日志等级一致。

    Returns:
        有效的 Loguru 日志等级名称。
    """
    global _LEVEL_WARNING_EMITTED
    value = os.getenv(LOG_LEVEL_ENV, '').strip().upper()
    if not value:
        return DEFAULT_LOG_LEVEL
    if value in _VALID_LOG_LEVELS:
        return value
    if not _LEVEL_WARNING_EMITTED:
        _LEVEL_WARNING_EMITTED = True
        Log.error(
            f"无效的 {LOG_LEVEL_ENV}={value!r}，回退到 {DEFAULT_LOG_LEVEL}"
            f"（可选值: {', '.join(_VALID_LOG_LEVELS)}）"
        )
    return DEFAULT_LOG_LEVEL


def _resolve_positive_int_env(env_name: str, default: int) -> int:
    """解析正整数环境变量；未设置或非法值回退默认值。

    Args:
        env_name: 环境变量名称。
        default: 解析失败或非正数时使用的默认值。

    Returns:
        有效的正整数配置值。
    """
    raw = os.getenv(env_name, '').strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        return default
    return value if value > 0 else default


def resolve_log_max_file_bytes() -> int:
    """解析单日志文件最大字节数（默认 50 MB）。

    Returns:
        单文件轮换阈值（字节）。
    """
    return _resolve_positive_int_env(LOG_MAX_FILE_BYTES_ENV, DEFAULT_LOG_MAX_FILE_BYTES)


def resolve_log_max_total_bytes() -> int:
    """解析日志目录与轮换归档总容量上限字节数（默认 500 MB）。

    Returns:
        日志总容量上限（字节）。
    """
    return _resolve_positive_int_env(LOG_MAX_TOTAL_BYTES_ENV, DEFAULT_LOG_MAX_TOTAL_BYTES)


def _make_log_rotation(max_bytes: int):
    """构建“单文件大小上限 + 午夜跨日”组合轮换判定函数。

    Args:
        max_bytes: 单个日志文件允许的最大字节数。

    Returns:
        供 Loguru sink 使用的轮换判定回调函数。
    """
    state: dict[str, object] = {'last_date': None}

    def _should_rotate(message, file) -> bool:
        """判断写入当前日志消息前是否应触发文件轮换。

        Args:
            message: Loguru 格式化后的日志消息对象。
            file: 当前打开的日志文件句柄。

        Returns:
            跨日或超出大小上限时返回 ``True``，否则返回 ``False``。
        """
        msg_date = message.record['time'].date()
        last_date = state['last_date']
        if last_date is None:
            state['last_date'] = msg_date
        elif msg_date != last_date:
            state['last_date'] = msg_date
            return True
        msg_size = len(str(message).encode('utf-8', errors='replace'))
        return file.tell() + msg_size > max_bytes

    return _should_rotate


def _prune_log_paths(
    paths: list[str],
    *,
    days: int,
    max_total_bytes: int,
    preserve_latest: bool = False,
) -> list[str]:
    """按保留天数与总字节数上限裁剪日志文件列表。

    Args:
        paths: 候选日志文件路径列表。
        days: 最大保留天数。
        max_total_bytes: 保留日志的总字节数上限。
        preserve_latest: 为 True 时始终保留最新的一份日志文件。

    Returns:
        实际被删除的日志文件路径列表。
    """
    removed: list[str] = []
    cutoff = time.time() - days * 86400
    remaining: list[tuple[float, int, str]] = []

    for path in paths:
        try:
            st = os.stat(path)
        except OSError:
            continue
        if st.st_mtime < cutoff:
            try:
                os.remove(path)
                removed.append(path)
            except OSError:
                continue
        else:
            remaining.append((st.st_mtime, st.st_size, path))

    # 按 mtime 从新到旧排序，保留最新的文件直到触达总容量上限。
    remaining.sort(key=lambda item: item[0], reverse=True)
    used_bytes = 0
    for idx, (_mtime, size, path) in enumerate(remaining):
        if preserve_latest and idx == 0:
            used_bytes += size
            continue
        if used_bytes + size > max_total_bytes:
            try:
                os.remove(path)
                removed.append(path)
            except OSError:
                continue
        else:
            used_bytes += size

    return removed


def _make_log_retention(days: int, max_total_bytes: int):
    """构建“按天 + 按总容量”组合保留策略回调函数。

    Args:
        days: 最大保留天数。
        max_total_bytes: 总容量上限（字节）。

    Returns:
        供 Loguru sink 使用的保留策略回调函数。
    """
    def _retention(logs: list[str]) -> None:
        """按配置的天数和容量上限执行日志保留裁剪。

        Args:
            logs: Loguru 传入的归档日志路径列表。
        """
        _prune_log_paths(logs, days=days, max_total_bytes=max_total_bytes)

    return _retention


def _sweep_expired_logs(
    days: int = LOG_RETENTION_DAYS,
    *,
    log_dir: str = LOG_DIR,
    max_total_bytes: int | None = None,
) -> list[str]:
    """启动时按修改时间与总容量上限清理日志目录中的 ``.log`` 文件。

    Args:
        days: 最大保留天数。
        log_dir: 目标日志目录路径。
        max_total_bytes: 可选的总容量上限（字节）；为 ``None`` 时读取环境变量配置。

    Returns:
        实际被移除的过期或超限日志文件路径列表。
    """
    removed: list[str] = []
    budget = resolve_log_max_total_bytes() if max_total_bytes is None else max_total_bytes
    try:
        base = Path(log_dir).resolve()
        # 目录不存在时 glob 返回空列表，循环自然为空、安全返回。
        log_paths = glob.glob(str(base / '*.log'))
        removed = _prune_log_paths(
            log_paths,
            days=days,
            max_total_bytes=budget,
            preserve_latest=True,
        )
    except Exception as exc:
        Log.warning(f"日志目录过期文件清扫失败: {exc}")
    if removed:
        Log.info(f"日志清扫：移除过期或超限日志 {len(removed)} 个")
    return removed


_RESOLVE_ACTIVE_PLUGIN_ID = None


def _plugin_log_patcher(record) -> None:
    """为处于插件执行上下文或插件模块中的日志自动补齐 ``extra['plugin_id']``。

    Args:
        record: Loguru 日志记录字典。
    """
    if record["extra"].get("plugin_id"):
        return
    resolver = _RESOLVE_ACTIVE_PLUGIN_ID
    if resolver is None:
        return
    try:
        plugin_id = resolver(record["name"] or "")
        if plugin_id:
            record["extra"]["plugin_id"] = plugin_id
    except Exception:
        return


def _main_file_log_filter(record) -> bool:
    """主日志文件过滤器：插件日志仅保留 ERROR 及以上级别。

    Args:
        record: Loguru 日志记录字典。

    Returns:
        允许写入主日志文件时返回 ``True``，否则返回 ``False``。
    """
    if record["extra"].get("plugin_id"):
        return record["level"].no >= 40
    return True


def _plugin_file_log_filter(record) -> bool:
    """插件分离日志 sink 过滤器：仅接收携带合法 ``plugin_id`` 的日志。

    Args:
        record: Loguru 日志记录字典。

    Returns:
        属于插件日志时返回 ``True``，否则返回 ``False``。
    """
    return bool(record["extra"].get("plugin_id"))


def _install_log_sinks() -> None:
    """按当前配置的等级装配控制台、主文件与插件分离日志 sink 并清扫过期日志。

    先移除 loguru 内建 default stderr sink（默认 DEBUG，会让开发/生产控制台
    被高频协议追踪类 debug 刷屏），再按 :func:`resolve_log_level` 装配的
    等级重新添加控制台、主文件与插件分离 sink。
    插件日志独立写入 ``logs/plugins/<plugin_id>/<日期>.log``，主日志文件
    仅保留插件 ``ERROR`` 及以上级别，避免插件 INFO/DEBUG/WARNING 污染主日志。
    """
    global _RESOLVE_ACTIVE_PLUGIN_ID
    from src.apps.plugin.core.plugin_logging import (
        get_plugin_log_router,
        resolve_active_plugin_id,
        sweep_expired_plugin_logs,
    )

    _RESOLVE_ACTIVE_PLUGIN_ID = resolve_active_plugin_id

    level = resolve_log_level()
    max_file_bytes = resolve_log_max_file_bytes()
    max_total_bytes = resolve_log_max_total_bytes()
    Log.remove()
    Log.configure(patcher=_plugin_log_patcher)
    Log.add(
        sys.stderr,
        level=level,
        # 控制台与文件 sink 同等级：LOG_LEVEL=DEBUG 时两类输出一并开启，
        # 默认 INFO 时高频 debug 默认不可见，等级语义单一。
    )
    Log.add(
        _log_file_name(),
        level=level,
        filter=_main_file_log_filter,
        rotation=_make_log_rotation(max_file_bytes),
        retention=_make_log_retention(LOG_RETENTION_DAYS, max_total_bytes),
    )
    Log.add(
        get_plugin_log_router(logs_dir=LOG_DIR).write,
        level=level,
        filter=_plugin_file_log_filter,
    )
    _sweep_expired_logs(log_dir=LOG_DIR, max_total_bytes=max_total_bytes)
    sweep_expired_plugin_logs(days=LOG_RETENTION_DAYS, logs_dir=LOG_DIR)
    try:
        from src.apps.plugin.core.crash_dump import sweep_expired_plugin_dumps

        sweep_expired_plugin_dumps(logs_dir=LOG_DIR)
    except Exception:
        pass


_install_log_sinks()
