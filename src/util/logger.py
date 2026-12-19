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

    runserver 进程（``manage.py runserver``，含 DEBUG 自动重载的主/子进程）
    使用按进程实例独立的文件名 ``logs/{日期}.{pid}.log``：旧 runserver 实例
    的日志在重启后不再被新实例覆盖或混写，便于按进程实例回溯崩溃现场
    （见 F-P16-3）。非 runserver 进程（migrate / pytest / worker / scheduler
    等）保持共享的 ``logs/{日期}.log``，行为不变。

    判定依据是 ``sys.argv`` 是否含 ``runserver``：``manage.py`` 入口在调用
    Django 前已可判断，且 makemigrations/migrate 子进程 argv 不含
    ``runserver``，不会误判为 runserver。

    已知限制（继承自原共享文件设计，非本切片新引入）：Loguru
    ``retention`` 锚定传入 sink 的精确路径，故 30 天清理仅对「同 pid 同日」
    文件生效，跨 pid/跨日的 ``.log`` 文件不会自动清理——由
    :func:`_sweep_expired_logs` 在每次进程启动时按目录补齐。
    """
    date_str = time.strftime(LOG_DATE_FORMAT, time.localtime())
    if RUNSERVER_ARGV_MARKER in sys.argv:
        return f"{LOG_DIR}/{date_str}.{os.getpid()}.log"
    return f"{LOG_DIR}/{date_str}.log"


def resolve_log_level() -> str:
    """解析生效的日志等级（LOG_LEVEL 环境变量，大小写不敏感）。

    非法值回退 :data:`DEFAULT_LOG_LEVEL` 且只告警一次，避免配置拼写错误
    让日志系统以非预期等级静默运行或整个进程启动失败。
    :mod:`Tenon.settings` 亦复用本函数让 stdlib root 等级与
    Loguru sink 保持同口径。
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
    """解析正整数环境变量；未设置或非法值回退默认值。"""
    raw = os.getenv(env_name, '').strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        return default
    return value if value > 0 else default


def resolve_log_max_file_bytes() -> int:
    """解析单日志文件最大字节数（默认 50 MB）。"""
    return _resolve_positive_int_env(LOG_MAX_FILE_BYTES_ENV, DEFAULT_LOG_MAX_FILE_BYTES)


def resolve_log_max_total_bytes() -> int:
    """解析日志目录/轮换归档总容量上限字节数（默认 500 MB）。"""
    return _resolve_positive_int_env(LOG_MAX_TOTAL_BYTES_ENV, DEFAULT_LOG_MAX_TOTAL_BYTES)


def _make_log_rotation(max_bytes: int):
    """构建「单文件大小上限 + 午夜跨日」组合轮换判定函数。"""
    state: dict[str, object] = {'last_date': None}

    def _should_rotate(message, file) -> bool:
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
    """按保留天数与总字节数上限裁剪日志文件列表，返回实际删除的路径。"""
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
    """构建「按天 + 按总容量」组合保留策略，防止高频轮换撑爆磁盘。"""
    def _retention(logs: list[str]) -> None:
        _prune_log_paths(logs, days=days, max_total_bytes=max_total_bytes)

    return _retention


def _sweep_expired_logs(
    days: int = LOG_RETENTION_DAYS,
    *,
    log_dir: str = LOG_DIR,
    max_total_bytes: int | None = None,
) -> list[str]:
    """启动时按 mtime 和总容量上限清理日志目录中的 ``.log`` 文件。

    Loguru 的 retention 只锚定本进程传入的精确 sink 路径：runserver 的
    ``logs/{日期}.{pid}.log`` 一旦换 pid/跨日，旧文件就永远不会被自动清理。
    这里按目录补齐同一保留期与总容量上限（默认与 sink 一致），并在目录不存在时安全返回。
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
    """为处于插件执行上下文或插件模块中的日志自动补齐 extra['plugin_id']。"""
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
    """主日志文件过滤器：插件日志仅保留 ERROR 及以上，INFO/DEBUG/WARNING 彻底分离。"""
    if record["extra"].get("plugin_id"):
        return record["level"].no >= 40
    return True


def _plugin_file_log_filter(record) -> bool:
    """插件分离日志 sink 过滤器：仅接收携带合法 plugin_id 的日志。"""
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
