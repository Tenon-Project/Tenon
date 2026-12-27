"""插件日志读取服务：从分离目录或共享主日志中解析、过滤并脱敏日志条目。"""
import os
import re
from pathlib import Path

from src.apps.plugin.core.plugin_logging import (
    DEFAULT_LOG_DIRECTORY,
    get_plugin_log_dir,
    redact_log_text,
    validate_safe_plugin_id,
)
from src.util.datetime_utils import parse_datetime_as_aware


MAX_LOG_FILES = 4
MAX_BYTES_PER_FILE = 2 * 1024 * 1024
MAX_LOG_ENTRY_CHARS = 20_000
MAX_LOG_RESULTS = 500
VALID_LOG_LEVELS = frozenset({"TRACE", "DEBUG", "INFO", "SUCCESS", "WARNING", "ERROR", "CRITICAL"})

_LOG_LINE_RE = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d+)"
    r"\s+\|\s+(?P<level>[A-Z]+)\s+\|\s+(?P<source>.*?)\s+-\s(?P<message>.*)$"
)


def _read_file_tail(path: Path) -> str:
    """读取日志文件尾部最多 MAX_BYTES_PER_FILE 字节的内容。

    Args:
        path: 日志文件路径。

    Returns:
        解码后的日志尾部文本（非 UTF-8 字节以替换字符处理）。
    """
    with path.open("rb") as log_file:
        log_file.seek(0, os.SEEK_END)
        size = log_file.tell()
        start = max(0, size - MAX_BYTES_PER_FILE)
        log_file.seek(start)
        if start:
            log_file.readline()
        return log_file.read(MAX_BYTES_PER_FILE).decode("utf-8", errors="replace")


def _parse_log_entries(text: str):
    """将日志文本逐条解析为字典，多行消息合并到同一条目。

    Args:
        text: 原始日志文本。

    Yields:
        包含 timestamp、level、source、message 的日志条目字典。
    """
    current = None
    for line in text.splitlines():
        match = _LOG_LINE_RE.match(line)
        if match:
            if current:
                yield current
            current = match.groupdict()
        elif current:
            current["message"] = f"{current['message']}\n{line}"[:MAX_LOG_ENTRY_CHARS]
    if current:
        yield current


def _entry_belongs_to_plugin(entry: dict, plugin_id: str) -> bool:
    """判断日志条目是否归属于指定插件。

    Args:
        entry: 日志条目字典。
        plugin_id: 插件标识。

    Returns:
        条目来源或消息中包含该插件标识时返回 True。
    """
    text = f"{entry.get('source', '')}\n{entry.get('message', '')}"
    markers = (
        f"plugins.{plugin_id}.",
        f"插件 {plugin_id}",
        f"插件: {plugin_id}",
        f"[{plugin_id}]",
        f"[plugin:{plugin_id}]",
        f"plugin={plugin_id}",
        f"plugin_id={plugin_id}",
    )
    return any(marker in text for marker in markers)


def _timestamp_to_iso(timestamp: str) -> str:
    """将日志时间戳转换为 ISO 8601 格式，无法解析时原样返回。

    Args:
        timestamp: 原始时间戳字符串。

    Returns:
        ISO 格式时间戳或原始字符串。
    """
    parsed = parse_datetime_as_aware(timestamp)
    return parsed.isoformat() if parsed is not None else timestamp


def _read_entries_from_files(
    log_files: list[Path],
    *,
    plugin_id: str,
    filter_by_plugin: bool,
    level_filter: str,
) -> list[dict]:
    """从多个日志文件读取条目，按插件归属与日志级别过滤并脱敏。

    Args:
        log_files: 日志文件路径列表。
        plugin_id: 目标插件标识。
        filter_by_plugin: 是否按插件归属过滤。
        level_filter: 日志级别过滤值（空字符串表示不过滤）。

    Returns:
        脱敏后的日志条目字典列表。
    """
    entries = []
    for log_file in log_files:
        try:
            text = _read_file_tail(log_file)
        except OSError:
            continue
        for entry in _parse_log_entries(text):
            if filter_by_plugin and not _entry_belongs_to_plugin(entry, plugin_id):
                continue
            if level_filter and entry["level"].upper() != level_filter:
                continue
            entries.append({
                "timestamp": _timestamp_to_iso(entry["timestamp"]),
                "level": entry["level"],
                "source": redact_log_text(entry["source"]),
                "message": redact_log_text(entry["message"]),
            })
    return entries


def read_plugin_logs(
    plugin_id: str,
    *,
    limit: int = 200,
    level: str = "",
    logs_dir: str | Path | None = None,
) -> list[dict]:
    """读取指定插件日志：优先读取独立分离日志目录，缺失时兼容回退主日志。"""
    safe_id = validate_safe_plugin_id(plugin_id)
    if not safe_id:
        return []
    result_limit = max(1, min(int(limit), MAX_LOG_RESULTS))
    normalized_level = str(level or "").strip().upper()
    if normalized_level not in VALID_LOG_LEVELS:
        normalized_level = ""
    base_dir = Path(logs_dir) if logs_dir is not None else DEFAULT_LOG_DIRECTORY
    if not base_dir.is_dir():
        return []

    # 1. 优先读取按插件分离的独立日志目录 logs/plugins/<plugin_id>/*.log
    try:
        plugin_dir = get_plugin_log_dir(safe_id, base_dir)
    except ValueError:
        return []
    if plugin_dir.is_dir():
        try:
            separated_files = sorted(
                (path for path in plugin_dir.glob("*.log") if path.is_file()),
                key=lambda path: path.stat().st_mtime,
                reverse=True,
            )[:MAX_LOG_FILES]
        except OSError:
            separated_files = []
        if separated_files:
            entries = _read_entries_from_files(
                separated_files,
                plugin_id=safe_id,
                filter_by_plugin=False,
                level_filter=normalized_level,
            )
            entries.sort(key=lambda entry: entry["timestamp"])
            return entries[-result_limit:]

    # 2. 兼容升级前的历史共享主日志 logs/*.log
    try:
        log_files = sorted(
            (path for path in base_dir.glob("*.log") if path.is_file()),
            key=lambda path: path.stat().st_mtime,
            reverse=True,
        )[:MAX_LOG_FILES]
    except OSError:
        return []

    entries = _read_entries_from_files(
        log_files,
        plugin_id=safe_id,
        filter_by_plugin=True,
        level_filter=normalized_level,
    )
    entries.sort(key=lambda entry: entry["timestamp"])
    return entries[-result_limit:]
