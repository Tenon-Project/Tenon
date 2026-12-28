"""插件与宿主共用的系统时区解析工具。"""
from __future__ import annotations

import hashlib
import os
from functools import lru_cache
from datetime import datetime
from pathlib import Path
from zoneinfo import TZPATH, ZoneInfo, ZoneInfoNotFoundError, available_timezones


_ZONEINFO_MARKERS = ("/zoneinfo/", "\\zoneinfo\\")
DEPLOYMENT_TIME_ZONE_ENVIRONMENT_VARIABLE = "TENON_TIME_ZONE"
_DEPLOYMENT_TIME_ZONE = os.getenv(DEPLOYMENT_TIME_ZONE_ENVIRONMENT_VARIABLE)


def _valid_zone_name(value: str | None) -> str | None:
    """校验时区名是否可被 ``ZoneInfo`` 解析。

    Args:
        value: 候选时区名。

    Returns:
        合法时区名；非法或不可解析时返回 ``None``。
    """
    candidate = str(value or "").strip().lstrip(":")
    if not candidate:
        return None
    try:
        ZoneInfo(candidate)
    except ZoneInfoNotFoundError:
        return None
    return candidate


def _canonical_zone_names() -> tuple[str, ...]:
    """从 tzdata 的 ``zone.tab`` 读取规范时区名列表。

    Returns:
        规范时区名元组；无法读取时返回空元组。
    """
    for root in TZPATH:
        zone_tab = Path(root) / "zone.tab"
        try:
            names = tuple(
                line.split("\t")[2]
                for line in zone_tab.read_text(encoding="utf-8").splitlines()
                if line and not line.startswith("#") and len(line.split("\t")) >= 3
            )
        except OSError:
            continue
        if names:
            return names
    return ()


def _zone_name_from_localtime_contents(path: Path) -> str | None:
    """按文件内容哈希在 tzdata 中反查 ``/etc/localtime`` 对应的时区名。

    Args:
        path: localtime 文件路径。

    Returns:
        匹配到的时区名；无法匹配时返回 ``None``。
    """
    try:
        localtime = path.read_bytes()
    except OSError:
        return None
    digest = hashlib.sha256(localtime).digest()
    canonical = _canonical_zone_names()
    candidates = list(canonical)
    candidates.extend(
        name
        for name in sorted(available_timezones())
        if name not in canonical and not name.startswith(("posix/", "right/"))
    )
    for name in candidates:
        for root in TZPATH:
            candidate = Path(root) / name
            try:
                if candidate.stat().st_size != len(localtime):
                    continue
                if hashlib.sha256(candidate.read_bytes()).digest() == digest:
                    return _valid_zone_name(name)
            except OSError:
                continue
    return None


def _zone_name_from_localtime(path: Path = Path("/etc/localtime")) -> str | None:
    """从 ``/etc/localtime`` 解析系统时区名（先看路径，再按内容反查）。

    Args:
        path: localtime 文件路径，默认 ``/etc/localtime``。

    Returns:
        解析出的时区名；无法解析时返回 ``None``。
    """
    try:
        resolved = str(path.resolve())
    except OSError:
        return None
    for marker in _ZONEINFO_MARKERS:
        if marker in resolved:
            return _valid_zone_name(resolved.split(marker, 1)[1])
    return _zone_name_from_localtime_contents(path)


def resolve_system_time_zone() -> str:
    """返回系统 IANA 时区，允许部署显式覆盖。"""
    # Django 在导入项目 settings 前会写入其全局默认 TZ，不能将其作为部署配置。
    # 环境读取必须发生在解析时，避免测试/嵌入式运行时在模块导入后设置的显式配置
    # 被 import-time 快照吞掉；模块常量仍保留为无法读取环境的插件运行时的回退。
    configured_time_zone = os.getenv(
        DEPLOYMENT_TIME_ZONE_ENVIRONMENT_VARIABLE,
        _DEPLOYMENT_TIME_ZONE or "",
    )
    for configured in (configured_time_zone, _zone_name_from_localtime()):
        zone_name = _valid_zone_name(configured)
        if zone_name:
            return zone_name
    try:
        timezone_file_value = Path("/etc/timezone").read_text(encoding="utf-8").strip()
    except OSError:
        timezone_file_value = ""
    return _valid_zone_name(timezone_file_value) or "UTC"


@lru_cache(maxsize=1)
def system_time_zone() -> ZoneInfo:
    """返回缓存的系统时区对象（进程内只解析一次）。"""
    return ZoneInfo(resolve_system_time_zone())


# 插件运行时无法读取宿主环境变量或时区文件，导入本模块即触发热身。
system_time_zone()


def ensure_aware_datetime(value: datetime) -> datetime:
    """确保 ``datetime`` 带时区信息；无偏移时按系统时区补齐。

    Args:
        value: 待检查的 ``datetime``。

    Returns:
        带时区信息的 ``datetime``。
    """
    return value if value.tzinfo is not None else value.replace(tzinfo=system_time_zone())


def parse_datetime_value(value: object) -> datetime | None:
    """解析宿主 DTO 中的 datetime 值，并按系统时区解释无偏移旧值。"""
    if isinstance(value, datetime):
        return ensure_aware_datetime(value)
    if not isinstance(value, str) or not (text := value.strip()):
        return None
    if text.endswith("Z"):
        text = f"{text[:-1]}+00:00"
    try:
        return ensure_aware_datetime(datetime.fromisoformat(text))
    except ValueError:
        return None


def system_now() -> datetime:
    """返回按系统时区解释的当前带时区时间。"""
    return datetime.now(system_time_zone())
