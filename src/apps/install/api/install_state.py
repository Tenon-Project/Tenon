from __future__ import annotations

import json
import uuid
from datetime import timedelta

from django.db import DatabaseError, IntegrityError, ProgrammingError, connection, transaction
from django.utils import timezone

from src.apps.setting.models import Settings
from src.apps.install.api.config_manager import read_config as _read_install_config
from src.util.datetime_utils import parse_datetime_as_aware


INSTALL_MARKER = 'system.installed'
INSTALLING_MARKER = 'system.installing'
INSTALL_LOCK_STALE_SECONDS = 60 * 60


class InstallationStateUnavailable(RuntimeError):
    """无法可靠判定系统安装状态时抛出的异常。"""

    pass


def read_config():
    """保留给安装状态回退和测试桩使用的配置读取入口。

    Returns:
        从磁盘加载的类型化 InstallConfig 实例。
    """
    return _read_install_config()


def installation_status() -> bool:
    """返回安装状态，并在发现已初始化系统时修复 ``system.installed`` 标记。

    Returns:
        系统已完成安装时返回 True，否则返回 False。

    Raises:
        InstallationStateUnavailable: 数据库与配置文件均无法确认安装状态时抛出。
    """

    try:
        marker = Settings.objects.filter(key=INSTALL_MARKER).first()
        if marker is not None:
            if str(marker.value).strip().lower() not in ('', '0', 'false', 'no', 'off'):
                return True

        from src.apps.setting.util.Config import loadConfig
        config = loadConfig()
        website_name = config.base.website_name.unwrap()
        if website_name and website_name not in ('ServerManage', 'Tenon'):
            mark_system_installed()
            return True
        config_file = read_config()
        if config_file.installed:
            mark_system_installed()
            return True
        return False
    except Exception as failure:
        try:
            if read_config().installed:
                return True
        except Exception:
            raise InstallationStateUnavailable('暂时无法确认安装状态，请稍后重试') from None
        if isinstance(failure, DatabaseError):
            try:
                if Settings._meta.db_table not in connection.introspection.table_names():
                    return False
            except Exception:
                pass
        raise InstallationStateUnavailable('暂时无法确认安装状态，请稍后重试') from None


def is_system_installed() -> bool:
    """返回系统是否已完成首次安装。

    Returns:
        已安装返回 True，否则返回 False。
    """
    return installation_status()


def mark_system_installed() -> None:
    """写入 ``system.installed`` 标记并清理进行中的安装锁。"""
    with transaction.atomic():
        Settings.objects.select_for_update().update_or_create(
            key=INSTALL_MARKER,
            defaults={'value': 'true'},
        )
        Settings.objects.filter(key=INSTALLING_MARKER).delete()


def _install_lock_is_stale(value: str) -> bool:
    """判断序列化的安装锁是否已过期。

    Args:
        value: ``system.installing`` 设置行中保存的 JSON 字符串。

    Returns:
        锁格式非法、缺少时间戳或已超过 TTL 时返回 True。
    """
    try:
        payload = json.loads(value or "{}")
        started_at = parse_datetime_as_aware(str(payload.get("started_at") or ""))
        if started_at is None:
            return True
        now = timezone.now()
        return now - started_at > timedelta(seconds=INSTALL_LOCK_STALE_SECONDS)
    except Exception:
        return True


def begin_installation_attempt() -> str:
    """登记一次安装尝试并返回令牌；无法登记时返回空串。

    首次安装可能在 ``setting`` 表尚未迁移的空库上发起（官方编排的
    entrypoint 会先跑 migrate，但直启 ASGI、自定义 entrypoint 或
    手工 ``docker run`` 都不会）。此时 ``Settings`` 查询抛
    ``ProgrammingError``（表不存在）。这不是安装锁冲突，必须视为
    "没有别的安装在进行"，否则整个首装流程直接 500。

    Returns:
        唯一的尝试令牌字符串；系统已安装或被其他活跃尝试加锁时返回空串。
    """
    token = uuid.uuid4().hex
    payload = json.dumps({"token": token, "started_at": timezone.now().isoformat()}, separators=(",", ":"))
    try:
        with transaction.atomic():
            marker = Settings.objects.select_for_update().filter(key=INSTALL_MARKER).first()
            if marker is not None and str(marker.value).strip().lower() not in ('', '0', 'false', 'no', 'off'):
                return ""

            lock = Settings.objects.select_for_update().filter(key=INSTALLING_MARKER).first()
            if lock is not None:
                if not _install_lock_is_stale(lock.value):
                    return ""
                lock.value = payload
                lock.save(update_fields=["value", "lastModifiedTime"])
                return token

            Settings.objects.create(key=INSTALLING_MARKER, value=payload)
            return token
    except ProgrammingError:
        # 空库首装：表还不存在，等价于没有任何安装锁；由后续 migrate 步骤建表。
        return token
    except IntegrityError:
        return ""


def clear_installation_attempt(token: str) -> None:
    """仅在安装锁仍归属指定令牌时将其释放。

    Args:
        token: ``begin_installation_attempt`` 返回的安装尝试令牌。
    """
    if not token:
        return
    Settings.objects.filter(key=INSTALLING_MARKER, value__contains=token).delete()
