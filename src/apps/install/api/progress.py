from __future__ import annotations

from typing import Any

from django.db import transaction

from src.apps.install.event_stream import publish_install_progress_event
from src.apps.install.models import InstallStep
from src.util.secret_masking import mask_sensitive_fields


SYSTEM_INSTALL_SESSION_KEY = "system-install"


def reset_install_progress(session_key: str = SYSTEM_INSTALL_SESSION_KEY) -> None:
    """删除指定会话键下的全部安装步骤记录。

    Args:
        session_key: 标识安装会话的幂等键。
    """
    InstallStep.objects.filter(session_key=session_key).delete()


def record_install_step(
    step_name: str,
    status: str,
    *,
    session_key: str = SYSTEM_INSTALL_SESSION_KEY,
    data: dict[str, Any] | None = None,
) -> None:
    """写入或更新安装步骤记录，并在事务提交后推送 SSE 进度事件。

    Args:
        step_name: 安装步骤标识名。
        status: 步骤状态（pending、complete 或 failed）。
        session_key: 标识安装会话的幂等键。
        data: 可选的步骤元数据；落库前会脱敏敏感字段。
    """
    safe_data = mask_sensitive_fields(dict(data or {}))

    def _publish() -> None:
        """在事务提交后推送脱敏后的安装进度事件。"""
        publish_install_progress_event(
            {
                "session_key": session_key,
                "step": step_name,
                "status": status,
                "data": safe_data,
                "steps": get_install_progress(session_key)["steps"],
            }
        )

    InstallStep.objects.update_or_create(
        session_key=session_key,
        step_name=step_name,
        defaults={"status": status, "data": safe_data},
    )
    transaction.on_commit(_publish)


def get_install_progress(session_key: str = SYSTEM_INSTALL_SESSION_KEY) -> dict[str, Any]:
    """返回已记录安装步骤的进度快照。

    Args:
        session_key: 标识安装会话的幂等键。

    Returns:
        包含 ``session_key``、``current_step``、``current_status`` 及按序排列的 ``steps`` 的字典。
    """
    rows = list(
        InstallStep.objects.filter(session_key=session_key)
        .order_by("id")
        .values("step_name", "status", "data", "updated_at")
    )
    steps = [
        {
            "step": row["step_name"],
            "status": row["status"],
            "data": row["data"] or {},
            "updated_at": row["updated_at"].isoformat() if row["updated_at"] else "",
        }
        for row in rows
    ]
    current = steps[-1] if steps else None
    return {
        "session_key": session_key,
        "current_step": current["step"] if current else "",
        "current_status": current["status"] if current else "",
        "steps": steps,
    }
