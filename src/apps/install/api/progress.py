from __future__ import annotations

from typing import Any

from django.db import transaction

from src.apps.install.event_stream import publish_install_progress_event
from src.apps.install.models import InstallStep
from src.util.secret_masking import mask_sensitive_fields


SYSTEM_INSTALL_SESSION_KEY = "system-install"


def reset_install_progress(session_key: str = SYSTEM_INSTALL_SESSION_KEY) -> None:
    InstallStep.objects.filter(session_key=session_key).delete()


def record_install_step(
    step_name: str,
    status: str,
    *,
    session_key: str = SYSTEM_INSTALL_SESSION_KEY,
    data: dict[str, Any] | None = None,
) -> None:
    safe_data = mask_sensitive_fields(dict(data or {}))

    def _publish() -> None:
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
