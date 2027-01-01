from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from src.apps.agent.contracts import MAX_CONTENT_LENGTH
from src.apps.core.api_key.models import _RiskMax
from src.apps.mcp.services import catalog, executor
from src.apps.mcp.services.auth import McpAuthError, McpGuardPending
from src.util.async_utils import owned_database_sync_to_async

TOOL = "agent_trigger_fire"


class IncomingEvent(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    trigger_id: str = Field(pattern=r"^[1-9][0-9]{0,18}$")
    source: Literal["email", "pull_request", "webhook"]
    event_id: str = Field(min_length=1, max_length=128)
    content: str = Field(min_length=1, max_length=MAX_CONTENT_LENGTH)


def parse_event(headers, body):
    fields = {}
    for key, value in headers:
        key = key.lower()
        if key in (b"x-tenon-trigger-id", b"x-tenon-source", b"x-tenon-event-id",
                   b"x-github-delivery", b"x-github-event", b"x-gitlab-event-uuid", b"x-gitlab-event"):
            if key in fields:
                raise ValueError("Duplicate event header")
            fields[key] = value.decode("ascii").strip()
    if not fields:
        return IncomingEvent.model_validate_json(body)
    source = fields.get(b"x-tenon-source", "webhook")
    delivery = fields.get(b"x-tenon-event-id")
    if b"x-github-event" in fields or b"x-gitlab-event" in fields:
        if b"x-github-event" in fields and b"x-gitlab-event" in fields:
            raise ValueError("Conflicting event sources")
        if b"x-github-event" in fields:
            kind, delivery = fields[b"x-github-event"], fields.get(b"x-github-delivery")
        else:
            kind, delivery = fields[b"x-gitlab-event"], fields.get(b"x-gitlab-event-uuid")
        if kind not in ("pull_request", "Merge Request Hook"):
            raise ValueError("Expected a pull request event")
        source = "pull_request"
    return IncomingEvent(trigger_id=fields.get(b"x-tenon-trigger-id"), source=source,
                         event_id=delivery, content=body.decode("utf-8"))


async def receive_event(identity, event):
    rows = await owned_database_sync_to_async(catalog.cached_list_tools, thread_sensitive=False)(
        subject_user_id=identity.subject_user_id, token_level=identity.risk_level,
        risk_max_level=_RiskMax.level(identity.risk_max),
    )
    try:
        result = await executor.execute_call(identity=identity, rows=rows, name=TOOL, args=event.model_dump())
    except McpGuardPending as pending:
        return 202, {"status": "guard_pending", "guard_id": pending.guard_id}
    except (McpAuthError, executor.ToolExecutionError):
        return 403, {"error": "event_not_allowed"}
    if result.outcome.value == "denied":
        return 403, {"error": "event_not_allowed"}
    if result.outcome.value != "success":
        return 422, {"error": "event_rejected"}
    return 202, {key: result.payload[key] for key in ("agent_task_id", "status")}
