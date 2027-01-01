"""上下文状态与压缩工具。"""
from __future__ import annotations

from collections.abc import Mapping

from asgiref.sync import async_to_sync

from src.apps.agent import repositories as repo
from src.apps.agent.services import compaction
from src.apps.agent.services.context_usage import current_context_window, latest_context
from src.apps.agent.llm import DEFAULT_CONTEXT_WINDOW
from src.apps.agent.services.planning import require_agent_user,get_workflow_session
from src.apps.agent.tools.base import RiskLevel, ToolContext, ToolSpec

MODULE_ID="host.context"


class CompactionEvents:
    """收集工具执行期间的压缩状态。"""

    def __init__(self) -> None:
        """初始化空的事件收集列表。"""
        self.events:list[dict[str,object]]=[]

    async def send_envelope(self, event_type: str, payload: Mapping[str,object]) -> None:
        """保存跳过原因，供工具结果返回。"""
        self.events.append({"type":event_type,**payload})


def _status(args: Mapping[str,object],context: ToolContext) -> Mapping[str,object]:
    """读取当前会话的真实上下文用量和压缩边界。"""
    session=get_workflow_session(context.user,context.session_id)
    return {"usage":latest_context(context.user_id,str(session.pk)),"compaction_boundary_seq":int(session.metadata.get("compaction_boundary_seq") or 0)}


def _compact(args: Mapping[str,object],context: ToolContext) -> Mapping[str,object]:
    """压缩已保存历史，后续轮次使用新摘要。"""
    require_agent_user(context.user)
    if context.session_id is None or context.model is None:
        raise ValueError("当前上下文没有会话或可用模型")
    events=CompactionEvents()
    session = get_workflow_session(context.user, context.session_id)
    window = current_context_window(session.provider_key, session.model_name)
    result = async_to_sync(compaction.compact)(
        context.user, events, session_id=context.session_id, model=context.model,
        window_tokens=window or DEFAULT_CONTEXT_WINDOW,
    )
    if result is None:
        return {"status":"skipped","reason":events.events[-1].get("reason","") if events.events else ""}
    return {"status":"completed","effective":"next_turn","boundary_seq":result.boundary_seq,"summarized_count":result.summarized_count}


CONTEXT_TOOLS:tuple[ToolSpec,...]=tuple(
    ToolSpec(name=name,description=description,parameters_schema={"type":"object","properties":{},"additionalProperties":False},risk_level=RiskLevel.READ,required_permission="agent.use",category="context",timeout_seconds=timeout,handler=handler,plan_mode_allowed=True)
    for name,description,timeout,handler in (
        ("context_status","读取当前会话真实上下文用量与压缩边界；没有用量快照时返回 null，不估造占用比例。",10,_status),
        ("compact_context","将已保存的较早对话压缩为摘要，保留原文与近期消息；摘要从下一轮对话生效，不会缩短当前正在运行的模型请求。消息不足时跳过，失败不得声称已压缩。",120,_compact),
    )
)
