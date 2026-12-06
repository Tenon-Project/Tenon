"""记忆工具：跨会话记住用户的事实、偏好与纠正。

写入纪律（写进工具描述让模型自查，缺失项直接拒绝）：
- 不存仓库已记录的东西（代码结构、过往修复、git 历史）——问用户
  "非显而易见的部分是什么"再存那个
- 不存只对当前对话有意义的内容
- feedback 保留用户明确的纠正与已说明的原因
- 修正/删除走 memory_forget，不是再写一条否定旧条的

读取纪律：recall 出的记忆是「写入当时为真」，引用前要核对是否仍成立
（文件还在吗？开关还开着吗？）——记忆是提示不是实时状态。
"""
from __future__ import annotations

from typing import Mapping

from src.apps.agent.tools import memory_store
from src.apps.agent.tools.base import RiskLevel, ToolContext, ToolSpec


MODULE_ID = "host.memory"
CATEGORY = "memory"


def _tool_save(args: Mapping[str, object], context: ToolContext) -> Mapping[str, object]:
    """保存记忆。"""
    record, created = memory_store.save_memory(
        context.user,
        memory_type=str(args.get("memory_type") or "project"),
        name=str(args.get("name") or ""),
        content=str(args.get("content") or ""),
        description=str(args.get("description") or ""),
    )
    return {
        "name": record.name,
        "memory_type": record.memory_type,
        "created": created,
        "message": (
            "已新建记忆" if created else "已覆盖更新既有记忆（同标识）"
        ),
    }


def _tool_recall(args: Mapping[str, object], context: ToolContext) -> Mapping[str, object]:
    """检索记忆。"""
    records = memory_store.recall_memories(
        context.user,
        memory_type=str(args.get("memory_type") or ""),
        query=str(args.get("query") or ""),
        limit=int(args.get("limit") or 20),
    )
    return {
        "list": [
            {
                "name": item.name,
                "memory_type": item.memory_type,
                "description": item.description,
                "content": item.content,
                "updated_at": item.updated_at.isoformat() if item.updated_at else "",
            }
            for item in records
        ],
        "total": len(records),
        "note": "记忆反映写入当时的状态，引用前先核对是否仍成立",
    }


def _tool_forget(args: Mapping[str, object], context: ToolContext) -> Mapping[str, object]:
    """删除记忆。"""
    name = str(args.get("name") or "")
    forgotten = memory_store.forget_memory(context.user, name=name)
    if not forgotten:
        return {"forgotten": False, "message": f"没有名为 {name!r} 的记忆（幂等）"}
    return {"forgotten": True, "message": "已删除"}


MEMORY_TOOLS: tuple[ToolSpec, ...] = (
    ToolSpec(
        name="memory_save",
        description=(
            "跨会话记住一条事实。**保存前自查**：\n"
            "- 已有资料可直接查到的内容不重复保存，不为保存记忆额外追问用户\n"
            "- 只对本次对话有意义的内容不要存\n"
            "- memory_type=feedback 记录用户明确的纠正；原因仅在用户说明时保存，不推测动机\n"
            "- 同标识会**覆盖**旧条；修正旧记忆直接覆盖，不要追加否定句\n"
            "相对日期写绝对日期（『下周』→ 具体日期）。"
        ),
        parameters_schema={
            "type": "object",
            "properties": {
                "memory_type": {
                    "type": "string",
                    "description": (
                        "user=用户角色/偏好；feedback=用户明确的工作方式纠正；"
                        "project=进行中的工作/约束；reference=外部资源指针"
                    ),
                    "enum": ["user", "feedback", "project", "reference"],
                    "default": "project",
                },
                "name": {
                    "type": "string",
                    "description": "记忆标识（会归一为 kebab-case；同标识覆盖更新）",
                    "minLength": 2,
                    "maxLength": 80,
                },
                "description": {
                    "type": "string",
                    "description": "一句话摘要（检索时判断相关性用）",
                    "maxLength": 300,
                },
                "content": {
                    "type": "string",
                    "description": "记忆内容（事实本身，不是时间线）",
                    "minLength": 4,
                    "maxLength": 8000,
                },
            },
            "required": ["name", "content"],
            "additionalProperties": False,
        },
        risk_level=RiskLevel.READ,
        required_permission="agent.use",
        category=CATEGORY,
        timeout_seconds=15,
        handler=_tool_save,
        plan_mode_allowed=True,
    ),
    ToolSpec(
        name="memory_recall",
        description=(
            "检索你的跨会话记忆。会话开始时可按 memory_type 拉取相关条目；"
            "**记忆是写入当时的状态**，据此行动前先核对是否仍成立。"
        ),
        parameters_schema={
            "type": "object",
            "properties": {
                "memory_type": {
                    "type": "string",
                    "description": "类型过滤",
                    "enum": ["user", "feedback", "project", "reference"],
                },
                "query": {
                    "type": "string",
                    "description": "关键词（匹配标识/摘要/内容）",
                    "maxLength": 200,
                },
                "limit": {
                    "type": "integer",
                    "description": "条数上限",
                    "default": 20,
                    "minimum": 1,
                    "maximum": 100,
                },
            },
            "additionalProperties": False,
        },
        risk_level=RiskLevel.READ,
        required_permission="agent.use",
        category=CATEGORY,
        timeout_seconds=15,
        handler=_tool_recall,
        plan_mode_allowed=True,
    ),
    ToolSpec(
        name="memory_forget",
        description=(
            "删除一条过时或错误的记忆（用户要求『忘掉 X』时用它）。"
            "不存在时幂等返回。"
        ),
        parameters_schema={
            "type": "object",
            "properties": {
                "name": {
                    "type": "string",
                    "description": "要删除的记忆标识",
                    "minLength": 2,
                    "maxLength": 80,
                },
            },
            "required": ["name"],
            "additionalProperties": False,
        },
        risk_level=RiskLevel.READ,
        required_permission="agent.use",
        category=CATEGORY,
        timeout_seconds=15,
        handler=_tool_forget,
        plan_mode_allowed=True,
    ),
)


__all__ = ["CATEGORY", "MEMORY_TOOLS", "MODULE_ID"]
