"""用受控组件展示答案、数据和交互表单。"""
from __future__ import annotations

from typing import Mapping

from src.apps.agent.tools.base import RiskLevel, ToolContext, ToolSpec
from src.apps.agent.ui.schema import SPEC_SCHEMA, validate_spec

MODULE_ID = "host.presentation"


def present_ui(args: Mapping[str, object], context: ToolContext) -> Mapping[str, object]:
    """验证并返回随工具结果持久化的界面，不执行任何界面动作。"""
    return {"ui_spec": validate_spec(args.get("spec")), "ui_version": 1}


PRESENTATION_TOOLS = (
    ToolSpec(
        name="present_ui",
        description=(
            "用组件展示数据表、图表、摘要、选项、步骤或交互表单。只呈现已有证据，不编造数据。"
            "spec 用 root 指向 elements 中的组件，每个组件含 type、props 和可选 children。"
            "普通文本优先直接回复，不要把整段回答放进卡片。"
            "表单用 Form 包含 Input/Select/RadioGroup 和 submit=true 的 Button，"
            "Form.on.submit={action:'respond',params:{message:'回答说明',values:{$event:''}}}；"
            "用户提交只产生一条用户回答，不能替代工具权限或审批。禁止收集密码、Token和密钥。"
            "禁止HTML、脚本、自定义CSS、外部资源或任意业务动作。"
        ),
        parameters_schema={"type": "object", "properties": {"spec": SPEC_SCHEMA}, "required": ["spec"], "additionalProperties": False},
        risk_level=RiskLevel.READ,
        required_permission="agent.use",
        category="presentation",
        handler=present_ui,
        plan_mode_allowed=True,
    ),
)
