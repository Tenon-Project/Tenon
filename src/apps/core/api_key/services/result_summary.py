"""MCP 工具结果摘要提取（core 单源，供调用记录与 mcp.tool_call 事件共用）。

gate 落库 ``AgentToolCall.result_redacted`` 的形状是统一脱敏后的 dict
（非 dict 已被包成 ``{"value": ...}``）；worker 侧 ``mcp.tool_call``
事件里 ``result`` 则是执行体返回的原始载荷（可能带 ``content[]`` 文本
段）。两者用同一条提取规则出摘要，保证「调用记录侧拉面板看到的文本」
与「站内信通知里的文本」一致。
"""
from __future__ import annotations

#: 摘要长度上限（字符）。
MAX_SUMMARY_CHARS: int = 200


def extract_result_summary(result: object) -> str:
    """脱敏/原始结果 → 首段文本摘要（≤ ``MAX_SUMMARY_CHARS`` 字符）。

    提取顺序：

    1. ``content[]`` 里第一个 ``type == "text"`` 项的 ``text``
       （worker 执行体回传的工具负载常见形状）；
    2. 顶层 ``text`` 字符串；
    3. 顶层 ``value`` 字符串（gate 把非 dict 结果包成的形状）。

    参数必须是已脱敏的载荷——本函数不做脱敏，调用方负责保证输入不把
    密钥/令牌带出来（gate 的 ``sanitize_payload`` / worker 终态载荷已
    做）。

    无文本段时返回空串（调用侧展示「—」由 UI 决定）。
    """
    data = result if isinstance(result, dict) else {}
    content = data.get("content")
    if isinstance(content, list):
        for item in content:
            if isinstance(item, dict) and str(item.get("type") or "") == "text":
                return str(item.get("text") or "")[:MAX_SUMMARY_CHARS]
    if isinstance(data.get("text"), str):
        return str(data["text"])[:MAX_SUMMARY_CHARS]
    if isinstance(data.get("value"), str):
        return str(data["value"])[:MAX_SUMMARY_CHARS]
    return ""


__all__ = ["MAX_SUMMARY_CHARS", "extract_result_summary"]
