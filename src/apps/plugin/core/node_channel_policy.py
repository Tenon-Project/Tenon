"""插件节点动作的系统托管通道策略。"""
from __future__ import annotations

from collections.abc import Mapping, Sequence


MAX_NODE_ACTIONS_PER_PLUGIN = 32
MAX_NODE_CHANNELS_PER_PLUGIN = 3
PLUGIN_NODE_CHANNELS = frozenset({"control", "telemetry", "command"})


def validate_plugin_node_channel_policy(actions: Sequence[object]) -> None:
    """限制插件动作数量、通道类型和方向，禁止插件创建物理连接。"""
    if len(actions) > MAX_NODE_ACTIONS_PER_PLUGIN:
        raise ValueError(f"单个插件最多声明 {MAX_NODE_ACTIONS_PER_PLUGIN} 个节点动作")
    names: set[str] = set()
    channels: set[str] = set()
    for raw_action in actions:
        if not isinstance(raw_action, Mapping):
            raise ValueError("节点动作必须使用对象声明")
        action = {str(key): value for key, value in raw_action.items()}
        name = str(action.get("name") or "").strip()
        if name in names:
            raise ValueError(f"节点动作重复: {name}")
        names.add(name)
        channel = str(action.get("channel") or "command").strip()
        if channel not in PLUGIN_NODE_CHANNELS:
            raise ValueError(f"插件节点动作不得使用系统保留通道: {channel}")
        channels.add(channel)
        direction = str(action.get("direction") or "node_to_panel")
        if channel == "telemetry" and direction != "node_to_panel":
            raise ValueError("telemetry 通道只允许节点回传动作")
        if action.get("needs_signature") is not True:
            raise ValueError(f"插件节点动作必须启用签名: {name}")
    if len(channels) > MAX_NODE_CHANNELS_PER_PLUGIN:
        raise ValueError(f"单个插件最多使用 {MAX_NODE_CHANNELS_PER_PLUGIN} 个系统托管通道")


__all__ = [
    "MAX_NODE_ACTIONS_PER_PLUGIN",
    "MAX_NODE_CHANNELS_PER_PLUGIN",
    "PLUGIN_NODE_CHANNELS",
    "validate_plugin_node_channel_policy",
]
