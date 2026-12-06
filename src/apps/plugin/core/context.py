"""
PluginContext — 插件运行上下文

聚合所有 Port 接口，注入到 BasePlugin。
插件通过 self.context.node / self.context.command 等访问系统能力。
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import List

from src.apps.plugin.ports.node import NodePort
from src.apps.plugin.ports.command import CommandPort
from src.apps.plugin.ports.storage import StoragePort
from src.apps.plugin.ports.settings import SettingsPort
from src.apps.plugin.ports.audit import AuditPort
from src.apps.plugin.ports.auth import AuthPort
from src.apps.plugin.ports.network import NetworkPort
from src.apps.plugin.ports.probe import ProbePort


@dataclass
class PluginContext:
    """插件运行上下文 — 能力接口聚合"""

    plugin_id: str
    plugin_dir: str
    permissions: List[str] = field(default_factory=list)

    # 能力接口（运行时注入）
    node: NodePort = None
    command: CommandPort = None
    storage: StoragePort = None
    settings: SettingsPort = None
    audit: AuditPort = None
    auth: AuthPort = None
    network: NetworkPort = None
    probe: ProbePort = None

    def has_permission(self, capability: str) -> bool:
        """检查插件是否拥有指定能力"""
        return capability in self.permissions
