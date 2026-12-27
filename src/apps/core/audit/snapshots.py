"""审计快照：把用户、节点、组、插件对象固化为可序列化的只读字典。"""

from __future__ import annotations

from dataclasses import dataclass, asdict


@dataclass(frozen=True)
class ActorSnapshot:
    """操作用户的审计快照字段。"""

    id: int | None
    username: str
    real_name: str
    email: str
    disabled: bool | None


@dataclass(frozen=True)
class NodeSnapshot:
    """节点的审计快照字段。"""

    uuid: str
    name: str
    group_id: int | None
    group_name: str


@dataclass(frozen=True)
class GroupSnapshot:
    """节点组的审计快照字段。"""

    id: int | None
    name: str
    leader_id: int | None
    leader_username: str


@dataclass(frozen=True)
class PluginSnapshot:
    """插件的审计快照字段。"""

    id: str
    name: str
    version: str
    status: str
    manifest_version: int | None
    api_version: int | None


def actor_snapshot(user) -> dict:
    """把用户对象转为审计快照字典；user 为 None 时返回空字典。"""
    if user is None:
        return {}
    return asdict(ActorSnapshot(
        id=user.id,
        username=str(user.userName or ""),
        real_name=str(user.realName or ""),
        email=str(user.email or ""),
        disabled=user.disable,
    ))


def node_snapshot(node) -> dict:
    """把节点对象（含所属组名）转为审计快照字典；node 为 None 时返回空字典。"""
    if node is None:
        return {}
    group = node.group
    return asdict(NodeSnapshot(
        uuid=str(node.uuid),
        name=str(node.name or ""),
        group_id=node.group_id,
        group_name=str(group.name if group else ""),
    ))


def group_snapshot(group) -> dict:
    """把节点组对象（含负责人名）转为审计快照字典；group 为 None 时返回空字典。"""
    if group is None:
        return {}
    leader = group.leader
    return asdict(GroupSnapshot(
        id=group.id,
        name=str(group.name or ""),
        leader_id=group.leader_id,
        leader_username=str(leader.userName if leader else ""),
    ))


def plugin_snapshot(plugin) -> dict:
    """把插件对象转为审计快照字典；plugin 为 None 时返回空字典。"""
    if plugin is None:
        return {}
    return asdict(PluginSnapshot(
        id=str(plugin.id),
        name=str(plugin.name or ""),
        version=str(plugin.version or ""),
        status=str(plugin.status or ""),
        manifest_version=plugin.manifest_version,
        api_version=plugin.api_version,
    ))
