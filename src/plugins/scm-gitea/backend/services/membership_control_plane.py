"""成员控制平面：受信任调用方的成员目录、进度与变更入口。

校验调用插件身份与项目委托范围后，代理成员目录查询、同步进度读取
与成员变更入队，是成员同步链路对外的统一控制面。
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Callable
from dataclasses import dataclass

from src.plugin_sdk.runtime import get_actor_user_id, get_invocation_project_ids

from .membership_outbox import MANAGED_ROLES, MembershipOutboxService


def membership_directory(*, caller_plugin_id: str, store, payload: object, training_managed: bool = False) -> dict[str, object]:
    """返回调用方可信范围内的项目成员目录。

    Args:
        caller_plugin_id: 调用插件标识。
        store: 成员数据仓储。
        payload: 请求字典，须恰含 ``project_id``。
        training_managed: 是否为 Training 托管模式（仅允许
            ``training-core`` 调用）。

    Returns:
        含 ``project_id`` 与 ``members`` 列表的目录字典。

    Raises:
        ValueError: 载荷字段不符或项目 ID 非法。
        PermissionError: 调用方不可信、项目超出委托范围或组织归属不符。
        LookupError: 项目 SCM 组织映射不可用。
    """
    if type(payload) is not dict or set(payload) != {'project_id'}:
        raise ValueError('membership directory fields are invalid')
    project_id = _owned_project(caller_plugin_id, store, payload['project_id'], training_managed=training_managed)
    return {'project_id': project_id, 'members': list(store.membership_directory(project_id))}


def _owned_project(caller_plugin_id: str, store, project_id: object, *, training_managed: bool = False) -> str:
    """校验调用方对项目的归属与委托范围，返回规范项目 ID。

    Args:
        caller_plugin_id: 调用插件标识。
        store: 成员数据仓储，用于读取组织映射。
        project_id: 待校验的项目 ID。
        training_managed: 是否为 Training 托管模式。

    Returns:
        通过校验的项目 UUID 字符串。

    Raises:
        PermissionError: 调用方不可信、项目超出委托范围、Training
            托管模式调用方非 ``training-core``，或组织归属不符。
        ValueError: 项目 ID 不是规范 UUID。
        LookupError: 项目 SCM 组织映射不可用。
    """
    if type(caller_plugin_id) is not str or not re.fullmatch(r'[a-z0-9][a-z0-9-]{0,99}', caller_plugin_id) or caller_plugin_id in {'system', 'scm-gitea'}:
        raise PermissionError('trusted membership caller is required')
    if type(project_id) is not str or str(uuid.UUID(project_id)) != project_id:
        raise ValueError('membership project id is invalid')
    project_scope = get_invocation_project_ids()
    if project_scope and project_id not in project_scope:
        raise PermissionError('membership project exceeds invocation scope')
    if training_managed and caller_plugin_id != 'training-core':
        raise PermissionError('only Training Core may synchronize training repositories')
    owner_scope = 'training-workspace' if training_managed else caller_plugin_id
    mapping = store.get_object_mapping('organization', project_id)
    if not mapping:
        raise LookupError('project SCM organization is unavailable')
    if mapping.get('owner_plugin_id') != owner_scope or mapping.get('local_object_id') != project_id:
        raise PermissionError('project organization belongs to another caller')
    return project_id


def membership_progress(*, caller_plugin_id: str, store, payload: object, training_managed: bool = False) -> dict[str, object]:
    """返回项目成员同步进度（分页）。

    Args:
        caller_plugin_id: 调用插件标识。
        store: 成员数据仓储。
        payload: 请求字典，须恰含 ``project_id`` 与 ``page``（1~51）。
        training_managed: 是否为 Training 托管模式。

    Returns:
        仓储返回的进度字典。

    Raises:
        ValueError: 载荷字段不符或页码越界。
        PermissionError: 调用方不可信、项目超出委托范围或组织归属不符。
        LookupError: 项目 SCM 组织映射不可用。
    """
    if type(payload) is not dict or set(payload) != {'project_id', 'page'}:
        raise ValueError('membership progress fields are invalid')
    if type(payload['page']) is not int or not 1 <= payload['page'] <= 51:
        raise ValueError('membership progress page is invalid')
    project_id = _owned_project(caller_plugin_id, store, payload['project_id'], training_managed=training_managed)
    return store.membership_progress(project_id, payload['page'])


@dataclass(frozen=True, slots=True)
class MembershipChange:
    """成员变更请求的类型化表示。

    Attributes:
        project_id: 项目 UUID 字符串。
        user_id: 目标 Panel 用户主键。
        actor_user_id: 发起变更的操作者用户主键。
        desired_role: 期望角色，含 ``removed``。
        membership_version: 成员关系版本号，用于乱序与冲突判定。
    """

    project_id: str
    user_id: int
    actor_user_id: int
    desired_role: str
    membership_version: int

    @classmethod
    def parse(cls, payload: object) -> "MembershipChange":
        """从原始字典严格解析成员变更请求。

        Args:
            payload: 待解析的字典，键集合须恰为五个变更字段。

        Returns:
            解析成功的 ``MembershipChange`` 实例。

        Raises:
            ValueError: 字段集合不符、project_id 非规范 UUID、
                数值字段越界或角色不在允许集合内。
        """
        fields = {"project_id", "user_id", "actor_user_id", "desired_role", "membership_version"}
        if type(payload) is not dict or set(payload) != fields:
            raise ValueError("membership change fields are invalid")
        project_id = payload['project_id']
        try:
            if type(project_id) is not str or str(uuid.UUID(project_id)) != project_id:
                raise ValueError
        except (ValueError, TypeError, AttributeError) as error:
            raise ValueError("membership project id is invalid") from error
        for key in ('user_id', 'actor_user_id', 'membership_version'):
            if type(payload[key]) is not int or not 1 <= payload[key] < 2**63:
                raise ValueError("membership numeric field is invalid")
        if type(payload['desired_role']) is not str or payload['desired_role'] not in (*MANAGED_ROLES, 'removed'):
            raise ValueError("membership role is invalid")
        return cls(project_id, payload['user_id'], payload['actor_user_id'], payload['desired_role'], payload['membership_version'])


class MembershipControlPlane:
    """成员控制平面：受理成员变更请求并做归属、范围与版本校验。"""

    def __init__(self, *, caller_plugin_id: str, store, changes: MembershipOutboxService,
                 ensure_user: Callable[[int], object], enqueue: Callable[[MembershipChange], object],
                 audit: Callable[[int, str], object], training_managed: bool = False):
        """初始化控制平面并校验调用方身份。

        Args:
            caller_plugin_id: 调用插件标识，不得为 ``system`` 或 ``scm-gitea``。
            store: 成员数据仓储。
            changes: 成员变更 outbox 服务。
            ensure_user: 确保 Gitea 用户存在的回调。
            enqueue: 变更入队回调。
            audit: 审计回调，签名为 (actor_user_id, 审计内容)。
            training_managed: 是否为 Training 托管模式。

        Raises:
            PermissionError: 调用方不可信，或 Training 托管模式下
                调用方不是 ``training-core``。
        """
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,99}", caller_plugin_id) or caller_plugin_id in {'system', 'scm-gitea'}:
            raise PermissionError('trusted membership caller is required')
        self._caller = caller_plugin_id
        if training_managed and caller_plugin_id != 'training-core':
            raise PermissionError('only Training Core may synchronize training repositories')
        self._owner_scope = 'training-workspace' if training_managed else caller_plugin_id
        self._store = store
        self._changes = changes
        self._ensure_user = ensure_user
        self._enqueue = enqueue
        self._audit = audit

    def change(self, payload: object) -> dict[str, object]:
        """受理一次成员变更：校验后写入期望状态并入队同步。

        Args:
            payload: 成员变更请求字典，经 ``MembershipChange.parse`` 校验。

        Returns:
            结果字典，含 ``project_id``、``user_id``、
            ``membership_version`` 与 ``ignored``（是否因乱序/已同步
            而忽略本次变更）。

        Raises:
            PermissionError: 操作者与可信调用身份不符、项目超出委托
                范围或组织归属不符。
            ValueError: 存储的成员状态非法，或同版本不同意图冲突。
            LookupError: 项目 SCM 组织映射不可用。
        """
        change = MembershipChange.parse(payload)
        actor = get_actor_user_id(None)
        if actor is not None and actor != change.actor_user_id:
            raise PermissionError('membership actor differs from trusted invocation')
        project_scope = get_invocation_project_ids()
        if project_scope and change.project_id not in project_scope:
            raise PermissionError('membership project exceeds invocation scope')
        organization = self._store.get_object_mapping('organization', change.project_id)
        if not organization:
            raise LookupError('project SCM organization is unavailable')
        if organization.get('owner_plugin_id') != self._owner_scope or organization.get('local_object_id') != change.project_id:
            raise PermissionError('project organization belongs to another caller')
        current = self._store.get_desired_membership(change.project_id, change.user_id)
        if current is not None:
            version = current['membership_version']
            if type(version) is not int or version < 1 or current.get('desired_role') not in (*MANAGED_ROLES, 'removed'):
                raise ValueError('stored membership state is invalid')
            if version > change.membership_version:
                return {'project_id': change.project_id, 'user_id': change.user_id, 'membership_version': version, 'ignored': True}
            if version == change.membership_version and current['desired_role'] != change.desired_role:
                raise ValueError('membership version intent conflicts')
            if version == change.membership_version and current.get('drift_state') == 'synced' and current.get('last_synced_version') == version:
                return {'project_id': change.project_id, 'user_id': change.user_id, 'membership_version': version, 'ignored': True}
        if change.desired_role != 'removed':
            self._ensure_user(change.user_id)
        self._changes.request_change(
            project_id=change.project_id, user_id=change.user_id,
            desired_role=change.desired_role,
            membership_version=change.membership_version,
        )
        self._enqueue(change)
        self._audit(change.actor_user_id, f'caller={self._caller} project_id={change.project_id} user_id={change.user_id} membership_version={change.membership_version} role={change.desired_role}')
        return {'project_id': change.project_id, 'user_id': change.user_id, 'membership_version': change.membership_version, 'ignored': False}
