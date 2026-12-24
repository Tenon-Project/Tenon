from __future__ import annotations

import re
import uuid
from collections.abc import Callable
from dataclasses import dataclass

from src.plugin_sdk.runtime import get_actor_user_id, get_invocation_project_ids

from .membership_outbox import MANAGED_ROLES, MembershipOutboxService


def membership_directory(*, caller_plugin_id: str, store, payload: object, training_managed: bool = False) -> dict[str, object]:
    if type(payload) is not dict or set(payload) != {'project_id'}:
        raise ValueError('membership directory fields are invalid')
    project_id = _owned_project(caller_plugin_id, store, payload['project_id'], training_managed=training_managed)
    return {'project_id': project_id, 'members': list(store.membership_directory(project_id))}


def _owned_project(caller_plugin_id: str, store, project_id: object, *, training_managed: bool = False) -> str:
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
    if type(payload) is not dict or set(payload) != {'project_id', 'page'}:
        raise ValueError('membership progress fields are invalid')
    if type(payload['page']) is not int or not 1 <= payload['page'] <= 51:
        raise ValueError('membership progress page is invalid')
    project_id = _owned_project(caller_plugin_id, store, payload['project_id'], training_managed=training_managed)
    return store.membership_progress(project_id, payload['page'])


@dataclass(frozen=True, slots=True)
class MembershipChange:
    project_id: str
    user_id: int
    actor_user_id: int
    desired_role: str
    membership_version: int

    @classmethod
    def parse(cls, payload: object) -> "MembershipChange":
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
    def __init__(self, *, caller_plugin_id: str, store, changes: MembershipOutboxService,
                 ensure_user: Callable[[int], object], enqueue: Callable[[MembershipChange], object],
                 audit: Callable[[int, str], object], training_managed: bool = False):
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
