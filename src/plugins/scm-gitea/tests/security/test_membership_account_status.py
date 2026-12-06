"""后台成员同步只使用已声明的最小账号状态能力。"""

from __future__ import annotations

import pytest


PROJECT = '123e4567-e89b-12d3-a456-426614174000'


class MembershipStore:
    """记录成员同步控制面的持久意图。"""

    def __init__(self) -> None:
        """初始化本调用方拥有的项目和既有账号映射。"""
        self.writes: list[tuple[dict[str, object], dict[str, object]]] = []

    def get_object_mapping(self, kind: str, project_id: str) -> dict[str, object]:
        """返回已校验项目范围的所属组织。"""
        assert kind == 'organization' and project_id == PROJECT
        return {'owner_plugin_id': 'training-workspace', 'local_object_id': PROJECT}

    def get_desired_membership(self, project_id: str, user_id: int) -> None:
        """本用例没有已提交的成员版本。"""
        assert project_id == PROJECT and user_id == 42
        return None

    def get_user_mapping(self, user_id: int) -> dict[str, object]:
        """使用已有原生账号，无需调用外部创建接口。"""
        assert user_id == 42
        return {'user_id': 42, 'gitea_user_id': 24, 'gitea_username': 'sm-u-42'}

    def record_membership_change(self, desired: dict[str, object], outbox: dict[str, object]) -> dict[str, object]:
        """记录服务生成的原子成员意图与Outbox。"""
        self.writes.append((dict(desired), dict(outbox)))
        return dict(outbox)


@pytest.mark.parametrize('account', (
    {'user_id': 42, 'is_active': True},
    {'user_id': 42, 'is_active': False},
    {'user_id': 99, 'is_active': True},
    {'user_id': True, 'is_active': True},
    {'user_id': 42, 'is_active': 'true'},
    {}, None,
))
def test_background_member_change_requires_active_exact_account(
    account: object, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """无最终用户的后台调用仍核对目标账号，不能退回摘要或冒充调用人。"""

    import backend
    import backend.services.membership_control_plane as control

    plugin = backend.ScmGiteaPlugin()
    store = MembershipStore()
    queued: list[tuple[object, ...]] = []
    audited: list[tuple[object, ...]] = []
    monkeypatch.setattr(plugin, '_data_repository', lambda: store)
    monkeypatch.setattr(plugin, 'build_client', lambda: object())
    monkeypatch.setattr(control, 'get_actor_user_id', lambda default: None)
    monkeypatch.setattr(control, 'get_invocation_project_ids', lambda: (PROJECT,))
    monkeypatch.setattr(plugin, 'host_get_user_account_status', lambda user_id: account if user_id == 42 else None)

    def unavailable_summary(user_id: int) -> None:
        """后台不允许借用需要最终用户的摘要操作。"""
        raise AssertionError('Final-user summaries must not be read by this worker')

    monkeypatch.setattr(plugin, 'host_get_user_summary', unavailable_summary)
    monkeypatch.setattr(plugin, 'host_enqueue_task', lambda *args, **kwargs: queued.append(args))
    monkeypatch.setattr(plugin, 'write_audit', lambda *args, **kwargs: audited.append(args))
    payload = {'project_id': PROJECT, 'user_id': 42, 'actor_user_id': 7, 'desired_role': 'read', 'membership_version': 4}
    if account == {'user_id': 42, 'is_active': True}:
        result = plugin.plugin_membership_change(payload, caller_plugin_id='training-workspace')
        assert result == {'project_id': PROJECT, 'user_id': 42, 'membership_version': 4, 'ignored': False}
        assert len(store.writes) == len(queued) == len(audited) == 1
        assert store.writes[0][0]['desired_role'] == 'read'
        assert store.writes[0][1]['state'] == 'pending'
        assert store.writes[0][1]['membership_version'] == 4
    else:
        with pytest.raises(PermissionError, match='membership user is unavailable'):
            plugin.plugin_membership_change(payload, caller_plugin_id='training-workspace')
        assert store.writes == queued == audited == []
