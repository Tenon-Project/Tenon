"""scm-gitea 插件成员控制面测试：角色变更、目录与进度查询。"""

from types import SimpleNamespace

import pytest


PROJECT = '123e4567-e89b-12d3-a456-426614174000'


class Store:
    """测试替身：提供组织映射与成员同步状态数据。"""

    def __init__(self):
        """初始化组织映射与当前成员状态槽。"""
        self.mapping = {'owner_plugin_id': 'workspace-provider', 'local_object_id': PROJECT}
        self.current = None

    def get_object_mapping(self, kind, project_id):
        """返回项目对应的组织映射。"""
        assert kind == 'organization'
        assert project_id == PROJECT
        return self.mapping

    def get_desired_membership(self, project_id, user_id):
        """返回用户当前的期望成员状态，未设置时为 None。"""
        return self.current

    def membership_directory(self, project_id):
        """返回项目成员目录快照。"""
        return ({'user_id': 42, 'membership_version': 4},)

    def membership_progress(self, project_id, page_number):
        """返回指定页的成员同步进度。"""
        assert project_id == PROJECT and page_number == 1
        return {'project_id': PROJECT, 'page': 1, 'total': 1, 'members': [
            {'user_id': 42, 'version': 4, 'synced_version': 3, 'role': 'read', 'state': 'pending'}]}


def payload(**changes):
    """构造默认的成员变更载荷，可用 changes 覆盖字段。"""
    return {'project_id': PROJECT, 'user_id': 42, 'actor_user_id': 7, 'desired_role': 'read', 'membership_version': 4, **changes}


def service(store):
    """构造带调用记录的控制面实例，返回控制器与记录列表。"""
    from backend.services.membership_control_plane import MembershipControlPlane
    calls = []
    controller = MembershipControlPlane(
        caller_plugin_id='workspace-provider', store=store,
        changes=SimpleNamespace(request_change=lambda **value: calls.append(('request', value))),
        ensure_user=lambda user: calls.append(('user', user)),
        enqueue=lambda value: calls.append(('enqueue', value)),
        audit=lambda actor, content: calls.append(('audit', actor, content)),
    )
    return controller, calls


def test_membership_change_requires_the_callers_project_organization():
    """验证成员变更要求调用方拥有项目的组织映射。"""
    store = Store()
    store.mapping['owner_plugin_id'] = 'another-provider'
    controller, calls = service(store)
    with pytest.raises(PermissionError):
        controller.change(payload())
    assert calls == []


@pytest.mark.parametrize('changes', [
    {'user_id': True}, {'actor_user_id': 0}, {'membership_version': False},
    {'membership_version': 2**63}, {'desired_role': 'owner'},
    {'project_id': PROJECT.replace('-', '')}, {'caller_plugin_id': 'other'},
])
def test_membership_change_rejects_invalid_fields_before_side_effects(changes):
    """验证非法字段在产生副作用之前即被拒绝。"""
    controller, calls = service(Store())
    with pytest.raises(ValueError):
        controller.change(payload(**changes))
    assert calls == []


def test_old_membership_version_does_not_regrant_access():
    """验证旧成员版本不会重新授予访问权限。"""
    store = Store()
    store.current = {'membership_version': 5, 'desired_role': 'removed'}
    controller, calls = service(store)
    assert controller.change(payload()) == {'project_id': PROJECT, 'user_id': 42, 'membership_version': 5, 'ignored': True}
    assert calls == []


def test_same_version_with_another_role_is_rejected():
    """验证同版本携带不同角色意图时被拒绝。"""
    store = Store()
    store.current = {'membership_version': 4, 'desired_role': 'removed'}
    controller, calls = service(store)
    with pytest.raises(ValueError, match='intent'):
        controller.change(payload())
    assert calls == []


def test_role_projection_and_removal_use_the_durable_change_service():
    """验证角色投影与移除走持久化变更服务并产生审计。"""
    store = Store()
    store.current = {'membership_version': 3, 'desired_role': 'admin'}
    controller, calls = service(store)
    result = controller.change(payload(desired_role='removed'))
    assert result['ignored'] is False
    assert calls[0] == ('request', {'project_id': PROJECT, 'user_id': 42, 'desired_role': 'removed', 'membership_version': 4})
    assert calls[1][0] == 'enqueue'
    assert calls[2][0:2] == ('audit', 7)


def test_membership_directory_is_caller_scoped():
    """验证成员目录按调用方隔离。"""
    from backend.services.membership_control_plane import membership_directory
    store = Store()
    assert membership_directory(caller_plugin_id='workspace-provider', store=store, payload={'project_id': PROJECT}) == {'project_id': PROJECT, 'members': [{'user_id': 42, 'membership_version': 4}]}
    with pytest.raises(PermissionError):
        membership_directory(caller_plugin_id='other-provider', store=store, payload={'project_id': PROJECT})


def test_progress_returns_applied_and_desired_versions_without_claiming_sync():
    """验证进度返回已应用与期望版本，且不宣称同步完成。"""
    from backend.services.membership_control_plane import membership_progress

    result = membership_progress(caller_plugin_id='workspace-provider', store=Store(), payload={'project_id': PROJECT, 'page': 1})
    assert result['members'] == [{'user_id': 42, 'version': 4, 'synced_version': 3, 'role': 'read', 'state': 'pending'}]


@pytest.mark.parametrize('changed', [{'page': True}, {'page': 0}, {'page': 52}, {'page': '1'},
    {'actor_user_id': 1}, {'project_id': PROJECT.upper()}])
def test_progress_rejects_untyped_or_expanded_payload(changed):
    """验证进度查询拒绝未定型或扩展的载荷。"""
    from backend.services.membership_control_plane import membership_progress

    with pytest.raises(ValueError):
        membership_progress(caller_plugin_id='workspace-provider', store=Store(), payload={'project_id': PROJECT, 'page': 1, **changed})


def test_progress_rejects_foreign_owner_and_invocation_scope(monkeypatch):
    """验证进度查询拒绝外部归属与调用作用域之外的项目。"""
    import backend.services.membership_control_plane as module

    with pytest.raises(PermissionError):
        module.membership_progress(caller_plugin_id='other-provider', store=Store(), payload={'project_id': PROJECT, 'page': 1})
    monkeypatch.setattr(module, 'get_invocation_project_ids', lambda: ('another-project',))
    with pytest.raises(PermissionError):
        module.membership_progress(caller_plugin_id='workspace-provider', store=Store(), payload={'project_id': PROJECT, 'page': 1})


def test_membership_change_rejects_forged_final_user(monkeypatch):
    """验证成员变更拒绝伪造的最终用户身份。"""
    import backend.services.membership_control_plane as module
    controller, calls = service(Store())
    monkeypatch.setattr(module, 'get_actor_user_id', lambda _default: 99)
    with pytest.raises(PermissionError, match='actor'):
        controller.change(payload())
    assert calls == []


def test_membership_change_cannot_exceed_invocation_project_scope(monkeypatch):
    """验证成员变更不能超出调用项目作用域。"""
    import backend.services.membership_control_plane as module
    controller, calls = service(Store())
    monkeypatch.setattr(module, 'get_invocation_project_ids', lambda: ('another-project',))
    with pytest.raises(PermissionError, match='scope'):
        controller.change(payload())
    assert calls == []
