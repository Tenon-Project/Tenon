from types import SimpleNamespace

import pytest


PROJECT = '123e4567-e89b-12d3-a456-426614174000'


class Store:
    def __init__(self):
        self.mapping = {'owner_plugin_id': 'workspace-provider', 'local_object_id': PROJECT}
        self.current = None

    def get_object_mapping(self, kind, project_id):
        assert kind == 'organization'
        assert project_id == PROJECT
        return self.mapping

    def get_desired_membership(self, project_id, user_id):
        return self.current

    def membership_directory(self, project_id):
        return ({'user_id': 42, 'membership_version': 4},)

    def membership_progress(self, project_id, page_number):
        assert project_id == PROJECT and page_number == 1
        return {'project_id': PROJECT, 'page': 1, 'total': 1, 'members': [
            {'user_id': 42, 'version': 4, 'synced_version': 3, 'role': 'read', 'state': 'pending'}]}


def payload(**changes):
    return {'project_id': PROJECT, 'user_id': 42, 'actor_user_id': 7, 'desired_role': 'read', 'membership_version': 4, **changes}


def service(store):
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
    controller, calls = service(Store())
    with pytest.raises(ValueError):
        controller.change(payload(**changes))
    assert calls == []


def test_old_membership_version_does_not_regrant_access():
    store = Store()
    store.current = {'membership_version': 5, 'desired_role': 'removed'}
    controller, calls = service(store)
    assert controller.change(payload()) == {'project_id': PROJECT, 'user_id': 42, 'membership_version': 5, 'ignored': True}
    assert calls == []


def test_same_version_with_another_role_is_rejected():
    store = Store()
    store.current = {'membership_version': 4, 'desired_role': 'removed'}
    controller, calls = service(store)
    with pytest.raises(ValueError, match='intent'):
        controller.change(payload())
    assert calls == []


def test_role_projection_and_removal_use_the_durable_change_service():
    store = Store()
    store.current = {'membership_version': 3, 'desired_role': 'admin'}
    controller, calls = service(store)
    result = controller.change(payload(desired_role='removed'))
    assert result['ignored'] is False
    assert calls[0] == ('request', {'project_id': PROJECT, 'user_id': 42, 'desired_role': 'removed', 'membership_version': 4})
    assert calls[1][0] == 'enqueue'
    assert calls[2][0:2] == ('audit', 7)


def test_membership_directory_is_caller_scoped():
    from backend.services.membership_control_plane import membership_directory
    store = Store()
    assert membership_directory(caller_plugin_id='workspace-provider', store=store, payload={'project_id': PROJECT}) == {'project_id': PROJECT, 'members': [{'user_id': 42, 'membership_version': 4}]}
    with pytest.raises(PermissionError):
        membership_directory(caller_plugin_id='other-provider', store=store, payload={'project_id': PROJECT})


def test_progress_returns_applied_and_desired_versions_without_claiming_sync():
    from backend.services.membership_control_plane import membership_progress

    result = membership_progress(caller_plugin_id='workspace-provider', store=Store(), payload={'project_id': PROJECT, 'page': 1})
    assert result['members'] == [{'user_id': 42, 'version': 4, 'synced_version': 3, 'role': 'read', 'state': 'pending'}]


@pytest.mark.parametrize('changed', [{'page': True}, {'page': 0}, {'page': 52}, {'page': '1'},
    {'actor_user_id': 1}, {'project_id': PROJECT.upper()}])
def test_progress_rejects_untyped_or_expanded_payload(changed):
    from backend.services.membership_control_plane import membership_progress

    with pytest.raises(ValueError):
        membership_progress(caller_plugin_id='workspace-provider', store=Store(), payload={'project_id': PROJECT, 'page': 1, **changed})


def test_progress_rejects_foreign_owner_and_invocation_scope(monkeypatch):
    import backend.services.membership_control_plane as module

    with pytest.raises(PermissionError):
        module.membership_progress(caller_plugin_id='other-provider', store=Store(), payload={'project_id': PROJECT, 'page': 1})
    monkeypatch.setattr(module, 'get_invocation_project_ids', lambda: ('another-project',))
    with pytest.raises(PermissionError):
        module.membership_progress(caller_plugin_id='workspace-provider', store=Store(), payload={'project_id': PROJECT, 'page': 1})


def test_membership_change_rejects_forged_final_user(monkeypatch):
    import backend.services.membership_control_plane as module
    controller, calls = service(Store())
    monkeypatch.setattr(module, 'get_actor_user_id', lambda _default: 99)
    with pytest.raises(PermissionError, match='actor'):
        controller.change(payload())
    assert calls == []


def test_membership_change_cannot_exceed_invocation_project_scope(monkeypatch):
    import backend.services.membership_control_plane as module
    controller, calls = service(Store())
    monkeypatch.setattr(module, 'get_invocation_project_ids', lambda: ('another-project',))
    with pytest.raises(PermissionError, match='scope'):
        controller.change(payload())
    assert calls == []
