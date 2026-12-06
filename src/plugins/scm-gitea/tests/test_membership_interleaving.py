from .test_membership_outbox import FakeMembershipService, FakeOutboxStore


def test_worker_converges_latest_removal_instead_of_replaying_a_superseded_grant():
    from backend.services.membership_outbox import MembershipOutboxWorker
    store = FakeOutboxStore()
    store.claimed = {'id': 'old', 'project_id': 'project', 'user_id': 42, 'username': 'sm-u-42', 'desired_role': 'write', 'membership_version': 1, 'operation': 'upsert', 'attempts': 1}
    store.desired = {**store.claimed, 'desired_role': 'removed', 'membership_version': 2}
    membership = FakeMembershipService()
    result = MembershipOutboxWorker(store=store, membership_service=membership, revoke_credentials=lambda _item: None).process_one()
    assert result['status'] == 'completed'
    assert result['superseded'] is True
    assert [action for action, _ in membership.calls] == ['remove', 'remove', 'remove']
    assert {row['role'] for _, row in membership.calls} == {'read', 'write', 'admin'}


def test_worker_rechecks_a_removal_during_upstream_application():
    from backend.services.membership_outbox import MembershipOutboxWorker
    store = FakeOutboxStore()
    store.claimed = {'id': 'old', 'project_id': 'project', 'user_id': 42, 'username': 'sm-u-42', 'desired_role': 'write', 'membership_version': 1, 'operation': 'upsert', 'attempts': 1}
    class InterleavingMembership(FakeMembershipService):
        def add_member(self, **kwargs):
            super().add_member(**kwargs)
            store.desired = {**store.claimed, 'desired_role': 'removed', 'membership_version': 2}
    membership = InterleavingMembership()
    result = MembershipOutboxWorker(store=store, membership_service=membership, revoke_credentials=lambda _item: None).process_one()
    assert result['status'] == 'completed'
    assert [action for action, _ in membership.calls] == ['remove', 'remove', 'add', 'remove', 'remove', 'remove']
    assert {row['role'] for _, row in membership.calls[-3:]} == {'read', 'write', 'admin'}


def test_retry_converges_latest_acl_after_two_version_changes():
    """旧写入晚于新撤权完成时，持久重试仍应用最新事实。"""
    from backend.services.membership_outbox import MembershipOutboxWorker
    store = FakeOutboxStore()
    store.claimed = {'id': 'old', 'project_id': 'project', 'user_id': 42,
                     'username': 'sm-u-42', 'desired_role': 'admin',
                     'membership_version': 1, 'operation': 'upsert', 'attempts': 1}
    active_roles: set[str] = set()
    revoked = []

    class InterleavingMembership(FakeMembershipService):
        def add_member(self, **kwargs):
            super().add_member(**kwargs)
            if kwargs['role'] == 'admin':
                store.desired = {**store.claimed, 'desired_role': 'write', 'membership_version': 2}
            elif kwargs['role'] == 'write':
                store.desired = {**store.claimed, 'desired_role': 'removed', 'membership_version': 3}
                active_roles.clear()
            active_roles.add(kwargs['role'])

        def remove_member(self, **kwargs):
            super().remove_member(**kwargs)
            active_roles.discard(kwargs['role'])

    worker = MembershipOutboxWorker(store=store, membership_service=InterleavingMembership(),
                                    revoke_credentials=lambda item: revoked.append(item))
    assert worker.process_one()['status'] == 'retry'
    assert active_roles == {'write'}
    assert not any(call[0] == 'complete' for call in store.calls)
    store.claimed['attempts'] = 2
    assert worker.process_one()['status'] == 'completed'
    assert active_roles == set()
    assert revoked[0]['membership_version'] == 3
    assert revoked[0]['desired_role'] == 'removed'


def test_retry_does_not_skip_latest_removal_after_partial_upstream_failure():
    """已发生原生写入的旧任务失败后必须继续执行撤权。"""
    from backend.services.membership_outbox import MembershipOutboxWorker
    store = FakeOutboxStore()
    store.claimed = {'id': 'old', 'project_id': 'project', 'user_id': 42,
                     'username': 'sm-u-42', 'desired_role': 'write',
                     'membership_version': 1, 'operation': 'upsert', 'attempts': 1}

    class FailingMembership(FakeMembershipService):
        def add_member(self, **kwargs):
            super().add_member(**kwargs)
            store.desired = {**store.claimed, 'desired_role': 'removed', 'membership_version': 2}
            raise RuntimeError('upstream response lost')

    assert MembershipOutboxWorker(store=store, membership_service=FailingMembership(),
                                  revoke_credentials=lambda _item: None).process_one()['status'] == 'retry'
    membership = FakeMembershipService()
    store.claimed['attempts'] = 2
    assert MembershipOutboxWorker(store=store, membership_service=membership,
                                  revoke_credentials=lambda _item: None).process_one()['status'] == 'completed'
    assert [action for action, _ in membership.calls] == ['remove', 'remove', 'remove']
