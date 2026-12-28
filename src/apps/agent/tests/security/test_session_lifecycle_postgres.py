"""真实 PostgreSQL 行锁和多连接 API 并发验收。"""
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from uuid import uuid4

import pytest
from django.db import close_old_connections,connection

from src.apps.agent import repositories as repo
from src.apps.agent.models import AgentRun,AgentSession,SessionState
from src.apps.agent.tests.security.test_history_search_api import users,client_for

pytestmark = [pytest.mark.django_db(transaction=True), pytest.mark.postgresql]


def _postgres_only():
    """SQLite 不作为 PostgreSQL 行锁语义的通过证据。"""
    if connection.vendor!='postgresql': pytest.skip('仅在隔离 PostgreSQL 验收库运行')


def _parallel(*actions):
    """每个请求使用独立连接，同时起跑且结束后释放连接。"""
    barrier=Barrier(len(actions))
    def run(action):
        """不共享事务连接。"""
        close_old_connections()
        try:
            barrier.wait(timeout=10)
            return action()
        finally: close_old_connections()
    with ThreadPoolExecutor(max_workers=len(actions)) as executor:
        return [future.result(timeout=20) for future in [executor.submit(run,action) for action in actions]]


def test_cross_source_same_fork_key_serializes_to_success_and_conflict(users):
    """同一用户跨来源复用请求键只有一个分叉，另一个返回 409。"""
    _postgres_only()
    owner=users[0]
    sources=[repo.create_session(owner,title=str(index)) for index in range(2)]
    key=str(uuid4())
    def fork(source):
        """真实 JWT 路由，不跳过 serializer 或权限。"""
        return client_for(owner).post(f'/api/agent/sessions/{source.pk}/actions',{'action':'fork','expected_version':1,'client_request_id':key},format='json').status_code
    statuses=_parallel(lambda:fork(sources[0]),lambda:fork(sources[1]))
    assert sorted(statuses)==[200,409]
    assert AgentSession.objects.filter(user=owner,fork_source__isnull=False).count()==1


def test_delete_and_revoke_do_not_deadlock(users):
    """来源删除与分享撤销使用一致锁方向，不返回死锁错误。"""
    _postgres_only()
    from src.apps.agent.services import session_lifecycle as service
    owner=users[0]
    for _ in range(5):
        source=repo.create_session(owner)
        share=service.create_share(owner,str(source.pk),{'client_request_id':uuid4(),'expected_version':1,'expires_in_days':7})
        statuses=_parallel(
            lambda:client_for(owner).delete(f'/api/agent/sessions/{source.pk}',{'expected_version':1},format='json').status_code,
            lambda:client_for(owner).post(f'/api/agent/shares/{share.pk}/revoke',{},format='json').status_code,
        )
        assert statuses==[200,200]
        source.refresh_from_db();share.refresh_from_db()
        assert source.state==SessionState.DELETED and share.revoked_at is not None


def test_archive_and_run_creation_never_leave_running_archived_session(users):
    """运行创建和归档锁同一会话行，不能出现归档仍新建运行。"""
    _postgres_only();owner=users[0]
    for _ in range(5):
        source=repo.create_session(owner)
        def start():
            """复用真实运行创建事务。"""
            try: return repo.create_run(source.pk).pk
            except ValueError: return None
        _parallel(start,lambda:client_for(owner).post(f'/api/agent/sessions/{source.pk}/actions',{'action':'archive','expected_version':1},format='json').status_code)
        source.refresh_from_db()
        assert not(source.state==SessionState.ARCHIVED and AgentRun.objects.filter(session=source).exists())
