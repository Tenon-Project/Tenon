"""会话搜索与完整历史分页的归属、游标和快照边界。"""
from __future__ import annotations

from unittest.mock import patch

import pytest
from rest_framework.test import APIClient

from src.apps.agent import repositories as repo
from src.apps.agent.models import AgentMessage, AgentQuestion, AgentSession
from src.apps.core.authz.cache import invalidate_user_permissions
from src.apps.user_manager.models import User
from src.tests.security.fixtures import grant_user_codes
from src.util.jwtUtils import generate_access_token


@pytest.fixture
def users(db) -> tuple[User, User, User]:
    """两个获授权普通成员和一个无权限成员。"""
    result = tuple(User.objects.create(userName="history_"+name,password="x",passwordSalt="history_"+name) for name in ("owner","other","denied"))
    for user in result[:2]:
        grant_user_codes(user, "useAgent", group_key="history_reader", group_name="历史测试成员")
        invalidate_user_permissions(user.id)
    return result


def client_for(user:User)->APIClient:
    """使用真实 JWT 经过权限中间件。"""
    client=APIClient()
    client.credentials(HTTP_AUTHORIZATION=f"Bearer {generate_access_token(user.id,user.userName)}")
    return client


def test_cursor_walk_reads_all_messages_and_handles_gaps(users:tuple[User,User,User])->None:
    """超过旧版一千条上限的会话可完整分页，序号缺口不产生空翻页。"""
    owner,_,_=users
    session=repo.create_session(owner)
    AgentMessage.objects.bulk_create([AgentMessage(session=session,role="user",seq=index,content_redacted=f"消息 {index}") for index in range(1,1106)])
    client=client_for(owner)
    seen:list[int]=[]
    cursor:int | None=None
    while True:
        params={"limit":100}
        if cursor is not None: params["before_seq"]=cursor
        response=client.get(f"/api/agent/sessions/{session.pk}/messages",params)
        assert response.status_code==200,response.content
        data=response.json()["data"]
        seen.extend(item["seq"] for item in data["list"])
        if not data["has_more"]: break
        assert data["before_seq"] and (cursor is None or data["before_seq"]<cursor)
        cursor=data["before_seq"]
    assert sorted(seen)==list(range(1,1106))
    AgentMessage.objects.filter(session=session,seq__lt=1100).delete()
    response=client.get(f"/api/agent/sessions/{session.pk}/messages",{"limit":100})
    assert response.json()["data"]["has_more"] is False


def test_search_reaches_old_sessions_without_cross_owner_leak(users:tuple[User,User,User])->None:
    """第四十个之前的会话仍可搜索，其他用户的同词结果不可见。"""
    owner,other,denied=users
    old=repo.create_session(owner,title="发布校验")
    repo.append_message(old.pk,role="assistant",content="发布校验的详细结果")
    AgentSession.objects.bulk_create([AgentSession(user=owner,title=f"新会话 {index}") for index in range(40)])
    foreign=repo.create_session(other,title="发布校验")
    repo.append_message(foreign.pk,role="assistant",content="发布校验的私人结果")
    response=client_for(owner).get("/api/agent/search",{"q":"发布校验","limit":20})
    assert response.status_code==200,response.content
    hits=response.json()["data"]["list"]
    assert {item["session_id"] for item in hits}=={str(old.pk)}
    assert [item["match_type"] for item in hits]==["content"]
    assert hits[0]["snippet"]=="发布校验的详细结果"
    assert client_for(denied).get("/api/agent/search",{"q":"发布校验"}).status_code==403
    assert client_for(other).get(f"/api/agent/sessions/{old.pk}/messages").status_code==404


def test_title_matches_cannot_hide_content_and_repeated_messages_do_not_fill_results(users)->None:
    """内容命中优先于标题命中；同一会话只出现一次，命中消息取最新一条。"""
    owner,other,_=users
    content=repo.create_session(owner,title="集群检查")
    first=repo.append_message(content.pk,role="user",content="先检查交换机端口")
    latest=repo.append_message(content.pk,role="assistant",content="交换机端口检查完成")
    second=repo.create_session(owner,title="网络维护")
    repo.append_message(second.pk,role="user",content="交换机维护窗口为周日")
    for index in range(25):
        repo.create_session(owner,title=f"交换机记录 {index}")
    foreign=repo.create_session(other,title="交换机记录")
    repo.append_message(foreign.pk,role="assistant",content="交换机私人内容")
    response=client_for(owner).get("/api/agent/search",{"q":"交换机","limit":3})
    assert response.status_code==200,response.content
    hits=response.json()["data"]["list"]
    assert len(hits)==3
    assert len({item["session_id"] for item in hits})==3
    assert [item["match_type"] for item in hits]==["content","content","title"]
    assert {item["session_id"] for item in hits[:2]}=={str(content.pk),str(second.pk)}
    match=next(item for item in hits if item["session_id"]==str(content.pk))
    assert match["message_id"]==str(latest.pk)
    assert match["message_id"]!=str(first.pk)
    assert match["snippet"]=="交换机端口检查完成"
    response=client_for(owner).get("/api/agent/search",{"q":"交换机","limit":1})
    assert response.json()["data"]["list"][0]["session_id"]==str(second.pk)


def test_history_snapshot_does_not_skip_arriving_message(users:tuple[User,User,User])->None:
    """读取期间到达的新消息留在水位之后，下一次重放或请求可读取。"""
    owner,_,_=users
    session=repo.create_session(owner)
    repo.append_message(session.pk,role="user",content="第一条")
    original=repo.list_messages
    inserted=False
    def during_read(*args:object,**kwargs:object)->list[AgentMessage]:
        """在快照水位取得后模拟并发提交。"""
        nonlocal inserted
        if not inserted:
            inserted=True
            repo.append_message(session.pk,role="assistant",content="读取期间到达")
        return original(*args,**kwargs)
    with patch("src.apps.agent.api.sessions.repo.list_messages",side_effect=during_read):
        response=client_for(owner).get(f"/api/agent/sessions/{session.pk}/messages")
    data=response.json()["data"]
    assert data["latest_event_sequence"]==1
    assert [item["seq"] for item in data["list"]]==[1]
    response=client_for(owner).get(f"/api/agent/sessions/{session.pk}/messages")
    assert [item["seq"] for item in response.json()["data"]["list"]]==[1,2]


def test_old_history_page_restores_its_question_status(users:tuple[User,User,User])->None:
    """旧页的已答提问不受最近一百个提问的截断影响。"""
    owner,_,_=users
    session=repo.create_session(owner)
    old=repo.create_run(session.pk)
    repo.append_message(session.pk,role="assistant",run_id=old.pk,content="旧问题")
    AgentQuestion.objects.create(session=session,run=old,request_id="old-question",questions=[],answers={"q":"yes"},status="answered")
    newer=repo.create_run(session.pk)
    repo.append_message(session.pk,role="assistant",run_id=newer.pk,content="新问题")
    AgentQuestion.objects.bulk_create([AgentQuestion(session=session,run=newer,request_id=f"new-question-{index}",questions=[]) for index in range(101)])
    response=client_for(owner).get(f"/api/agent/sessions/{session.pk}/messages",{"limit":1,"before_seq":2})
    assert response.status_code==200,response.content
    questions=response.json()["data"]["questions"]
    assert len(questions)==1
    assert questions[0]["request_id"]=="old-question"
    assert questions[0]["answered"] is True
