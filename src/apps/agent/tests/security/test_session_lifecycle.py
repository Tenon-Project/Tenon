"""会话菜单和登录分享的真实 JWT API、归属与事务回归。"""
from unittest.mock import patch
from datetime import timedelta
from uuid import uuid4

from django.utils import timezone
import pytest
from rest_framework.test import APIClient

from src.apps.agent import repositories as repo
from src.apps.agent.models import AgentMessage,AgentRun,AgentSession,AgentSessionShare,AgentSharedMessage,SessionState
from src.apps.agent.services import session_lifecycle as service
from src.apps.agent.tests.security.test_history_search_api import users,client_for
from src.apps.agent.tests.security.test_agent_configuration import admin
from src.apps.audit.models import Audit


def command(actor,session,action,**extra):
    """通过真实路由提交菜单动作。"""
    return client_for(actor).post(f"/api/agent/sessions/{session.pk}/actions",{"action":action,"expected_version":session.version,**extra},format="json")


@pytest.mark.parametrize("role",["member","admin"])
def test_menu_actions_owned_versioned_and_persistent(users,admin,role,django_capture_on_commit_callbacks):
    """管理员和普通用户都只能管理本人会话；重试不重复更改。"""
    actor=admin if role=="admin" else users[0]
    session=repo.create_session(actor,title="会话")
    with django_capture_on_commit_callbacks(execute=True):
        response=command(actor,session,"pin")
    assert response.status_code==200,response.content
    assert response.json()["data"]["pinned"] is True
    assert command(actor,session,"pin").status_code==200
    assert Audit.objects.filter(user=actor,action_id="agent.session.manage").count()==1
    assert command(actor,session,"rename",title="旧版本").status_code==409
    session.refresh_from_db()
    assert command(actor,session,"rename",title="新会话").status_code==200
    assert repo.rename_session_if_untitled(session.pk,"不应覆盖") is False
    session.refresh_from_db()
    assert command(actor,session,"archive").status_code==200
    session.refresh_from_db();assert session.state==SessionState.ARCHIVED
    page=client_for(actor).get("/api/agent/sessions").json()["data"]
    assert str(session.pk) not in {item["id"] for item in page["list"]}
    archived=client_for(actor).get("/api/agent/sessions",{"state":"archived"}).json()["data"]
    assert archived["list"][0]["id"]==str(session.pk)
    with pytest.raises(ValueError,match="归档"): repo.create_run(session.pk)
    assert command(actor,session,"unarchive").status_code==200
    foreign=repo.create_session(users[1],title="私人会话")
    assert command(actor,foreign,"pin").status_code==404
    assert command(users[2],session,"pin").status_code==403


def test_actions_reject_extra_fields_and_invalid_types(users):
    """权限和参数在进入事务服务前校验。"""
    session=repo.create_session(users[0])
    client=client_for(users[0]);url=f"/api/agent/sessions/{session.pk}/actions"
    for payload in ({},{"action":"unknown","expected_version":1},{"action":"pin","expected_version":True},{"action":"pin","expected_version":"1"},{"action":"pin","expected_version":1,"user_id":users[1].pk},{"action":"pin","expected_version":1,"title":"额外字段"},{"action":"rename","expected_version":1,"title":"  "},{"action":"fork","expected_version":1}):
        assert client.post(url,payload,format="json").status_code==400
    session.refresh_from_db();assert session.version==1 and session.pinned_at is None
    assert client.post("/api/agent/sessions/999999/actions",{"action":"pin","expected_version":1},format="json").status_code==404


def test_fork_copies_history_without_active_authority_and_is_idempotent(users):
    """分叉保留历史证据，审批、目标和表单回执不被继承。"""
    owner=users[0];session=repo.create_session(owner,title="源会话")
    repo.append_message(session.pk,role="user",content="检查发布")
    repo.append_message(session.pk,role="assistant",content="已检查",tool_calls=[{"name":"present_ui","result":{"ui_version":1}}],metadata={"ui_responses":{"call":{"values":{"accepted":True}}},"secret":"not-copy"})
    request_id=str(uuid4())
    first=command(owner,session,"fork",client_request_id=request_id,through_seq=2)
    assert first.status_code==200,first.content
    target_id=first.json()["data"]["id"]
    assert command(owner,session,"fork",client_request_id=request_id,through_seq=2).json()["data"]["id"]==target_id
    assert command(owner,session,"fork",client_request_id=request_id,through_seq=1).status_code==409
    target=AgentSession.objects.get(pk=target_id)
    assert target.user_id==owner.pk and target.fork_source_id==session.pk
    rows=list(AgentMessage.objects.filter(session=target).order_by("seq"))
    assert [row.content_redacted for row in rows]==["检查发布","已检查"]
    assert all(row.run_id is None and row.metadata=={"forked_history":True} for row in rows)
    assert rows[1].tool_calls[0]["name"]=="present_ui"
    assert AgentRun.objects.filter(session=target).count()==0
    assert command(owner,session,"fork",client_request_id=str(uuid4()),through_seq=3).status_code==400


def test_active_run_blocks_archive_and_fork(users):
    """归档和分叉不能与尚未结束的模型运行竞争。"""
    owner=users[0];session=repo.create_session(owner)
    repo.create_run(session.pk)
    assert command(owner,session,"archive").status_code==409
    assert command(owner,session,"fork",client_request_id=str(uuid4())).status_code==409
    assert client_for(owner).delete(f"/api/agent/sessions/{session.pk}",{"expected_version":session.version},format="json").status_code==409


def test_list_pagination_pin_scope_and_unknown_queries(users):
    """长会话列表稳定分页，置顶不包含其他用户对象。"""
    owner=users[0]
    rows=[repo.create_session(owner,title=f"会话 {index}") for index in range(55)]
    command(owner,rows[0],"pin")
    repo.create_session(users[1],title="不可见")
    first=client_for(owner).get("/api/agent/sessions",{"pageSize":30}).json()["data"]
    second=client_for(owner).get("/api/agent/sessions",{"pageSize":30,"currentPage":2}).json()["data"]
    assert (first["total"],first["maxPage"])==(55,2)
    assert first["list"][0]["id"]==str(rows[0].pk)
    assert len({item["id"] for item in first["list"]+second["list"]})==55
    assert client_for(owner).get("/api/agent/sessions",{"state":"invalid"}).status_code==400
    assert client_for(owner).get("/api/agent/sessions",{"owner":users[1].pk}).status_code==400


def test_share_requires_login_is_static_and_redacts_credentials(users):
    """分享是只读快照，登录而无 Agent 权限的收件人也可读取。"""
    owner,other,reader=users
    session=repo.create_session(owner,title="分享检查")
    original=repo.append_message(session.pk,role="assistant",content="结果 https://example.com/file?token=private-download",tool_calls=[{"name":"probe","args":{"secret":"never-copy"},"result":{"status":"ok","password":"hidden-password"}}])
    request_id=str(uuid4())
    url=f"/api/agent/sessions/{session.pk}/shares"
    payload={"client_request_id":request_id,"expected_version":1,"expires_in_days":7}
    response=client_for(owner).post(url,payload,format="json")
    assert response.status_code==200,response.content
    share=response.json()["data"];link="/api/agent/shared/"+share["id"];headers={"HTTP_X_AGENT_SHARE_TOKEN":share["token"]}
    # 匿名访问先被 DRF 的 IsAuthenticated 拦下（401），不是「已认证但无权限」
    # 的 403；断言未登录不得读取即可，具体状态码不改变安全结论。
    assert APIClient().get(link,**headers).status_code in (401, 403)
    assert client_for(reader).get(link,**headers).status_code==200
    content=client_for(other).get(link,**headers).json()["data"]
    assert "private-download" not in str(content) and "hidden-password" not in str(content) and "never-copy" not in str(content)
    assert "ok" in content["messages"][0]["content"]
    AgentMessage.objects.filter(pk=original.pk).update(content_redacted="原会话已修改")
    assert "原会话已修改" not in str(client_for(reader).get(link,**headers).json())
    assert client_for(owner).post(url,payload,format="json").json()["data"]["id"]==share["id"]
    assert client_for(owner).post(url,{**payload,"expires_in_days":30},format="json").status_code==409
    assert client_for(other).post(f"/api/agent/shares/{share['id']}/revoke",{},format="json").status_code==404
    assert client_for(owner).post(f"/api/agent/shares/{share['id']}/revoke",{},format="json").status_code==200
    assert client_for(owner).post(f"/api/agent/shares/{share['id']}/revoke",{},format="json").status_code==200
    assert client_for(reader).get(link,**headers).status_code==404


def test_share_expiration_tampering_deleted_source_and_pagination(users):
    """过期、篡改和已删除来源不可读，分页无遗漏。"""
    owner,_,reader=users;session=repo.create_session(owner)
    AgentMessage.objects.bulk_create([AgentMessage(session=session,seq=index,role="assistant",content_redacted=str(index)) for index in range(1,126)])
    share=service.create_share(owner,str(session.pk),{"client_request_id":uuid4(),"expected_version":1,"expires_in_days":1})
    token=service.share_payload(share)["token"];url="/api/agent/shared/"+str(share.pk);headers={"HTTP_X_AGENT_SHARE_TOKEN":token}
    collected=[];after=0
    while True:
        response=client_for(reader).get(url,{"after_seq":after,"limit":50},**headers)
        assert response.status_code==200,response.content
        data=response.json()["data"];collected.extend(item["seq"] for item in data["messages"])
        if not data["has_more"]: break
        after=data["next_seq"]
    assert collected==list(range(1,126))
    assert client_for(reader).get(url,HTTP_X_AGENT_SHARE_TOKEN=token+"x").status_code==404
    AgentSessionShare.objects.filter(pk=share.pk).update(expires_at=timezone.now())
    assert client_for(reader).get(url,**headers).status_code==404
    AgentSessionShare.objects.filter(pk=share.pk).update(expires_at=timezone.now()+timedelta(days=1))
    AgentSession.objects.filter(pk=session.pk).update(state=SessionState.DELETED)
    assert client_for(reader).get(url,**headers).status_code==404


def test_share_failure_rolls_back_snapshot_and_fork_failure_rolls_back_session(users):
    """批量保存失败不留下可访问的空分享或半份分叉。"""
    owner=users[0];session=repo.create_session(owner);repo.append_message(session.pk,role="user",content="事实")
    with patch.object(AgentSharedMessage.objects,"bulk_create",side_effect=RuntimeError("storage unavailable")):
        with pytest.raises(RuntimeError): service.create_share(owner,str(session.pk),{"client_request_id":uuid4(),"expected_version":1,"expires_in_days":7})
    assert not AgentSessionShare.objects.exists()
    with patch.object(AgentMessage.objects,"bulk_create",side_effect=RuntimeError("storage unavailable")):
        with pytest.raises(RuntimeError): service.perform_action(owner,str(session.pk),{"action":"fork","client_request_id":uuid4(),"expected_version":1})
    assert AgentSession.objects.filter(user=owner).count()==1


def test_session_and_run_idempotency_cannot_cross_owner_or_session(users):
    """相同外部请求键在不同用户和不同会话之间互不读取。"""
    first=repo.create_session(users[0],title="甲",idempotency_key="same-key")
    second=repo.create_session(users[1],title="乙",idempotency_key="same-key")
    assert first.pk!=second.pk
    assert repo.create_session(users[0],title="甲",idempotency_key="same-key").pk==first.pk
    assert client_for(users[0]).post("/api/agent/sessions",{"title":"冲突","idempotency_key":"same-key"},format="json").status_code==409
    run1=repo.create_run(first.pk,user_message="甲",idempotency_key="same-run")
    run2=repo.create_run(second.pk,user_message="乙",idempotency_key="same-run")
    assert run1.pk!=run2.pk
    assert repo.create_run(first.pk,user_message="甲",idempotency_key="same-run").pk==run1.pk


def test_share_scrubs_title_userinfo_and_local_capability_links(users,settings):
    """绝对与相对票据链接及 URL 用户信息不进入分享正文或标题。"""
    from src.apps.s3_storage.tickets import issue_ticket
    ticket=issue_ticket(op="get",bucket="private",key="private-file",expires=60)
    secret_url="/api/s3/storage/object/"+ticket
    owner=users[0];session=repo.create_session(owner,title="https://user:private-password@example.com/file")
    repo.append_message(session.pk,role="assistant",content=f"[本地附件]({secret_url}) https://example.com{secret_url} https://user:private-password@example.com/path",tool_calls=[{"name":"query","result":{"url":secret_url}}])
    share=service.create_share(owner,str(session.pk),{"client_request_id":uuid4(),"expected_version":1,"expires_in_days":7})
    assert "private-password" not in share.title
    content=AgentSharedMessage.objects.get(share=share).content
    assert ticket not in content and "private-password" not in content


def test_share_credential_stays_out_of_request_path(users):
    """签名通过专用请求头传送，URL 和计数路径只有公开 UUID。"""
    owner,_,reader=users;session=repo.create_session(owner)
    share=service.create_share(owner,str(session.pk),{"client_request_id":uuid4(),"expected_version":1,"expires_in_days":7})
    token=service.share_payload(share)["token"]
    url="/api/agent/shared/"+str(share.pk)
    assert client_for(reader).get(url).status_code==404
    response=client_for(reader).get(url,HTTP_X_AGENT_SHARE_TOKEN=token)
    assert response.status_code==200
    assert token not in response.wsgi_request.path
    assert response["Cache-Control"]=="private, no-store"
    assert client_for(reader).get("/api/agent/shared/"+str(uuid4()),HTTP_X_AGENT_SHARE_TOKEN=token).status_code==404


def test_share_cleanup_is_bounded_resumable_and_releases_deleted_source(users):
    """到期和已删除来源正文可回收，重跑不重复计数。"""
    from src.apps.agent.services.maintenance import purge_share_snapshots
    owner=users[0];session=repo.create_session(owner);repo.append_message(session.pk,role="user",content="静态内容")
    created=[service.create_share(owner,str(session.pk),{"client_request_id":uuid4(),"expected_version":1,"expires_in_days":7}) for _ in range(3)]
    AgentSessionShare.objects.filter(pk__in=[share.pk for share in created[:2]]).update(expires_at=timezone.now()-timedelta(seconds=1))
    first=purge_share_snapshots(limit=1)
    assert first["shares_deleted"]==1
    second=purge_share_snapshots(limit=1)
    assert second["shares_deleted"]==1
    assert AgentSessionShare.objects.count()==1
    repo.delete_session(owner,session.pk,expected_version=1)
    created[2].refresh_from_db();assert created[2].revoked_at is not None
    assert purge_share_snapshots(limit=1)["share_messages_deleted"]==1
    assert purge_share_snapshots(limit=1)["share_messages_deleted"]==0


def test_fork_keeps_effective_compaction_context(users):
    """分叉映射摘要指针与消息边界，不把全部已压缩原文再次投喂。"""
    owner=users[0];source=repo.create_session(owner)
    for index in range(1,9): repo.append_message(source.pk,role="user",content=f"消息 {index}")
    summary=repo.append_message(source.pk,role="system",content="保留的约束",metadata={"compaction_summary":True})
    source.metadata={"compaction_boundary_seq":5,"compaction_summary_message_id":summary.pk};source.save(update_fields=["metadata"])
    target=service.perform_action(owner,str(source.pk),{"action":"fork","expected_version":1,"client_request_id":uuid4()})
    context=repo.context_history(owner,target.pk)
    assert [message.content_redacted for message in context.messages]==["消息 6","消息 7","消息 8","保留的约束"]
    assert target.metadata["compaction_summary_message_id"]!=summary.pk
