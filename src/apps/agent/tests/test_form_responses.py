"""表单通过真实 WebSocket、认证和数据库处理的提交回归。"""
from __future__ import annotations

from unittest.mock import patch,AsyncMock
from types import SimpleNamespace
from uuid import uuid4

import pytest
from channels.db import database_sync_to_async
from channels.testing import WebsocketCommunicator

from src.apps.agent.consumer import AgentChatConsumer
from src.apps.agent.models import AgentMessage,AgentQuestion,AgentRun
from src.apps.agent import repositories as repo
from src.apps.agent.tests.security.test_ui_responses import users,source,payload
from src.apps.user_manager.models import User
from src.middleware.JWTWebSocketMiddleware import JWTAuthMiddleware
from src.util.jwtUtils import generate_access_token


async def connect(user:User,session_id:int)->WebsocketCommunicator:
    """用真实 JWT 进入会话消费者。"""
    token=await database_sync_to_async(generate_access_token)(user.id,user.userName)
    communicator=WebsocketCommunicator(JWTAuthMiddleware(AgentChatConsumer.as_asgi()),f'/ws/agent/chat/{session_id}?token={token}')
    communicator.scope['url_route']={'kwargs':{'session_id':str(session_id)}}
    accepted,_=await communicator.connect()
    assert accepted
    return communicator


async def receipt(communicator:WebsocketCommunicator,request_id:str)->dict[str,object]:
    """跳过握手和消息重放，读取指定请求的确认。"""
    for _ in range(30):
        packet=await communicator.receive_json_from(timeout=5)
        envelope=packet.get('data',{})
        result=envelope.get('payload',{})
        if envelope.get('type')=='form.response' and result.get('client_request_id')==request_id:
            return result
    raise AssertionError('未收到提交确认')


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize('failure',[ValueError('model unavailable'),RuntimeError('model resolver failed')])
async def test_ui_response_saved_once_over_websocket(users,source,settings,failure)->None:
    """同值重试不重复保存，模型不可用时回答仍已提交且失败可恢复。"""
    settings.CHANNEL_LAYERS={'default':{'BACKEND':'channels.layers.InMemoryChannelLayer'}}
    communicator=await connect(users[0],source.session_id)
    try:
        data={**payload(source),'type':'chat.ui_response'}
        with patch('src.apps.agent.services.chat.resolve_model',side_effect=failure):
            await communicator.send_json_to({'action':'agent:command','data':data})
            first=await receipt(communicator,str(data['client_request_id']))
        assert first['ok'] is True
        run=await database_sync_to_async(AgentRun.objects.get)(pk=first['receipt']['run_id'])
        assert run.status=='failed'
        data['client_request_id']=str(uuid4())
        await communicator.send_json_to({'action':'agent:command','data':data})
        repeated=await receipt(communicator,str(data['client_request_id']))
        assert repeated['ok'] is True
        assert repeated['receipt']['message_id']==first['receipt']['message_id']
        count=await database_sync_to_async(AgentMessage.objects.filter(session_id=source.session_id,role='user').count)()
        assert count==1
        data['client_request_id']=str(uuid4())
        data['values']={'name':'不同内容','runtime':'docker'}
        await communicator.send_json_to({'action':'agent:command','data':data})
        conflict=await receipt(communicator,str(data['client_request_id']))
        assert conflict['ok'] is False
    finally: await communicator.disconnect()


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_question_response_has_independent_receipt_and_rejects_foreign_session(users,source,settings)->None:
    """问答确认不复用消息水位，跨会话回答不能改写问题。"""
    settings.CHANNEL_LAYERS={'default':{'BACKEND':'channels.layers.InMemoryChannelLayer'}}
    await database_sync_to_async(AgentQuestion.objects.create)(session_id=source.session_id,run_id=source.run_id,request_id='question-one',questions=[{'id':'q1','question':'任务名称'}],status='deferred',deferred=True)
    communicator=await connect(users[0],source.session_id)
    try:
        request_id=str(uuid4())
        await communicator.send_json_to({'action':'agent:command','data':{'type':'chat.answer','client_request_id':request_id,'request_id':'question-one','answers':{'q1':'训练任务'}}})
        confirmed=await receipt(communicator,request_id)
        assert confirmed['ok'] is True
        assert 'seq' not in confirmed
        assert 'seq' not in confirmed['receipt']
        assert confirmed['receipt']['answers']=={'q1':'训练任务'}
    finally: await communicator.disconnect()
    other=await database_sync_to_async(repo.create_session)(users[1])
    communicator=await connect(users[1],other.pk)
    try:
        request_id=str(uuid4())
        await communicator.send_json_to({'action':'agent:command','data':{'type':'chat.answer','client_request_id':request_id,'request_id':'question-one','answers':{'q1':'越权改写'}}})
        denied=await receipt(communicator,request_id)
        assert denied['ok'] is False
        question=await database_sync_to_async(AgentQuestion.objects.get)(request_id='question-one')
        assert question.answers=={'q1':'训练任务'}
    finally: await communicator.disconnect()


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_ui_launch_failure_is_saved_and_still_confirms_answer(users,source,settings)->None:
    """表单提交后启动失败：回答仍已保存并返回确认，运行标记为失败。"""
    settings.CHANNEL_LAYERS={'default':{'BACKEND':'channels.layers.InMemoryChannelLayer'}}
    communicator=await connect(users[0],source.session_id)
    try:
        data={**payload(source),'type':'chat.ui_response'}
        with patch('src.apps.agent.services.chat.resolve_model',return_value=object()),patch('src.apps.agent.services.chat._launch_prepared_run',side_effect=RuntimeError('launch unavailable')):
            await communicator.send_json_to({'action':'agent:command','data':data})
            result=await receipt(communicator,str(data['client_request_id']))
        assert result['ok'] is True
        run=await database_sync_to_async(AgentRun.objects.get)(pk=result['receipt']['run_id'])
        assert run.status=='failed'
    finally: await communicator.disconnect()


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_group_delivery_failure_does_not_prevent_launch(users,source)->None:
    """组播通道不可用不阻止流式运行启动。"""
    from src.apps.agent.services import chat

    consumer=SimpleNamespace(send_envelope=AsyncMock())
    session=await database_sync_to_async(repo.get_session)(users[0],source.session_id)
    stream=AsyncMock()
    with patch.object(chat,'_broadcast_session_event',side_effect=RuntimeError('channel unavailable')),patch.object(chat,'_stream_run',stream):
        await chat._launch_prepared_run(consumer,users[0],session,source.run_id,SimpleNamespace(display_name='model',context_window=128000),'继续',1)
        task=chat._running_tasks[str(session.pk)]
        await task
    stream.assert_awaited_once()


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_ui_response_rechecks_model_authorization(users,source,settings)->None:
    """表单回答续跑前复核模型授权：授权被撤销时不起 run、回答仍已提交。"""
    settings.CHANNEL_LAYERS={'default':{'BACKEND':'channels.layers.InMemoryChannelLayer'}}
    communicator=await connect(users[0],source.session_id)
    try:
        data={**payload(source),'type':'chat.ui_response'}
        resolver=AsyncMock()
        with patch('src.apps.agent.services.chat.ensure_model_allowed',side_effect=PermissionError('当前角色不可使用该模型')),patch('src.apps.agent.services.chat.resolve_model',resolver):
            await communicator.send_json_to({'action':'agent:command','data':data})
            result=await receipt(communicator,str(data['client_request_id']))
        assert result['ok'] is True
        resolver.assert_not_awaited()
        run=await database_sync_to_async(AgentRun.objects.get)(pk=result['receipt']['run_id'])
        assert run.status=='failed'
        count=await database_sync_to_async(AgentMessage.objects.filter(session_id=source.session_id,role='user').count)()
        assert count==1
    finally: await communicator.disconnect()
