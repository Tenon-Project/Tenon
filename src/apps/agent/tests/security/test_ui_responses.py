"""受控界面回答的来源校验、幂等、权限和回滚测试。"""
from __future__ import annotations

from unittest.mock import patch
from uuid import uuid4

import pytest
from rest_framework.exceptions import ValidationError

from src.apps.agent import repositories as repo
from src.apps.agent.models import AgentMessage, AgentRun
from src.apps.agent.services.ui_responses import prepare_ui_response,claim_ui_run,read_form_state,truncate_ui_history
from src.apps.core.authz.cache import invalidate_user_permissions
from src.apps.user_manager.models import User
from src.tests.security.fixtures import grant_user_codes


@pytest.fixture
def users(db)->tuple[User,User,User]:
    """获授权用户、另一用户和无权限用户。"""
    result=tuple(User.objects.create(userName='ui_'+name,password='x',passwordSalt='ui_'+name) for name in ('owner','other','denied'))
    for user in result[:2]:
        grant_user_codes(user,"useAgent",group_key="ui_member",group_name="界面测试成员")
        invalidate_user_permissions(user.id)
    return result


@pytest.fixture
def source(users:tuple[User,User,User])->AgentMessage:
    """真实助手消息中保存的展示工具与表单。"""
    session=repo.create_session(users[0])
    run=repo.create_run(session.pk)
    repo.complete_run(run.pk)
    spec={'root':'form','elements':{
        'form':{'type':'Form','props':{},'children':['name','runtime','submit'],'on':{'submit':{'action':'respond','params':{'message':'配置任务','values':{'$event':''}}}}},
        'name':{'type':'Input','props':{'name':'name','label':'任务名称','required':True,'maxLength':10}},
        'runtime':{'type':'Select','props':{'name':'runtime','label':'环境','required':True,'options':[{'label':'容器','value':'docker'},{'label':'Python','value':'python'}]}},
        'submit':{'type':'Button','props':{'label':'保存','submit':True}},
    }}
    return repo.append_message(session.pk,role='assistant',run_id=run.pk,tool_calls=[{'tool_name':'present_ui','tool_call_id':'call-ui','status':'completed','result':{'ui_version':1,'ui_spec':spec}}])


def payload(source:AgentMessage)->dict[str,object]:
    """构造绑定真实来源的提交。"""
    return {'client_request_id':str(uuid4()),'run_id':source.run_id,'tool_call_id':'call-ui','element_id':'form','event':'submit','values':{'name':'测试任务','runtime':'docker'}}


def test_ui_response_commits_once_and_claims_once(users:tuple[User,User,User],source:AgentMessage)->None:
    """同值重试返回同一消息，后续运行只领取一次。"""
    data=payload(source)
    first=prepare_ui_response(users[0].id,str(source.session_id),data)
    second=prepare_ui_response(users[0].id,str(source.session_id),{**data,'client_request_id':str(uuid4())})
    assert first==second
    assert AgentMessage.objects.filter(session_id=source.session_id,role='user').count()==1
    assert AgentRun.objects.filter(session_id=source.session_id).count()==2
    source.refresh_from_db()
    pointer=source.metadata['ui_responses']['call-ui']
    assert pointer['message_id']==str(first.message_id)
    assert 'content' not in pointer
    assert claim_ui_run(users[0].id,str(source.session_id),first.run_id) is True
    assert claim_ui_run(users[0].id,str(source.session_id),first.run_id) is False
    with pytest.raises(repo.VersionConflict):
        prepare_ui_response(users[0].id,str(source.session_id),{**data,'values':{'name':'另一项','runtime':'docker'}})


@pytest.mark.parametrize('values',[{}, {'name':'测试任务','runtime':'unknown'},{'name':'太长太长太长太长太长太长','runtime':'docker'},{'name':'测试任务','runtime':'docker','command':'delete'},{'name':{'html':'<script>'},'runtime':'docker'}])
def test_ui_response_validates_persisted_fields(users:tuple[User,User,User],source:AgentMessage,values:object)->None:
    """客户端不能绕过来源表单的必填、长度、选项和字段限制。"""
    with pytest.raises((ValueError,ValidationError)):
        prepare_ui_response(users[0].id,str(source.session_id),{**payload(source),'values':values})
    assert not AgentMessage.objects.filter(session_id=source.session_id,role='user').exists()


def test_ui_response_rejects_foreign_sources_and_unknown_actions(users:tuple[User,User,User],source:AgentMessage)->None:
    """跨用户、跨会话、未知动作和未知字段都不能产生回答。"""
    data=payload(source)
    with pytest.raises(repo.NotFound): prepare_ui_response(users[1].id,str(source.session_id),data)
    with pytest.raises(PermissionError): prepare_ui_response(users[2].id,str(source.session_id),data)
    other=repo.create_session(users[0])
    with pytest.raises(repo.NotFound): prepare_ui_response(users[0].id,str(other.pk),data)
    with pytest.raises(ValueError): prepare_ui_response(users[0].id,str(source.session_id),{**data,'event':'press'})
    with pytest.raises(ValidationError): prepare_ui_response(users[0].id,str(source.session_id),{**data,'execute':'command'})
    source.delete()
    with pytest.raises(repo.NotFound): prepare_ui_response(users[0].id,str(other.pk),data)


def test_ui_response_rolls_back_run_message_and_pointer(users:tuple[User,User,User],source:AgentMessage)->None:
    """消息写入失败时，不留下运行或已提交标记。"""
    with patch('src.apps.agent.services.ui_responses.repo.append_message',side_effect=RuntimeError('database unavailable')):
        with pytest.raises(RuntimeError): prepare_ui_response(users[0].id,str(source.session_id),payload(source))
    source.refresh_from_db()
    assert 'ui_responses' not in source.metadata
    assert AgentRun.objects.filter(session_id=source.session_id).count()==1
    assert AgentMessage.objects.filter(session_id=source.session_id).count()==1


def test_ui_state_and_truncate_restore_unanswered_form(users,source)->None:
    """表单状态查询按权限过滤；truncate 仅在运行收敛后放行，恢复未回答态后再次提交版本递增。"""
    data=payload(source)
    saved=prepare_ui_response(users[0].id,str(source.session_id),data)
    query={'client_request_id':str(uuid4()),'ui_calls':[{'run_id':source.run_id,'tool_call_id':'call-ui'}]}
    state=read_form_state(users[0].id,str(source.session_id),query)
    assert state['ui_responses'][0]['message_id']==str(saved.message_id)
    with pytest.raises(repo.NotFound): read_form_state(users[1].id,str(source.session_id),query)
    with pytest.raises(PermissionError): read_form_state(users[2].id,str(source.session_id),query)
    with pytest.raises(repo.VersionConflict): truncate_ui_history(users[0],str(source.session_id),message_id=saved.message_id)
    assert claim_ui_run(users[0].id,str(source.session_id),saved.run_id)
    with pytest.raises(repo.VersionConflict): truncate_ui_history(users[0],str(source.session_id),message_id=saved.message_id)
    repo.complete_run(saved.run_id)
    truncate_ui_history(users[0],str(source.session_id),message_id=saved.message_id)
    state=read_form_state(users[0].id,str(source.session_id),query)
    assert state['ui_responses']==[]
    assert state['ui_revisions']==[{'run_id':str(source.run_id),'tool_call_id':'call-ui','version':2}]
    assert state['valid_ui_calls']==[{'run_id':str(source.run_id),'tool_call_id':'call-ui'}]
    replacement=prepare_ui_response(users[0].id,str(source.session_id),{**data,'values':{'name':'更正名称','runtime':'python'}})
    assert replacement.message_id!=saved.message_id
    assert replacement.version==3


def test_unrelated_tool_cannot_register_an_interactive_form(users,source)->None:
    """来源消息的工具不是 present_ui 时，不能注册交互式表单。"""
    source.tool_calls[0]['tool_name']='plugin.some_tool'
    source.save(update_fields=['tool_calls'])
    with pytest.raises(repo.NotFound): prepare_ui_response(users[0].id,str(source.session_id),payload(source))


@pytest.mark.parametrize(('kind','props','value'),[
    ('Checkbox',{'required':True},False),
    ('Input',{'minLength':3},'ab'),
    ('Input',{'maxLength':0},'a'),
    ('Input',{'inputType':'number','min':1,'max':10},'0.5'),
    ('Input',{'inputType':'number'},'nan'),
    ('Input',{'inputType':'number'},'1e999'),
    ('DatePicker',{},'2026-02-30'),
    ('DatePicker',{'min':'2026-11-01'},'2026-10-31'),
    ('DatePicker',{'inputType':'time'},'24:00'),
    ('DatePicker',{'inputType':'datetime','max':'2026-11-13T09:00Z'},'2026-11-13T18:00+08:00'),
    ('Slider',{'min':0,'max':10,'step':2},3),
    ('Slider',{'min':0,'max':10,'step':0},2),
    ('CheckboxGroup',{'options':[{'value':'a','label':'A'},{'value':'b','label':'B'}]},['a','a']),
])
def test_control_constraints_cannot_be_bypassed(users,source,kind,props,value)->None:
    """控件约束（必填/长度/数值范围/步长/选项/日期时间）客户端无法绕过。"""
    spec=source.tool_calls[0]['result']['ui_spec']
    spec['elements']['name']={'type':kind,'props':{'name':'name',**props}}
    source.save(update_fields=['tool_calls'])
    with pytest.raises(ValueError): prepare_ui_response(users[0].id,str(source.session_id),{**payload(source),'values':{'name':value,'runtime':'docker'}})
    assert not AgentMessage.objects.filter(session_id=source.session_id,role='user').exists()


@pytest.mark.parametrize(('kind','props','value'),[
    ('Input',{'inputType':'number','min':1,'max':10},'2.5'),
    ('Slider',{'min':0.1,'max':1,'step':0.1},0.3),
    ('DatePicker',{},'2024-02-29'),
    ('DatePicker',{'inputType':'time','max':'12:00:00.5'},'12:00:00.4'),
    ('DatePicker',{'inputType':'datetime','max':'2026-11-13T09:00Z'},'2026-11-13T17:00+08:00'),
])
def test_valid_control_values_keep_original_precision(users,source,kind,props,value)->None:
    """合法值原样保存：浮点精度、闰日与时间边界不被篡改。"""
    source.tool_calls[0]['result']['ui_spec']['elements']['name']={'type':kind,'props':{'name':'name',**props}}
    source.save(update_fields=['tool_calls'])
    result=prepare_ui_response(users[0].id,str(source.session_id),{**payload(source),'values':{'name':value,'runtime':'docker'}})
    assert result.values['name']==value
