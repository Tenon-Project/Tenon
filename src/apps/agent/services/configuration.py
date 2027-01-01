"""子智能体与两级指令配置的归属、校验和事务。"""
from __future__ import annotations

from src.apps.agent import prompt_templates as templates

import hashlib
import json
from collections.abc import Mapping

from django.db import IntegrityError,transaction
from django.db.models import Q
from django.utils import timezone
from rest_framework import serializers

from src.apps.agent import repositories as repo
from src.apps.agent.models import AgentInstructionDocument,AgentSubagentProfile
from src.apps.agent.permissions import MANAGE_INSTRUCTIONS, MANAGE_SUBAGENTS
from src.apps.agent.services.planning import require_agent_user
from src.apps.agent.subagents import BUILTIN_ROLES,SUBAGENT_FORBIDDEN_TOOLS,allowed_tools_for
from src.apps.auth.service import get_permissions,is_super_admin_user
from src.apps.user_manager.models import User
from src.util.drf_serializers import RejectUnknownFieldsMixin

COLORS=("yellow","rose","orange","green","cyan","blue","purple","pink")
PROFILE_FIELDS=("scope","name","description","color","provider_key","model_name","thinking_mode","tool_mode","allowed_tools","system_prompt","inject_instructions","enabled")


class ProfileSerializer(RejectUnknownFieldsMixin,serializers.Serializer):
    """子智能体配置的有限字段。"""

    scope=serializers.ChoiceField(choices=("user","system"))
    name=serializers.CharField(max_length=80)
    description=serializers.CharField(max_length=1000,allow_blank=True,default="")
    color=serializers.ChoiceField(choices=COLORS,default="yellow")
    provider_key=serializers.CharField(max_length=100,allow_blank=True,default="")
    model_name=serializers.CharField(max_length=200,allow_blank=True,default="")
    thinking_mode=serializers.ChoiceField(choices=("auto","off","low","medium","high","max","xhigh"),default="auto")
    tool_mode=serializers.ChoiceField(choices=("all","custom"),default="all")
    allowed_tools=serializers.ListField(child=serializers.CharField(max_length=150),max_length=500,default=list)
    system_prompt=serializers.CharField(max_length=32000,allow_blank=True,default="",trim_whitespace=False)
    inject_instructions=serializers.BooleanField(default=True)
    enabled=serializers.BooleanField(default=True)


class ProfileCreateSerializer(ProfileSerializer):
    """带请求标识的创建载荷。"""

    client_request_id=serializers.UUIDField()


class ProfileUpdateSerializer(ProfileSerializer):
    """带版本的完整配置更新。"""

    expected_version=serializers.IntegerField(min_value=0)


class ConfigVersionSerializer(RejectUnknownFieldsMixin,serializers.Serializer):
    """切换和删除的版本校验。"""

    expected_version=serializers.IntegerField(min_value=0)


class ConfigQuerySerializer(RejectUnknownFieldsMixin,serializers.Serializer):
    """配置查询不接受客户端身份参数。"""


class InstructionSerializer(ConfigVersionSerializer):
    """AGENTS.md 编辑内容。"""

    content=serializers.CharField(max_length=64000,allow_blank=True,trim_whitespace=False)


def can_manage_system(user:User,permission:str=MANAGE_SUBAGENTS)->bool:
    """系统配置需要独立管理权限。"""
    return is_super_admin_user(user.pk) or permission in get_permissions(user.pk)


def _scope_owner(user:User,scope:str,*,write:bool,permission:str=MANAGE_SUBAGENTS)->User | None:
    """确定配置的真实归属，不接受客户端 owner。"""
    require_agent_user(user)
    if scope not in {"system","user"}:
        raise ValueError("配置作用域无效")
    if scope=="system":
        if write and not can_manage_system(user,permission):
            raise PermissionError("只有管理员可以修改系统配置")
        return None
    return user


def _audit(user:User,kind:str,scope:str,resource_id:str,version:int)->None:
    """提交后发布配置摘要，不把私人指令写进全局审计。"""
    from src.apps.core.audit.publisher import default_audit_publisher

    default_audit_publisher.write(action_id="agent.config.change",actor=user,payload={"kind":kind,"scope":scope,"version":version},target_type=kind,target_id=resource_id,content_params={"kind":kind,"scope":scope})


def _builtin(key:str)->dict[str,object]:
    """静态角色作为可编辑的系统默认模板。"""
    role=BUILTIN_ROLES[key]
    return {"id":"builtin:"+key,"role_key":key,"builtin_key":key,"scope":"system","name":role.display_name,"description":role.description,"color":"yellow","provider_key":"","model_name":"","thinking_mode":"auto","tool_mode":"custom","allowed_tools":list(allowed_tools_for(role,parent_mode="full_access")),"system_prompt":role.prompt,"inject_instructions":True,"enabled":True,"version":0}


def profile_payload(record:AgentSubagentProfile)->dict[str,object]:
    """公开配置字段，不暴露 owner、请求标识或内部摘要。"""
    profile_id="builtin:"+record.builtin_key if record.builtin_key else str(record.pk)
    return {"id":profile_id,"role_key":record.builtin_key or "profile:"+str(record.pk),"builtin_key":record.builtin_key or "","scope":record.scope,"name":record.name,"description":record.description,"color":record.color,"provider_key":record.provider_key,"model_name":record.model_name,"thinking_mode":record.thinking_mode,"tool_mode":record.tool_mode,"allowed_tools":record.allowed_tools,"system_prompt":record.system_prompt,"inject_instructions":record.inject_instructions,"enabled":record.enabled,"version":record.version}


def list_profiles(user:User,*,only_enabled:bool=False)->list[dict[str,object]]:
    """列出系统模板、系统配置和本人配置。"""
    require_agent_user(user)
    records=list(AgentSubagentProfile.objects.filter(Q(scope="system")|Q(owner=user),deleted_at__isnull=True).order_by("scope","name","pk"))
    overrides={item.builtin_key for item in records if item.builtin_key}
    result=[_builtin(key) for key in BUILTIN_ROLES if key not in overrides]+[profile_payload(item) for item in records]
    return [item for item in result if not only_enabled or item["enabled"]]


def get_profile(user:User,profile_id:str,*,write:bool=False,lock:bool=False)->AgentSubagentProfile | dict[str,object]:
    """取得可见配置，私有标识不泄露给其他用户。"""
    require_agent_user(user)
    builtin=profile_id.removeprefix("builtin:") if profile_id.startswith("builtin:") else ""
    if builtin and builtin not in BUILTIN_ROLES:
        raise repo.NotFound("子智能体不存在")
    query=AgentSubagentProfile.objects.select_for_update() if lock else AgentSubagentProfile.objects.all()
    query=query.filter(Q(scope="system")|Q(owner=user),deleted_at__isnull=True)
    numeric=profile_id.isascii() and profile_id.isdecimal() and len(profile_id)<=19 and 0<int(profile_id)<=9223372036854775807
    record=query.filter(builtin_key=builtin).first() if builtin else query.filter(pk=int(profile_id)).first() if numeric else None
    if record is None:
        if builtin:
            _scope_owner(user,"system",write=write)
            return _builtin(builtin)
        raise repo.NotFound("子智能体不存在")
    _scope_owner(user,record.scope,write=write)
    return record


def _validated(user:User,data:Mapping[str,object])->dict[str,object]:
    """校验模型和工具都来自已有目录。"""
    from src.apps.agent.llm import list_available_models
    from src.apps.agent.services.model_access import ensure_model_allowed, filter_allowed_selections
    from src.apps.agent.services.tool_catalog import available_tools

    result={key:data[key] for key in PROFILE_FIELDS}
    _scope_owner(user,str(result["scope"]),write=True)
    if len(str(result["system_prompt"]).encode())>64000:
        raise ValueError("提示词内容过长")
    if result["enabled"] and (result["provider_key"] or result["model_name"]):
        ensure_model_allowed(user.pk,str(result["provider_key"]),str(result["model_name"]))
    model=next((item for item in filter_allowed_selections(user.pk,list_available_models()) if item["provider_key"]==result["provider_key"] and item["model_name"]==result["model_name"]),None)
    if result["enabled"] and (result["provider_key"] or result["model_name"]):
        if model is None:
            raise ValueError("所选模型不可用")
        if result["thinking_mode"] not in {"auto","off",*(model.get("reasoning_levels") or [])}:
            raise ValueError("所选模型不支持该思考级别")
    elif result["enabled"] and not result["provider_key"] and result["thinking_mode"]!="auto":
        raise ValueError("继承模型时请同时继承思考级别")
    available={item.name for item in available_tools(user,"full_access") if item.name not in SUBAGENT_FORBIDDEN_TOOLS and item.risk_level.value in {"read","write"}}
    if result["tool_mode"]=="all": result["allowed_tools"]=[]
    selected=result["allowed_tools"]
    if not isinstance(selected,list) or len(set(selected))!=len(selected) or result["enabled"] and any(item not in available for item in selected):
        raise ValueError("可用工具包含重复项或无权使用的工具")
    if result["enabled"] and model is not None and not model.get("supports_tools",True) and (result["tool_mode"]=="all" or selected):
        raise ValueError("所选模型不支持工具，请选择自定义工具并清空工具列表")
    return result


def create_profile(user:User,payload:Mapping[str,object])->dict[str,object]:
    """创建配置，同值重试返回原记录。"""
    serializer=ProfileCreateSerializer(data=dict(payload));serializer.is_valid(raise_exception=True)
    data=_validated(user,serializer.validated_data)
    key=hashlib.sha256(f"profile:{user.pk}:{serializer.validated_data['client_request_id']}".encode()).hexdigest()
    fingerprint=hashlib.sha256(json.dumps(data,sort_keys=True,ensure_ascii=False).encode()).hexdigest()
    owner=_scope_owner(user,str(data["scope"]),write=True)
    if data["scope"]=="system" and data["name"] in {item.display_name for item in BUILTIN_ROLES.values()}:
        raise ValueError("该名称属于内置子智能体，请编辑对应配置")
    try:
        with transaction.atomic():
            User.objects.select_for_update().get(pk=user.pk)
            old=AgentSubagentProfile.objects.filter(idempotency_key=key).first()
            if old is not None:
                if old.creation_hash!=fingerprint: raise repo.VersionConflict("请求标识对应不同配置")
                return profile_payload(old)
            if AgentSubagentProfile.objects.filter(scope=data["scope"],owner=owner,deleted_at__isnull=True).count()>=100:
                raise ValueError("该作用域最多保留 100 个子智能体配置")
            record=AgentSubagentProfile.objects.create(owner=owner,**data,idempotency_key=key,creation_hash=fingerprint)
            _audit(user,"subagent_profile",record.scope,str(record.pk),record.version)
            return profile_payload(record)
    except IntegrityError as error:
        raise repo.VersionConflict("该作用域已存在同名子智能体") from error


def update_profile(user:User,profile_id:str,payload:Mapping[str,object])->dict[str,object]:
    """在行锁内更新配置并校验乐观版本。"""
    serializer=ProfileUpdateSerializer(data=dict(payload));serializer.is_valid(raise_exception=True)
    data=_validated(user,serializer.validated_data)
    try:
        with transaction.atomic():
            current=get_profile(user,profile_id,write=True,lock=True)
            snapshot=current if isinstance(current,dict) else profile_payload(current)
            if snapshot["scope"]!=data["scope"]: raise ValueError("配置作用域不能修改")
            if all(snapshot[key]==data[key] for key in PROFILE_FIELDS): return snapshot
            if snapshot["version"]!=serializer.validated_data["expected_version"]: raise repo.VersionConflict("配置已更新，请重新读取")
            if isinstance(current,dict):
                current=AgentSubagentProfile.objects.create(owner=None,builtin_key=str(current["builtin_key"]),**data)
            else:
                AgentSubagentProfile.objects.filter(pk=current.pk).update(**data,version=current.version+1,updated_at=timezone.now())
                current.refresh_from_db()
            _audit(user,"subagent_profile",current.scope,profile_id,current.version)
            return profile_payload(current)
    except IntegrityError as error:
        raise repo.VersionConflict("配置名称或版本冲突，请重新读取") from error


def delete_profile(user:User,profile_id:str,version:int)->None:
    """软删除个人或系统自定义配置，内置模板用停用代替删除。"""
    with transaction.atomic():
        current=get_profile(user,profile_id,write=True,lock=True)
        if isinstance(current,dict) or current.builtin_key: raise ValueError("内置子智能体不能删除，可以停用")
        if current.version!=version: raise repo.VersionConflict("配置已更新，请重新读取")
        current.deleted_at=timezone.now();current.enabled=False;current.version+=1
        current.save(update_fields=["deleted_at","enabled","version","updated_at"])
        _audit(user,"subagent_profile",current.scope,profile_id,current.version)


def read_instruction(user:User,scope:str)->dict[str,object]:
    """读取本人或系统的 AGENTS.md。"""
    owner=_scope_owner(user,scope,write=False,permission=MANAGE_INSTRUCTIONS)
    record=AgentInstructionDocument.objects.filter(scope=scope,owner=owner).first()
    return {"name":"AGENTS.md","scope":scope,"content":record.content if record else "","version":record.version if record else 0,"can_edit":scope=="user" or can_manage_system(user,MANAGE_INSTRUCTIONS)}


def write_instruction(user:User,scope:str,payload:Mapping[str,object])->dict[str,object]:
    """按作用域与版本保存 AGENTS.md。"""
    owner=_scope_owner(user,scope,write=True,permission=MANAGE_INSTRUCTIONS)
    serializer=InstructionSerializer(data=dict(payload));serializer.is_valid(raise_exception=True)
    data=serializer.validated_data
    if len(data["content"].encode())>128000: raise ValueError("指令内容过长")
    try:
        with transaction.atomic():
            User.objects.select_for_update().get(pk=user.pk)
            record=AgentInstructionDocument.objects.select_for_update().filter(scope=scope,owner=owner).first()
            if record is not None and record.content==data["content"]: return read_instruction(user,scope)
            if (record.version if record else 0)!=data["expected_version"]: raise repo.VersionConflict("AGENTS.md 已更新，请重新读取")
            if record is None: record=AgentInstructionDocument.objects.create(scope=scope,owner=owner,content=data["content"])
            else:
                record.content=data["content"];record.version+=1
                record.save(update_fields=["content","version","updated_at"])
            _audit(user,"agent_instructions",scope,str(record.pk),record.version)
    except IntegrityError as error:
        raise repo.VersionConflict("AGENTS.md 已由其他请求创建，请重新读取") from error
    return read_instruction(user,scope)


def instruction_context(user:User)->str:
    """按系统、用户顺序组合指令，不包含其他用户的文档。"""
    require_agent_user(user)
    records=AgentInstructionDocument.objects.filter(Q(scope="system")|Q(scope="user",owner=user)).order_by("scope")
    parts=[templates.TEXT["configuration"]]
    for record in records:
        if record.content.strip():
            label = templates.TEXT["system_document" if record.scope == "system" else "user_document"]
            parts.append(f"{label}:\n{record.content}")
    return "\n\n".join(parts) if len(parts)>1 else ""


def execution_profile(user:User,key:str)->dict[str,object]:
    """解析可发起任务的配置，不把未知或停用角色退化为其他角色。"""
    profile_id="builtin:"+key if key in BUILTIN_ROLES else key.removeprefix("profile:")
    record=get_profile(user,profile_id)
    payload=record if isinstance(record,dict) else profile_payload(record)
    if not payload["enabled"]: raise PermissionError("该子智能体已停用")
    return payload


def profile_options(user:User)->dict[str,object]:
    """配置表单使用现有供应商目录和已授权工具，不增加执行通道。"""
    from src.apps.agent.llm import list_available_models
    from src.apps.agent.services.tool_catalog import available_tools
    from src.apps.agent.services.model_access import filter_allowed_selections

    return {"models":filter_allowed_selections(user.pk,list_available_models()),"tools":[{"name":spec.name,"description":spec.description,"category":spec.category,"risk_level":spec.risk_level.value} for spec in available_tools(user,"full_access") if spec.name not in SUBAGENT_FORBIDDEN_TOOLS and spec.risk_level.value in {"read","write"}],"can_manage_system":can_manage_system(user)}
