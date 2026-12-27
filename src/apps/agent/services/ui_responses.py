"""受控界面回答的校验、保存与重复提交处理。"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass,field
from typing import Mapping
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from django.db import transaction
from django.utils import timezone
from rest_framework import serializers

from src.apps.agent import repositories as repo
from src.apps.agent.models import AgentMessage, AgentRun, AgentSession, RunStatus, SessionState
from src.apps.agent.ui.schema import validate_spec
from src.apps.auth.service import get_permissions, is_super_admin_user
from src.apps.agent.services.context_builder import form_user_content
from src.apps.agent.services.ui_values import validate_field_value
from src.util.drf_serializers import RejectUnknownFieldsMixin


class UiResponseSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """只接受来源、已声明的动作和有限的回答值。"""

    type = serializers.ChoiceField(choices=("chat.ui_response",), required=False)
    client_request_id = serializers.UUIDField()
    run_id = serializers.IntegerField(min_value=1)
    tool_call_id = serializers.CharField(max_length=100)
    element_id = serializers.RegexField(r"^[a-zA-Z][a-zA-Z0-9_-]{0,63}$")
    event = serializers.ChoiceField(choices=("press", "submit", "confirm", "cancel"))
    values = serializers.JSONField(required=False, default=None)
    time_zone = serializers.CharField(max_length=100, default="UTC")

    def validate_time_zone(self, value: str) -> str:
        """校验时区名确实存在。

        Args:
            value: 客户端提交的 IANA 时区名。

        Returns:
            str: 校验通过的原值。

        Raises:
            serializers.ValidationError: 时区名无法解析时抛出。
        """
        try:
            ZoneInfo(value)
        except (ZoneInfoNotFoundError, ValueError) as error:
            raise serializers.ValidationError("时区无效") from error
        return value

    def validate_values(self, value: object) -> object:
        """限制单次回答体积，拒绝非有限数值。"""
        try:
            encoded = json.dumps(value, ensure_ascii=False, allow_nan=False)
        except (TypeError, ValueError, RecursionError) as error:
            raise serializers.ValidationError("回答必须是有效 JSON") from error
        if len(encoded.encode()) > 16384:
            raise serializers.ValidationError("回答内容过长")
        return value


class UiCallSerializer(RejectUnknownFieldsMixin,serializers.Serializer):
    """一个界面来源。"""
    run_id=serializers.IntegerField(min_value=1)
    tool_call_id=serializers.CharField(max_length=100)


class FormStateSerializer(RejectUnknownFieldsMixin,serializers.Serializer):
    """连接恢复时读取已加载表单的状态。"""
    type=serializers.ChoiceField(choices=("chat.form_state",),required=False)
    client_request_id=serializers.UUIDField()
    request_ids=serializers.ListField(child=serializers.CharField(max_length=64),max_length=100,default=list)
    ui_calls=UiCallSerializer(many=True,max_length=100,default=list)


@dataclass(frozen=True)
class UiResponseReceipt:
    """已经保存的回答及后续运行。"""

    source_message_id: int
    source_run_id: int
    tool_call_id: str
    message_id: int
    run_id: int
    sequence: int
    content: str
    created_at: str
    values: dict[str,object] = field(default_factory=dict)
    version: int = 1

    @property
    def prompt(self) -> str:
        """向模型保留字段原值，同时使用可读的消息正文。"""
        return form_user_content(self.content,self.values)

    def payload(self) -> dict[str, object]:
        """返回客户端可恢复的提交结果。"""
        return {"source_message_id": str(self.source_message_id), "source_run_id": str(self.source_run_id), "tool_call_id": self.tool_call_id, "message_id": str(self.message_id), "run_id": str(self.run_id), "seq": self.sequence, "content": self.content, "created_at": self.created_at, "version": self.version}


def _object(value: object) -> dict[str, object]:
    """收窄已经解码的界面对象。"""
    return value if isinstance(value, dict) else {}


def _call_spec(message: AgentMessage, call_id: str) -> dict[str, object] | None:
    """只读取此助手消息中已完成的展示工具。"""
    for call in message.tool_calls or []:
        if not isinstance(call, dict) or str(call.get("tool_call_id") or call.get("call_id") or "") != call_id:
            continue
        if call.get("tool_name") != "present_ui" or call.get("status") != "completed":
            continue
        result = _object(call.get("result"))
        for _ in range(3):
            if result.get("ui_version") == 1:
                return validate_spec(result.get("ui_spec"))
            result = _object(result.get("result"))
    return None


def _form_fields(spec:dict[str,object],element_id:str)->dict[str,dict[str,object]]:
    """读取本次提交所属表单的控件。"""
    elements = _object(spec["elements"])
    fields: dict[str, dict[str, object]] = {}
    pending = [element_id]
    while pending:
        element = _object(elements[pending.pop()])
        props = _object(element.get("props"))
        name = props.get("name")
        if element.get("type") in {"Input", "Select", "DatePicker", "Checkbox", "Slider", "RadioGroup", "CheckboxGroup"} and isinstance(name, str):
            if name in fields:
                raise ValueError("表单字段名称重复")
            fields[name] = element
        pending.extend(str(child) for child in element.get("children", []))
    return fields


def _validate_values(spec: dict[str, object], element_id: str, values: object, uses_values: bool, time_zone: str) -> dict[str, object]:
    """按持久化表单的字段与选项校验回答，不接受任意字段。"""
    if not uses_values:
        if values not in (None, {}):
            raise ValueError("该动作不接受表单数据")
        return {}
    if not isinstance(values, dict) or len(values) > 64:
        raise ValueError("表单数据无效")
    fields=_form_fields(spec,element_id)
    if any(name not in fields for name in values):
        raise ValueError("表单包含未知字段")
    for name, element in fields.items():
        props = _object(element.get("props"))
        value = values.get(name)
        if props.get("required") and (value in (None, "", []) or (element.get("type") == "Checkbox" and value is not True)):
            raise ValueError("请填写全部必填字段")
        if value is None:
            continue
        validate_field_value(str(element.get("type")),props,value,time_zone)
    return values


def _response_content(spec:dict[str,object],element_id:str,values:dict[str,object],label:str)->str:
    """使用控件标签与选项名称呈现回答。"""
    fields=_form_fields(spec,element_id)
    lines=[label]
    for name,value in values.items():
        props=_object(fields[name].get("props"))
        options=props.get("options",[])
        selected=value if isinstance(value,list) else [value]
        labels=[]
        for item in selected:
            match=next((str(option.get("label") or item) for option in options if isinstance(option,dict) and option.get("value")==item),None)
            labels.append(match if match is not None else ("是" if item is True else "否" if item is False else str(item)))
        lines.append(str(props.get("label") or name)+": "+"、".join(labels))
    return "\n".join(lines)


def prepare_ui_response(user_id: int, session_id: str, payload: Mapping[str, object]) -> UiResponseReceipt:
    """锁定来源并保存一次回答，重复相同回答返回原结果。"""
    if "agent.use" not in get_permissions(user_id) and not is_super_admin_user(user_id):
        raise PermissionError("无权使用 Agent")
    serializer = UiResponseSerializer(data=dict(payload))
    serializer.is_valid(raise_exception=True)
    data = serializer.validated_data
    with transaction.atomic():
        session = AgentSession.objects.select_for_update().filter(pk=session_id, user_id=user_id, state=SessionState.OPEN).first()
        if session is None:
            raise repo.NotFound("会话不存在或无权访问")
        source = None
        spec = None
        for message in AgentMessage.objects.select_for_update().filter(session=session, run_id=data["run_id"], role="assistant").order_by("-seq")[:100]:
            candidate = _call_spec(message, data["tool_call_id"])
            if candidate is not None:
                source, spec = message, candidate
                break
        if source is None or spec is None:
            raise repo.NotFound("该界面不存在或已失效")
        element = _object(_object(spec["elements"]).get(data["element_id"]))
        binding = _object(_object(element.get("on")).get(data["event"]))
        if binding.get("action") != "respond":
            raise ValueError("界面未声明该提交动作")
        params = _object(binding.get("params"))
        values = _validate_values(spec, data["element_id"], data["values"], "values" in params,data["time_zone"])
        fingerprint = hashlib.sha256(json.dumps({"element_id": data["element_id"], "event": data["event"], "values": values,"time_zone":data["time_zone"]}, sort_keys=True, ensure_ascii=False, allow_nan=False).encode()).hexdigest()
        key = "ui-response:" + hashlib.sha256(f"{source.pk}:{data['tool_call_id']}".encode()).hexdigest()
        existing = AgentMessage.objects.filter(session=session, idempotency_key=key).first()
        if existing is not None:
            if existing.metadata.get("ui_response_hash") != fingerprint:
                raise repo.VersionConflict("该界面已经提交了不同的回答")
            pointer=_object(_object(source.metadata.get("ui_responses")).get(data["tool_call_id"]))
            return UiResponseReceipt(int(source.pk), int(source.run_id), data["tool_call_id"], int(existing.pk), int(existing.run_id), int(existing.seq), existing.content_redacted, existing.created_at.isoformat(),_object(existing.metadata.get("ui_response_values")),version=int(pointer.get("version") or 1))
        if AgentRun.objects.filter(session=session, status__in=(RunStatus.QUEUED, RunStatus.RUNNING, RunStatus.WAITING_APPROVAL)).exists():
            raise repo.VersionConflict("当前会话正在处理其他消息")
        label = str(params.get("message") or "表单回答")
        content = _response_content(spec,data["element_id"],values,label)
        run = AgentRun.objects.create(session=session, user_message=content, status=RunStatus.QUEUED, idempotency_key=key)
        answer = repo.append_message(session.pk, role="user", content=content, run_id=run.pk, metadata={"ui_response_hash": fingerprint,"ui_response_values":values, "ui_response_source": {"message_id": str(source.pk), "tool_call_id": data["tool_call_id"]}}, idempotency_key=key)
        versions=_object(source.metadata.get("ui_versions"))
        version=int(versions.get(data["tool_call_id"]) or 0)+1
        receipt = UiResponseReceipt(int(source.pk), int(source.run_id), data["tool_call_id"], int(answer.pk), int(run.pk), int(answer.seq), content, answer.created_at.isoformat(),values,version=version)
        responses = _object(source.metadata.get("ui_responses"))
        pointer={key:value for key,value in receipt.payload().items() if key not in {"content","created_at"}}
        source.metadata = {**source.metadata, "ui_versions":{**versions,data["tool_call_id"]:version}, "ui_responses": {**responses, data["tool_call_id"]: pointer}}
        source.save(update_fields=["metadata"])
        return receipt


def claim_ui_run(user_id: int, session_id: str, run_id: int) -> bool:
    """只启动已保存且尚未被其他连接领取的界面回答。"""
    with transaction.atomic():
        session = AgentSession.objects.select_for_update().filter(pk=session_id, user_id=user_id, state=SessionState.OPEN).first()
        if session is None:
            raise repo.NotFound("会话不存在或无权访问")
        return bool(AgentRun.objects.filter(pk=run_id, session=session, status=RunStatus.QUEUED, idempotency_key__startswith="ui-response:").update(status=RunStatus.RUNNING, started_at=timezone.now()))


def read_form_state(user_id:int,session_id:str,payload:Mapping[str,object])->dict[str,object]:
    """读取表单当前事实，不使用消息水位代替表单状态。"""
    from src.apps.agent.models import AgentQuestion

    if "agent.use" not in get_permissions(user_id) and not is_super_admin_user(user_id):
        raise PermissionError("无权使用 Agent")
    serializer=FormStateSerializer(data=dict(payload))
    serializer.is_valid(raise_exception=True)
    data=serializer.validated_data
    session=AgentSession.objects.filter(pk=session_id,user_id=user_id,state=SessionState.OPEN).first()
    if session is None:
        raise repo.NotFound("会话不存在或无权访问")
    questions=[{"request_id":item.request_id,"answered":item.status=="answered","status":item.status,"answers":item.answers,"run_id":str(item.run_id or ""),"version":1 if item.status in {"answered","expired","cancelled"} else 0} for item in AgentQuestion.objects.filter(session=session,request_id__in=data["request_ids"])]
    wanted={(int(item["run_id"]),str(item["tool_call_id"])) for item in data["ui_calls"]}
    valid:list[dict[str,object]]=[]
    references:list[tuple[AgentMessage,str,int]]=[]
    revisions=[]
    for message in AgentMessage.objects.filter(session=session,run_id__in={item[0] for item in wanted},role="assistant").order_by("-seq"):
        for run_id,call_id in wanted:
            if message.run_id!=run_id:
                continue
            try: spec=_call_spec(message,call_id)
            except ValueError: spec=None
            if spec is None:
                continue
            valid.append({"run_id":str(run_id),"tool_call_id":call_id})
            revisions.append({"run_id":str(run_id),"tool_call_id":call_id,"version":int(_object(message.metadata.get("ui_versions")).get(call_id) or 0)})
            pointer=_object(_object(message.metadata.get("ui_responses")).get(call_id))
            raw=pointer.get("message_id")
            if isinstance(raw,str) and raw.isdecimal(): references.append((message,call_id,int(raw)))
    answers={int(item.pk):item for item in AgentMessage.objects.filter(session=session,role="user",pk__in=[item[2] for item in references])}
    receipts=[]
    for source,call_id,message_id in references:
        answer=answers.get(message_id)
        if answer is None or answer.run_id is None:
            continue
        pointer=_object(_object(source.metadata.get("ui_responses")).get(call_id))
        receipts.append(UiResponseReceipt(int(source.pk),int(source.run_id),call_id,int(answer.pk),int(answer.run_id),int(answer.seq),answer.content_redacted,answer.created_at.isoformat(),version=int(pointer.get("version") or 1)).payload())
    return {"request_ids":data["request_ids"],"questions":questions,"ui_calls":[{"run_id":str(item["run_id"]),"tool_call_id":item["tool_call_id"]} for item in data["ui_calls"]],"valid_ui_calls":valid,"ui_responses":receipts,"ui_revisions":revisions}


def truncate_ui_history(user,session_id:str,*,message_id:int)->dict[str,object]:
    """重写用户回答时，同时撤销被删除回答的界面指针。"""
    with transaction.atomic():
        session=AgentSession.objects.select_for_update().filter(pk=session_id,user_id=user.pk,state=SessionState.OPEN).first()
        if session is None:
            raise repo.NotFound("会话不存在或无权访问")
        if AgentRun.objects.filter(session=session,status__in=(RunStatus.QUEUED,RunStatus.RUNNING,RunStatus.WAITING_APPROVAL)).exists():
            raise repo.VersionConflict("当前会话正在处理其他消息")
        target=AgentMessage.objects.filter(pk=message_id,session=session,role="user").first()
        if target is None:
            raise repo.NotFound("消息不存在")
        references:dict[int,dict[str,str]]={}
        revisions=[]
        for removed in AgentMessage.objects.filter(session=session,seq__gte=target.seq,role="assistant"):
            versions=_object(removed.metadata.get("ui_versions"))
            for call in removed.tool_calls or []:
                if not isinstance(call,dict) or call.get("tool_name")!="present_ui":
                    continue
                call_id=str(call.get("tool_call_id") or call.get("call_id") or "")
                if call_id:
                    pointer=_object(_object(removed.metadata.get("ui_responses")).get(call_id))
                    revisions.append({"run_id":str(removed.run_id),"tool_call_id":call_id,"version":int(versions.get(call_id) or pointer.get("version") or 0)+1})
        for answer in AgentMessage.objects.filter(session=session,seq__gte=target.seq,role="user"):
            pointer=_object(answer.metadata.get("ui_response_source"))
            source_id=pointer.get("message_id")
            call_id=pointer.get("tool_call_id")
            if isinstance(source_id,str) and source_id.isdecimal() and isinstance(call_id,str):
                references.setdefault(int(source_id),{})[call_id]=str(answer.pk)
        for source in AgentMessage.objects.select_for_update().filter(session=session,pk__in=references,seq__lt=target.seq):
            responses=_object(source.metadata.get("ui_responses"))
            kept={key:value for key,value in responses.items() if _object(value).get("message_id")!=references[int(source.pk)].get(key)}
            versions=_object(source.metadata.get("ui_versions"))
            for call_id in responses.keys()-kept.keys():
                version=int(versions.get(call_id) or _object(responses[call_id]).get("version") or 1)+1
                versions={**versions,call_id:version}
                revisions.append({"run_id":str(source.run_id),"tool_call_id":call_id,"version":version})
            metadata={key:value for key,value in source.metadata.items() if key!="ui_responses"}
            metadata["ui_versions"]=versions
            if kept: metadata["ui_responses"]=kept
            source.metadata=metadata
            source.save(update_fields=["metadata"])
        result=repo.truncate_from_message(user,session_id,message_id=message_id)
        return {**result,"ui_revisions":revisions}
