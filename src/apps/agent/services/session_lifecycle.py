"""会话管理、分叉与只读分享。"""
from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
from datetime import timedelta
from hashlib import sha256
import json
import re
from urllib.parse import parse_qsl,urlsplit,unquote
from uuid import UUID

from django.core import signing
from django.db import transaction
from django.db.models import F,Max
from django.utils import timezone
from rest_framework import serializers

from src.apps.agent import repositories as repo
from src.apps.agent.models import AgentMessage,AgentRun,AgentSession,AgentSessionShare,AgentSharedMessage,Role,RunStatus,SessionState
from src.apps.agent.security.sanitizer import sanitize_payload,sanitize_text
from src.apps.agent.services.configuration import require_agent_user
from src.apps.agent.tools.modes import session_permission_mode
from src.apps.core.audit.publisher import default_audit_publisher
from src.apps.user_manager.models import User
from src.util.drf_serializers import RejectUnknownFieldsMixin


class JsonIntegerField(serializers.IntegerField):
    """JSON 正文中的版本和边界必须是真正的整数。"""
    def to_internal_value(self,data):
        """拒绝布尔值、数字字符串和浮点数的隐式转换。"""
        if type(data) is not int: raise serializers.ValidationError("必须填写整数")
        return super().to_internal_value(data)


class SessionActionSerializer(RejectUnknownFieldsMixin,serializers.Serializer):
    """会话菜单动作，不接受客户端指定归属。"""

    action=serializers.ChoiceField(choices=("rename","pin","unpin","archive","unarchive","fork"))
    expected_version=JsonIntegerField(min_value=1)
    title=serializers.CharField(required=False,allow_blank=False,max_length=200)
    through_seq=JsonIntegerField(required=False,min_value=1)
    client_request_id=serializers.UUIDField(required=False)

    def validate(self,attrs):
        """按动作限定字段，分叉重试必须有稳定请求标识。"""
        action=attrs["action"]
        allowed={"action","expected_version"}
        if action=="rename":
            allowed.add("title")
            if "title" not in attrs: raise serializers.ValidationError({"title":"请输入会话名称"})
        if action=="fork":
            allowed.update({"title","through_seq","client_request_id"})
            if "client_request_id" not in attrs: raise serializers.ValidationError({"client_request_id":"缺少请求标识"})
        if set(attrs)-allowed: raise serializers.ValidationError("该动作不接受额外字段")
        return attrs


class ShareCreateSerializer(RejectUnknownFieldsMixin,serializers.Serializer):
    """创建有期限的登录分享快照。"""

    client_request_id=serializers.UUIDField()
    expected_version=JsonIntegerField(min_value=1)
    expires_in_days=serializers.ChoiceField(choices=(1,7,30),default=7)
    through_seq=JsonIntegerField(required=False,min_value=1)

    def validate_expires_in_days(self,value):
        """分享期限不接受布尔值或字符串。"""
        if "expires_in_days" in self.initial_data and type(self.initial_data["expires_in_days"]) is not int:
            raise serializers.ValidationError("必须填写整数天数")
        return value


class ShareReadSerializer(RejectUnknownFieldsMixin,serializers.Serializer):
    """分享消息分页，限制单页正文数量。"""

    after_seq=serializers.IntegerField(min_value=0,default=0)
    limit=serializers.IntegerField(min_value=1,max_value=100,default=50)


class ShareAccessSerializer(RejectUnknownFieldsMixin,serializers.Serializer):
    """分享凭证仅从专用请求头读取，不进入日志路径。"""
    token=serializers.RegexField(r"^[A-Za-z0-9_:.-]{40,200}$")


class SessionListQuerySerializer(RejectUnknownFieldsMixin,serializers.Serializer):
    """按归档状态分页读取本人会话。"""

    state=serializers.ChoiceField(choices=("open","archived","all"),default="open")
    currentPage=serializers.IntegerField(min_value=1,default=1)
    pageSize=serializers.IntegerField(min_value=1,max_value=200,default=50)


@dataclass(frozen=True)
class SessionPage:
    """固定排序下的本人会话页。"""
    records:tuple[AgentSession,...]
    total:int
    current_page:int
    max_page:int


def list_sessions_page(user:User,*,state:str,page:int,size:int)->SessionPage:
    """置顶优先，普通会话按创建时间稳定分页。"""
    require_agent_user(user)
    query=AgentSession.objects.filter(user=user).exclude(state=SessionState.DELETED)
    if state!="all": query=query.filter(state=state)
    total=query.count()
    records=tuple(query.order_by(F("pinned_at").desc(nulls_last=True),"-created_at","-id")[(page-1)*size:page*size])
    return SessionPage(records,total,page,max(1,(total+size-1)//size))


def _key(kind:str,user:User,request_id:object)->str:
    """幂等标识限定用户与操作。"""
    return kind+":"+sha256(f"{user.pk}:{request_id}".encode()).hexdigest()


def _fingerprint(value:dict)->str:
    """为已验证的创建参数生成稳定摘要。"""
    return sha256(json.dumps(value,sort_keys=True,default=str,ensure_ascii=False).encode()).hexdigest()


def _owned(user:User,session_id:str)->AgentSession:
    """事务内锁定本人未删除的会话。"""
    require_agent_user(user)
    session=AgentSession.objects.select_for_update().filter(pk=session_id,user=user).exclude(state=SessionState.DELETED).first()
    if session is None: raise repo.NotFound("会话不存在或无权访问")
    return session


def _audit(user:User,session:AgentSession,action:str)->None:
    """只记录会话动作，不将正文或分享凭证写入全局审计。"""
    default_audit_publisher.write(action_id="agent.session.manage",actor=user,target_type="agent.session",target_id=str(session.pk),payload={"action":action,"version":session.version},content_params={"action":action})


def perform_action(user:User,session_id:str,data:dict)->AgentSession:
    """以会话版本串行执行菜单动作，失败不写入半份分叉。"""
    action=data["action"]
    with transaction.atomic():
        source=_owned(user,session_id)
        if action=="fork":
            User.objects.select_for_update().get(pk=user.pk)
            key=_key("session-fork",user,data["client_request_id"])
            fingerprint=_fingerprint({**data,"source_id":str(source.pk)})
            existing=AgentSession.objects.filter(user=user,idempotency_key=key).first()
            if existing:
                if existing.metadata.get("fork_request_hash")!=fingerprint: raise repo.VersionConflict("相同请求标识对应不同分叉参数")
                return existing
        unchanged=(action=="pin" and source.pinned_at is not None or action=="unpin" and source.pinned_at is None or action=="archive" and source.state==SessionState.ARCHIVED or action=="unarchive" and source.state==SessionState.OPEN or action=="rename" and source.title==data["title"].strip())
        if unchanged: return source
        if source.version!=data["expected_version"]: raise repo.VersionConflict("会话已更新，请刷新后重试")
        if action in {"archive","fork"} and AgentRun.objects.filter(session=source,status__in=(RunStatus.QUEUED,RunStatus.RUNNING,RunStatus.WAITING_APPROVAL)).exists():
            raise repo.VersionConflict("会话仍在运行，请结束后再操作")
        if action=="fork":
            boundary=AgentMessage.objects.filter(session=source).aggregate(value=Max("seq"))["value"] or 0
            through=data.get("through_seq",boundary)
            if through>boundary: raise ValueError("分叉边界超出会话消息范围")
            rows=[];size=0
            for row in AgentMessage.objects.filter(session=source,seq__lte=through).order_by("seq","id").iterator(chunk_size=20):
                size+=len(row.content_redacted.encode())+len(json.dumps(row.tool_calls,ensure_ascii=False,default=str).encode())+len(json.dumps(row.metadata,ensure_ascii=False,default=str).encode())
                if len(rows)>=10000 or size>8*1024*1024: raise ValueError("会话过大，请选择较早的分叉位置")
                rows.append(row)
            target=AgentSession.objects.create(user=user,title=data.get("title",source.title),mode=source.mode,provider_key=source.provider_key,model_name=source.model_name,skill_key=source.skill_key,fork_source=source,fork_source_seq=through,idempotency_key=key,metadata={"permission_mode":session_permission_mode(source.mode,source.metadata),"fork_request_hash":fingerprint})
            safe_keys=("attachments","text_segments","compaction_summary","summarized_count")
            AgentMessage.objects.bulk_create([AgentMessage(session=target,seq=index+1,role=row.role,content_redacted=row.content_redacted,tool_calls=deepcopy(row.tool_calls),tool_call_id=row.tool_call_id,metadata={"forked_history":True,**{key:deepcopy(row.metadata[key]) for key in safe_keys if key in row.metadata}}) for index,row in enumerate(rows)],batch_size=100)
            try:
                old_summary=int(source.metadata.get("compaction_summary_message_id") or 0)
                old_boundary=max(0,int(source.metadata.get("compaction_boundary_seq") or 0))
            except (TypeError,ValueError): old_summary=old_boundary=0
            summary_seq=next((index+1 for index,row in enumerate(rows) if row.pk==old_summary and row.metadata.get("compaction_summary")),None)
            if summary_seq:
                summary=AgentMessage.objects.get(session=target,seq=summary_seq)
                boundary=sum(row.seq<=old_boundary for row in rows)
                target.metadata={**target.metadata,"compaction_boundary_seq":boundary,"compaction_summary_message_id":summary.pk}
                target.save(update_fields=["metadata"])
            _audit(user,target,"fork")
            return target
        if action=="rename":
            source.title=data["title"].strip()
            source.metadata={**source.metadata,"title_source":"manual"}
        elif action in {"pin","unpin"}: source.pinned_at=timezone.now() if action=="pin" else None
        elif action in {"archive","unarchive"}: source.state=SessionState.ARCHIVED if action=="archive" else SessionState.OPEN
        source.version+=1
        source.save(update_fields=["title","metadata","pinned_at","state","version","updated_at"])
        _audit(user,source,action)
        return source


def _share_text(text:str)->str:
    """分享不携带原消息中的临时下载签名或认证查询参数。"""
    def clean(match:re.Match)->str:
        """隐藏链接中的凭据与临时签名，保留可读路径。

        Args:
            match: 命中的链接文本匹配对象。

        Returns:
            str: 原链接，或替换为「临时链接已隐藏」「无效链接」占位。
        """
        url=match.group(0)
        try:
            parsed=urlsplit(url)
            if parsed.username or parsed.password: return "[临时链接已隐藏]"
            parts=[unquote(part).rstrip('.,;!?') for part in parsed.path.split('/')]+[unquote(parsed.fragment)]
            signed=r"[.A-Za-z0-9_-]{20,}(?::[A-Za-z0-9_-]{1,16})?:[A-Za-z0-9_-]{30,}|[A-Za-z0-9_-]{20,}(?:\.[A-Za-z0-9_-]+)?\.[A-Za-z0-9_-]{30,}"
            if any(re.fullmatch(signed,part) for part in parts if part): return "[临时链接已隐藏]"
            query=parse_qsl(parsed.query,keep_blank_values=True)
            if any(key.lower()=="key" or any(fragment in key.lower() for fragment in ("token","ticket","signature","credential","secret","api_key","apikey","api-key","password","authorization")) for key,_ in query): return "[临时链接已隐藏]"
        except ValueError: return "[无效链接]"
        return url
    return re.sub(r'''(?:https?://|/)[^\s<>"'`\[\]{}()]+''',clean,sanitize_text(text))


def share_payload(share:AgentSessionShare)->dict[str,object]:
    """只在所有者管理接口返回分享凭证。"""
    return {"id":str(share.pk),"token":signing.Signer(salt="agent.session.share").sign(str(share.pk)),"title":share.title,"expires_at":share.expires_at.isoformat(),"revoked":share.revoked_at is not None,"created_at":share.created_at.isoformat()}


def create_share(user:User,session_id:str,data:dict)->AgentSessionShare:
    """原子保存消息正文快照，后续会话改写不修改已创建的分享。"""
    with transaction.atomic():
        source=_owned(user,session_id)
        User.objects.select_for_update().get(pk=user.pk)
        key=_key("session-share",user,data["client_request_id"])
        fingerprint=_fingerprint({**data,"source_id":str(source.pk)})
        existing=AgentSessionShare.objects.filter(owner=user,idempotency_key=key).first()
        if existing:
            if existing.creation_hash!=fingerprint: raise repo.VersionConflict("相同请求标识对应不同分享参数")
            return existing
        if source.version!=data["expected_version"]: raise repo.VersionConflict("会话已更新，请刷新后重试")
        active=AgentSessionShare.objects.filter(owner=user,revoked_at__isnull=True,expires_at__gt=timezone.now())
        if active.count()>=20 or active.filter(session=source).count()>=10:
            raise ValueError("分享链接数量已达上限，请先撤销旧链接")
        if AgentSessionShare.objects.filter(owner=user,created_at__gte=timezone.now()-timedelta(days=1)).count()>=100:
            raise ValueError("分享次数已达上限，请稍后再试")
        boundary=AgentMessage.objects.filter(session=source).aggregate(value=Max("seq"))["value"] or 0
        through=data.get("through_seq",boundary)
        if through>boundary: raise ValueError("分享边界超出会话消息范围")
        rows=[]
        size=0
        for message in AgentMessage.objects.filter(session=source,seq__lte=through,role__in=[Role.USER,Role.ASSISTANT]).order_by("seq","id").iterator(chunk_size=100):
            content=_share_text(message.content_redacted)
            for call in message.tool_calls or []:
                if not isinstance(call,dict): continue
                result=call.get("result")
                if result is not None:
                    rendered=_share_text(json.dumps(sanitize_payload(result),ensure_ascii=False,default=str))
                    content+="\n\n```json\n"+rendered[:16000]+("\n[工具结果过长，已截断]" if len(rendered)>16000 else "")+"\n```"
            size+=len(content.encode())
            if size>8*1024*1024 or len(rows)>=10000: raise ValueError("会话过大，请从需要的位置分叉后分享")
            rows.append((message.seq,message.role,content))
        share=AgentSessionShare.objects.create(session=source,owner=user,title=_share_text(source.title)[:200],through_seq=through,expires_at=timezone.now()+timedelta(days=data["expires_in_days"]),idempotency_key=key,creation_hash=fingerprint)
        AgentSharedMessage.objects.bulk_create([AgentSharedMessage(share=share,seq=seq,role=role,content=content) for seq,role,content in rows],batch_size=100)
        _audit(user,source,"share")
        return share


def list_shares(user:User,session_id:str)->list[dict[str,object]]:
    """列出本人会话的最近分享链接。"""
    require_agent_user(user)
    if not AgentSession.objects.filter(pk=session_id,user=user).exclude(state=SessionState.DELETED).exists(): raise repo.NotFound("会话不存在或无权访问")
    return [share_payload(share) for share in AgentSessionShare.objects.filter(owner=user,session_id=session_id).order_by("-created_at")[:100]]


def revoke_share(user:User,share_id:UUID)->None:
    """撤销本人分享，重复撤销不产生重复审计。"""
    require_agent_user(user)
    with transaction.atomic():
        share=AgentSessionShare.objects.select_for_update().filter(pk=share_id,owner=user).first()
        if share is None: raise repo.NotFound("分享不存在或无权访问")
        if share.revoked_at is not None: return
        share.revoked_at=timezone.now();share.save(update_fields=["revoked_at"])
        share.messages.all().delete()
        _audit(user,share.session,"revoke-share")


def read_share(user:User,share_id:UUID,token:str,*,after_seq:int,limit:int)->dict[str,object]:
    """已登录用户仅能读取有效分享的静态正文。"""
    if not user.pk or user.disable: raise PermissionError("当前用户不可用")
    try:
        signed_id=UUID(signing.Signer(salt="agent.session.share").unsign(token))
        if signed_id!=share_id: raise ValueError("分享凭证与路径不匹配")
    except (ValueError,signing.BadSignature): raise repo.NotFound("分享不存在或已失效") from None
    share=AgentSessionShare.objects.filter(pk=share_id,revoked_at__isnull=True,expires_at__gt=timezone.now(),owner__disable=False).exclude(session__state=SessionState.DELETED).first()
    if share is None: raise repo.NotFound("分享不存在或已失效")
    messages=list(share.messages.filter(seq__gt=after_seq).order_by("seq","id")[:limit+1])
    return {"title":share.title,"expires_at":share.expires_at.isoformat(),"messages":[{"seq":message.seq,"role":message.role,"content":message.content} for message in messages[:limit]],"has_more":len(messages)>limit,"next_seq":messages[min(len(messages),limit)-1].seq if messages else after_seq}
