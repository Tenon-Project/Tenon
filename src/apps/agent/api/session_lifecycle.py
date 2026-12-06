"""会话菜单与已登录分享的 HTTP 适配。"""
from rest_framework.request import Request

from src.apps.agent import repositories as repo
from src.apps.agent.api.common import current_user,conflict,forbidden,invalid,not_found
from src.apps.agent.api.sessions import _session_payload
from src.apps.agent.services import session_lifecycle as service
from src.util.response_serializers import api_success
from src.util.i18n_tools import I18nText


def _respond(action):
    """只将可预期业务错误映射为公开错误。"""
    try: return api_success(action())
    except repo.NotFound: return not_found(I18nText(key="agent.sessions.unavailable",fallback="会话或分享不存在，或无权访问"))
    except repo.VersionConflict as error:
        key="running" if "仍在运行" in str(error) else "conflict"
        return conflict(I18nText(key="agent.sessions."+key,fallback=str(error)))
    except PermissionError: return forbidden(I18nText(key="api.common.permissionDenied",fallback="没有操作此会话的权限"))
    except LookupError: return forbidden(I18nText(key="api.auth.tokenMissing",fallback="请先登录"))
    except ValueError as error:
        keys={"分享链接数量已达上限，请先撤销旧链接":"shareLimit","分享次数已达上限，请稍后再试":"shareRateLimit","会话过大，请选择较早的分叉位置":"tooLarge","会话过大，请从需要的位置分叉后分享":"tooLarge","分享边界超出会话消息范围":"invalidBoundary","分叉边界超出会话消息范围":"invalidBoundary"}
        return invalid(I18nText(key="agent.sessions."+keys.get(str(error),"actionFailed"),fallback=str(error)))


def action(request:Request,session_id:int):
    """执行本人会话的已校验菜单动作。"""
    return _respond(lambda:_session_payload(service.perform_action(current_user(request),str(session_id),request.validated_data)))


def shares(request:Request,session_id:int):
    """创建或列出本人会话的分享链接。"""
    return _respond(lambda:{"list":service.list_shares(current_user(request),str(session_id))} if request.method=="GET" else service.share_payload(service.create_share(current_user(request),str(session_id),request.validated_data)))


def revoke(request:Request,share_id):
    """撤销操作只接受所有者，不从请求体读取身份。"""
    def execute():
        """复用服务事务执行撤销。"""
        service.revoke_share(current_user(request),share_id)
        return {"revoked":True}
    return _respond(execute)


def read(request:Request,share_id):
    """任何有效登录用户可读取持有的有效分享凭证。"""
    access=service.ShareAccessSerializer(data={"token":request.headers.get("X-Agent-Share-Token","")})
    if not access.is_valid():
        response=not_found(I18nText(key="agent.sessions.invalidShare",fallback="分享不存在或已失效"))
        response["Cache-Control"]="private, no-store"
        return response
    response=_respond(lambda:service.read_share(current_user(request),share_id,access.validated_data["token"],after_seq=request.validated_data["after_seq"],limit=request.validated_data["limit"]))
    response["Cache-Control"]="private, no-store"
    response["Vary"]="Authorization"
    return response
