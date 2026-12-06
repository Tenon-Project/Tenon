"""子智能体与 AGENTS.md 的请求适配。"""
from __future__ import annotations

from collections.abc import Callable

from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.exceptions import ValidationError

from src.apps.agent import repositories as repo
from src.apps.agent.api.common import current_user,conflict,forbidden,not_found,invalid
from src.apps.agent.services import configuration as service
from src.util.response_serializers import api_success,api_error,api_fail
from src.util.i18n_tools import I18nText


def _respond(action:Callable[[],object])->Response:
    """将服务结果和可预期错误映射为统一响应。"""
    try: return api_success(action())
    except PermissionError: return api_fail(I18nText(key="agent.settings.errorPermission",fallback="没有修改此配置的权限"),code="FORBIDDEN",http_status=403)
    except repo.NotFound: return api_fail(I18nText(key="agent.settings.errorNotFound",fallback="配置不存在或无权访问"),code="NOT_FOUND",http_status=404)
    except repo.VersionConflict: return api_fail(I18nText(key="agent.settings.errorConflict",fallback="配置已更新或名称冲突，请重新读取后操作"),code="CONFLICT",http_status=409)
    except ValueError as error:
        keys={"所选模型不可用":"errorModel","所选模型不支持该思考级别":"errorThinking","继承模型时请同时继承思考级别":"errorThinkingInherited","可用工具包含重复项或无权使用的工具":"errorTools","所选模型不支持工具，请选择自定义工具并清空工具列表":"errorModelTools","内置子智能体不能删除，可以停用":"errorBuiltinDelete","配置作用域不能修改":"errorScope","指令内容过长":"errorInstructionsLength"}
        return api_error(I18nText(key="agent.settings."+keys.get(str(error),"errorInvalid"),fallback=str(error)),code="INVALID_REQUEST",http_status=400)


def profiles(request:Request)->Response:
    """读取可见配置或创建当前作用域配置。"""
    user=current_user(request)
    if request.method=="GET":
        return _respond(lambda:{"list":service.list_profiles(user),"can_manage_system":service.can_manage_system(user)})
    return _respond(lambda:service.create_profile(user,request.validated_data))


def profile_options(request:Request)->Response:
    """提供真实模型和工具选择项。"""
    return _respond(lambda:service.profile_options(current_user(request)))


def profile_detail(request:Request,profile_id:str)->Response:
    """读取、修改或软删除同一可见配置。"""
    user=current_user(request)
    def execute()->object:
        """按已验证请求执行单个配置动作。"""
        if request.method=="GET":
            record=service.get_profile(user,profile_id)
            return record if isinstance(record,dict) else service.profile_payload(record)
        if request.method=="DELETE":
            service.delete_profile(user,profile_id,request.validated_data["expected_version"])
            return {"deleted":True}
        return service.update_profile(user,profile_id,request.validated_data)
    return _respond(execute)


def instructions(request:Request,scope:str)->Response:
    """读取或保存指定作用域的 AGENTS.md。"""
    user=current_user(request)
    return _respond(lambda:service.read_instruction(user,scope) if request.method=="GET" else service.write_instruction(user,scope,request.validated_data))
