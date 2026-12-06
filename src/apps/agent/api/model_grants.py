"""供应商/模型使用授权的管理 API。

授权把「哪些角色可以用哪些供应商/模型」落成宿主级数据
（`LLMModelGrant`），由 `apps.agent.services.model_access` 在全部模型
解析入口校验。管理入口要求 `manageAgent`，与供应商管理同权限：调整
授权的本来就是维护供应商配置的那批管理员。
"""
from __future__ import annotations

from rest_framework.request import Request

from src.apps.agent.api.common import current_user, forbidden, not_found
from src.apps.agent.serializers import ModelGrantCreateSerializer
from src.apps.agent.services.model_access import list_grants
from src.apps.auth.service import check_permission
from src.apps.core.llm.models import LLMModelGrant, LLMProvider
from src.apps.permission_manager.models import PermissionGroup
from src.util.response_serializers import api_success

__all__ = [
    "grant_detail",
    "grants",
]


def _allowed(request: Request, code: str) -> bool:
    """当前请求是否具备指定权限码。"""
    principal = getattr(request, "principal", None)
    if principal is None:
        return False
    return bool(check_permission(principal, code))


def grants(request: Request):
    """授权清单读取与创建。

    GET 返回全部授权记录与可选角色/供应商候选；POST 创建授权，同一
    角色 + 供应商 + 模型重复提交返回既有记录（同载荷幂等）。
    """
    user = current_user(request)
    if not _allowed(request, "agent.manage"):
        return forbidden("缺少管理供应商授权的权限")

    if request.method == "GET":
        roles = [
            {"id": str(role.pk), "key": role.key, "name": role.name}
            for role in PermissionGroup.objects.filter(disable=False).order_by("-weight", "id")
        ]
        providers = [
            {"provider_key": provider.provider_key, "display_name": provider.display_name}
            for provider in LLMProvider.objects.filter(enabled=True).order_by("provider_key")
        ]
        return api_success({"list": list_grants(), "roles": roles, "providers": providers})

    data = request.validated_data
    role = PermissionGroup.objects.filter(pk=data["role_id"]).first()
    if role is None:
        return not_found("角色不存在")
    provider_key = str(data["provider_key"]).strip()
    if not LLMProvider.objects.filter(provider_key=provider_key).exists():
        return not_found("供应商不存在")
    model_name = str(data.get("model_name") or "").strip()
    idempotency_key = str(data.get("idempotency_key") or "").strip() or None

    def execute() -> dict[str, object]:
        """授权创建：同归属组合幂等，重复提交返回既有记录。"""
        existing = LLMModelGrant.objects.filter(
            role=role, provider_key=provider_key, model_name=model_name,
        ).first()
        if existing is not None:
            _ = idempotency_key  # 幂等键仅作为客户端重试语义，无独立列。
            return {"grant_id": str(existing.pk), "duplicated": True}
        created = LLMModelGrant.objects.create(
            role=role,
            provider_key=provider_key,
            model_name=model_name,
            created_by=user,
        )
        return {"grant_id": str(created.pk), "duplicated": False}

    return api_success(execute())


def grant_detail(request: Request, grant_id: str):
    """删除一条授权记录（仅 DELETE）。"""
    current_user(request)
    if not _allowed(request, "agent.manage"):
        return forbidden("缺少管理供应商授权的权限")

    if request.method.upper() != "DELETE":
        return api_success({"id": str(grant_id)})
    grant = LLMModelGrant.objects.filter(pk=grant_id).first()
    if grant is None:
        return not_found("授权记录不存在")
    grant.delete()
    return api_success({"id": str(grant_id), "deleted": True})
