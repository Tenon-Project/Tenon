"""供应商/模型的按角色使用授权。

语义（`LLMModelGrant`）：
- 授权表为空时全部授权用户可用全部模型——升级到本功能不改变现有用户
  的可用范围；
- 表中存在任意记录后，用户必须通过其角色命中至少一条覆盖当前
  「供应商 + 模型」的授权（``model_name`` 为空的记录覆盖该供应商全部模型）；
- 超管不受限制；授权是角色级能力，不提供用户级例外。

所有用户发起的模型解析入口（主对话、消息编辑重发、审批续跑、压缩、
子代理覆盖模型、REST 模型选择与模型列表）都必须先经本模块校验。
"""
from __future__ import annotations

from src.apps.auth.service import get_user_role_ids, is_super_admin_user
from src.apps.core.llm.models import LLMModelGrant

__all__ = [
    "authorization_enforced",
    "ensure_model_allowed",
    "filter_allowed_selections",
    "is_model_allowed",
    "list_grants",
    "role_ids_cover_selection",
]


def authorization_enforced() -> bool:
    """是否启用授权限制（表中存在任意授权记录）。"""
    return LLMModelGrant.objects.exists()


def role_ids_cover_selection(role_ids: tuple[int, ...], provider_key: str, model_name: str) -> bool:
    """判定一组角色是否覆盖该供应商/模型选择。

    Parameters
    ----------
    role_ids:
        用户绑定的角色 ID。
    provider_key:
        供应商标识。
    model_name:
        模型名；允许为空串（供应商级选择）。

    Returns
    -------
    bool
        任一角色命中供应商级授权，或精确命中模型级授权。
    """
    if not role_ids:
        return False
    grants = LLMModelGrant.objects.filter(
        role_id__in=role_ids,
        provider_key=str(provider_key or "").strip(),
    )
    covered = set(grants.values_list("model_name", flat=True))
    model = str(model_name or "").strip()
    if "" in covered:
        return True
    return bool(model) and model in covered


def is_model_allowed(user_id: int, provider_key: str, model_name: str) -> bool:
    """判定用户能否使用该供应商/模型。

    Parameters
    ----------
    user_id:
        最终用户主键。
    provider_key:
        供应商标识。
    model_name:
        模型名；空串表示跟随供应商默认模型。

    Returns
    -------
    bool
        超管、未启用授权限制或命中授权时为 True。
    """
    if is_super_admin_user(int(user_id)):
        return True
    if not authorization_enforced():
        return True
    role_ids = get_user_role_ids(int(user_id))
    return role_ids_cover_selection(role_ids, provider_key, model_name)


def ensure_model_allowed(user_id: int, provider_key: str, model_name: str) -> None:
    """校验不通过时抛 `PermissionError`，消息可直接展示给用户。"""
    provider = str(provider_key or "").strip()
    model = str(model_name or "").strip()
    if is_model_allowed(int(user_id), provider, model):
        return
    target = f"{provider}::{model}" if model else provider
    raise PermissionError(f"没有使用模型 {target} 的权限，请联系管理员调整模型授权")


def filter_allowed_selections(
    user_id: int,
    selections: list[dict[str, object]],
) -> list[dict[str, object]]:
    """按用户授权过滤模型选择器条目。

    Parameters
    ----------
    user_id:
        最终用户主键。
    selections:
        模型选择器条目（含 ``provider_key`` 与可选 ``model_name``）。

    Returns
    -------
    list[dict[str, object]]
        授权限制未启用时原样返回；启用时仅保留命中的条目。
    """
    if is_super_admin_user(int(user_id)) or not authorization_enforced():
        return selections
    role_ids = get_user_role_ids(int(user_id))
    provider_grants: set[str] = set()
    model_grants: set[tuple[str, str]] = set()
    for provider_key, model_name in LLMModelGrant.objects.filter(role_id__in=role_ids).values_list(
        "provider_key", "model_name",
    ):
        if str(model_name or "").strip():
            model_grants.add((str(provider_key), str(model_name)))
        else:
            provider_grants.add(str(provider_key))
    allowed: list[dict[str, object]] = []
    for item in selections:
        provider = str(item.get("provider_key") or "").strip()
        model = str(item.get("model_name") or "").strip()
        if provider in provider_grants or (provider, model) in model_grants:
            allowed.append(item)
    return allowed


def list_grants() -> list[dict[str, object]]:
    """授权清单（管理端投影，不含角色以外信息）。"""
    grants = []
    for grant in LLMModelGrant.objects.select_related("role").order_by("id"):
        grants.append({
            "id": str(grant.pk),
            "role_id": str(grant.role_id),
            "role_key": grant.role.key,
            "role_name": grant.role.name,
            "provider_key": grant.provider_key,
            "model_name": grant.model_name,
            "created_at": grant.created_at.isoformat(),
        })
    return grants
