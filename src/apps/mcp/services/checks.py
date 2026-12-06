"""``mcp.call_tool`` worker 复核（执行前最后一道闸）。

worker 主循环是普通线程、无事件循环；:func:`verify_worker_payload`
凭**指令下发时的凭据状态重新派生**执行事实，绝不信任 payload 里回落身份
的字段（``subject`` 之外的身份字段一律服务端重查）。复核失败抛
:class:`CheckFailure`，handler 据此落 ``{"status":"error"}`` 终态且**不
重试**（授权已在 grant 层原子消费，重试不得重新消费）。

复核链条（全部 fail-closed）：
1. 凭据仍可用（未吊销 / 未过期）；
2. subject 未被禁用 / 未被删除；
3. payload 自带 ``token_scopes`` 非空且档位 ≤ 凭据当前 risk_max（收窄后
   高 scope 回放立即拒绝）；
4. 工具在当前 token 档目录里仍然可见（插件下线 / 降档瞬间目录为空）。
"""
from __future__ import annotations

from src.apps.core.api_key.models import _RiskMax, ApiKey
from src.apps.mcp.services import catalog as catalog_service
from src.apps.user_manager.models import User
from src.util.logger import Log


class CheckFailure(Exception):
    """复核不通过；``code`` 落审计/结果体。"""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(f"mcp call_tool re-check failed: {code}")


def _token_scopes(payload: dict) -> tuple[str, ...]:
    raw = payload.get("token_scopes")
    if isinstance(raw, str):
        return tuple(s for s in raw.split(" ") if s)
    if isinstance(raw, (list, tuple)):
        return tuple(str(s) for s in raw if str(s))
    return ()


def verify_worker_payload(payload: dict) -> dict:
    """凭据 + subject + scope 档位一致性复核。

    Returns
    -------
    dict
        ``{"risk_max": str, "subject_user_id": int}``：执行侧重建 identity
        与 rows 所需的当前事实。
    """
    from src.apps.core.api_key.services import mcp_tokens as tokens

    client_id = str(payload.get("client_id") or "")
    if not client_id:
        raise CheckFailure("bad_payload")
    key = ApiKey.objects.filter(client_id=client_id).first()
    if key is None or not key.is_usable:
        raise CheckFailure("credential_inactive")

    subject_id = int(payload.get("subject_user_id") or 0)
    if subject_id <= 0:
        raise CheckFailure("bad_payload")
    subject = User.objects.filter(pk=subject_id, disable=False).first()
    if subject is None:
        raise CheckFailure("subject_invalid")

    risk_max = str(key.risk_max or _RiskMax.WRITE)
    risk_max_level = _RiskMax.level(risk_max)
    scopes = _token_scopes(payload)
    if not scopes:
        raise CheckFailure("bad_payload")
    token_level = tokens._token_level(scopes)
    if token_level < 0:
        raise CheckFailure("bad_payload")
    # 回放 scope 档不得超过凭据当前上限（收窄后立即 fail-closed）。
    if token_level > risk_max_level:
        raise CheckFailure("scope_downgraded")

    Log.debug(f"[mcp] call_tool 复核通过 client={client_id} subject={subject_id}")
    return {"risk_max": risk_max, "subject_user_id": subject_id}


def fetch_rows_for_execution(payload: dict) -> tuple:
    """按**当前** token 档与凭据上限重算目录行（防枚举在目录层收口）。

    插件在指令下发后被停用 / 工具被降档时，该工具会从这里消失，执行侧
    ``find_tool_row`` 据此回 ``tool_not_found``（与低档不可见同形）。
    """
    from src.apps.core.api_key.services import mcp_tokens as tokens

    subject_id = int(payload.get("subject_user_id") or 0)
    key = ApiKey.objects.filter(client_id=str(payload.get("client_id") or "")).first()
    risk_max_level = _RiskMax.level(str(key.risk_max or _RiskMax.WRITE)) if key else 0
    token_level = tokens._token_level(_token_scopes(payload))
    if token_level < 0 or subject_id <= 0:
        return ()
    return catalog_service.list_tools(
        subject_user_id=subject_id,
        token_level=token_level,
        risk_max_level=risk_max_level,
    )


__all__ = ["CheckFailure", "fetch_rows_for_execution", "verify_worker_payload"]
