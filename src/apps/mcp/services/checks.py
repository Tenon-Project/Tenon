"""``mcp.call_tool`` worker 复核（执行前最后一道闸）。

worker 主循环是普通线程、无事件循环；:func:`verify_worker_payload`
凭**指令下发时的凭据状态重新派生**执行事实，绝不信任 payload 里回落身份
的字段（``subject`` 之外的身份字段一律服务端重查）。复核失败抛
:class:`CheckFailure`，handler 据此落 ``{"status":"error"}`` 终态且**不
重试**（授权已在 grant 层原子消费，重试不得重新消费）。

复核链条（全部失败关闭）：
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
    """复核不通过异常；``code`` 落入审计与结果体。"""

    def __init__(self, code: str) -> None:
        """初始化复核失败异常。

        Args:
            code: 机器可读的失败原因码。
        """
        self.code = code
        super().__init__(f"mcp call_tool re-check failed: {code}")


def _token_scopes(payload: dict) -> tuple[str, ...]:
    """从任务载荷规范化提取 ``token_scopes`` 元组。

    Args:
        payload: worker 任务载荷字典。

    Returns:
        非空 scope 字符串元组。
    """
    raw = payload.get("token_scopes")
    if isinstance(raw, str):
        return tuple(s for s in raw.split(" ") if s)
    if isinstance(raw, (list, tuple)):
        return tuple(str(s) for s in raw if str(s))
    return ()


def verify_worker_payload(payload: dict) -> dict:
    """复核凭据、执行主体与 scope 档位一致性。

    Args:
        payload: worker 任务载荷字典。

    Returns:
        包含 ``risk_max`` 与 ``subject_user_id`` 的字典，供执行侧重建身份
        与目录投影。

    Raises:
        CheckFailure: 载荷非法、凭据失效、主体不可用或 scope 越界降档时抛出。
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
    if key.subject_user_id != subject_id:
        raise CheckFailure("subject_invalid")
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
    # 回放 scope 档不得超过凭据当前上限（收窄后立即失败关闭）。
    if token_level > risk_max_level:
        raise CheckFailure("scope_downgraded")

    Log.debug(f"[mcp] call_tool 复核通过 client={client_id} subject={subject_id}")
    return {"risk_max": risk_max, "subject_user_id": subject_id}


def fetch_rows_for_execution(payload: dict) -> tuple:
    """按**当前**令牌档与凭据上限重算目录行（防枚举在目录层收口）。

    插件在指令下发后被停用或工具被降档时，该工具会从这里消失，执行侧
    ``find_tool_row`` 据此返回 ``tool_not_found``（与低档不可见同形）。

    Args:
        payload: worker 任务载荷字典。

    Returns:
        当前可见的工具投影行元组；参数无效时返回空元组。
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
