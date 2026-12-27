"""MCP 通道 access token 签发与校验。

token 是 **MCP 通道专用**：claims 带 ``type=mcp`` 与 ``client_id`` 铸型，
任何 Web 会话 / 节点 / 下载票据路径都不接受 MCP token；反过来 MCP 端点
也不接受 ``type=access`` 的登录 token。为了在数据库层实现双重隔离：

- 签发：复用 JWT_SECRET_KEY（项目的唯一 HS512 密钥）——不引入第二套秘密；
  MCP 的防串用依靠 ``type`` 与 ``client_id`` 两个 mandatory 字段。
- 校验：``jwt.decode`` 时 ``algorithms`` 白名单固定 HS512；``type`` 不是
  ``mcp``、缺 ``client_id``/``sub``/``scope`` 一律拒绝；jti 先查黑名单
  （step-up token 的"一次性/吊销"语义由 grant 侧承载，token 本身的 jti
  黑名单只用于显式吊销）。
"""
from __future__ import annotations

import time
import uuid
from dataclasses import dataclass

import jwt

from django.core.cache import cache

from src.apps.core.api_key.models import _RiskMax, ApiKey
from src.util.cache_keys import CACHE_PREFIX_APIKEY_TOKEN_STATE
from src.util.jwtUtils import JWT_SECRET, JWT_ALGORITHM

#: Base token（client_credentials）可携带的最高 scope 档：读写。
#: 危险/系统档只能经 step-up 提升到单个 token。
BASE_SCOPE_LEVEL = _RiskMax.WRITE
#: Base token 有效期（分钟）。
BASE_TOKEN_TTL_MINUTES = 60 * 24 * 7
#: Step-up token 有效期（分钟）：覆盖该档位的连续多次调用窗口；
#: 过期后必须重新 consent（MCP 规范允许客户端中止，短 TTL 是有意设计）。
STEP_UP_TOKEN_TTL_MINUTES = 10
#: 凭据状态复核缓存 TTL（秒）：吊销/轮换后 ≤10s 内全部 MCP token 失效。
_TOKEN_STATE_TTL = 10

#: 全部受支持的 scope（降序到升序）。
SCOPES = ("mcp:read", "mcp:write", "mcp:danger", "mcp:system")
_SCOPE_BY_LEVEL: dict[str, str] = {
    _RiskMax.READ: "mcp:read",
    _RiskMax.WRITE: "mcp:write",
    _RiskMax.DANGER: "mcp:danger",
    _RiskMax.SYSTEM: "mcp:system",
}


class McpTokenError(Exception):
    """MCP token 校验失败（401 映射）。

    ``reason`` ∈ ``missing | malformed | expired | revoked | key_inactive
    | key_rotated | type_mismatch``。
    """

    def __init__(self, reason: str) -> None:
        """保存失败原因并构造错误消息。"""
        self.reason = reason
        super().__init__(f"mcp token invalid: {reason}")


@dataclass(frozen=True)
class McpToken:
    """一次校验通过的 MCP token 事实。"""

    jti: str
    client_id: str
    subject_user_id: int
    username: str
    scopes: tuple[str, ...]
    is_step_up: bool
    expires_in: int

    def has_scope(self, scope: str) -> bool:
        """判断 token 是否携带指定 scope。"""
        return scope in self.scopes

    @property
    def max_level(self) -> int:
        """token 当前携带的最高风险档（scope 子集内的最大值）。"""
        levels = [_RiskMax.level(_SCOPE_BY_LEVEL_INV[s]) for s in self.scopes if s in _SCOPE_BY_LEVEL_INV]
        return max(levels) if levels else -1


_SCOPE_BY_LEVEL_INV: dict[str, str] = {v: k for k, v in _SCOPE_BY_LEVEL.items()}


def scopes_for_level(level: str, ceiling: str) -> str:
    """按目标档位生成 scope 字符串，但不超过 ceiling（key.risk_max）。

    规范化：scope 是单调的（read ⊂ write ⊂ danger ⊂ system），因此
    "达到 X 档"等价于"携带 ≤ X 的连续前缀"。输出始终按 SCOPES 顺序序列
    （客户端与 `has_scope` 校验都按集合使用，顺序只是规范形态）。
    """
    target = _RiskMax.level(str(level).strip().lower())
    cap = _RiskMax.level(str(ceiling).strip().lower())
    if target < 0:
        return ""
    effective = min(target, cap)
    kept: list[str] = []
    for idx, scope in enumerate(SCOPES):
        if idx <= max(effective, 0):
            kept.append(scope)
    return " ".join(kept)


def _token_state_key(client_id: str) -> str:
    """构造凭据状态缓存键。"""
    return f"{CACHE_PREFIX_APIKEY_TOKEN_STATE}{client_id}"


def _load_key_state(client_id: str) -> ApiKey | None:
    """凭据可用性状态（缓存 10s，吊销/撤销后低频失效）。"""
    snap = cache.get(_token_state_key(client_id))
    if isinstance(snap, dict):
        return ApiKey.objects.filter(pk=snap["pk"]).first() if snap.get("active") else None
    key = ApiKey.objects.filter(client_id=client_id).first()
    if key is None:
        cache.set(_token_state_key(client_id), {"active": False}, timeout=_TOKEN_STATE_TTL)
        return None
    cache.set(
        _token_state_key(client_id),
        {"pk": str(key.pk), "active": bool(key.is_active) and not key.is_expired},
        timeout=_TOKEN_STATE_TTL,
    )
    return key if (key.is_active and not key.is_expired) else None


def invalidate_token_state(client_id: str) -> None:
    """凭据状态变更（吊销/轮换/禁用/到期）时调用，立即生效。"""
    cache.delete(_token_state_key(client_id))


def issue_token(
    *,
    client_id: str,
    subject_user_id: int,
    username: str,
    scope_str: str,
    ttl_minutes: int,
    jti: str | None = None,
    key_version: int | None = None,
) -> str:
    """签发一个 MCP access token（HS512 JWT）。

    ``key_version`` 铸入 ``kver`` 声明——凭据版本（``ApiKey.version``）在
    轮换/吊销时递增，``parse_token`` 逐请求对账：版本不符的存量 token
    （base 7 天 / step-up 10 分钟）即刻失效，跨进程无缓存依赖。
    """
    now = time.time()
    payload = {
        "sub": str(subject_user_id),
        "username": username,
        "type": "mcp",
        "client_id": client_id,
        "scope": scope_str,
        "jti": jti or str(uuid.uuid4()),
        "kver": int(key_version or 0),
        "iat": int(now),
        "exp": int(now) + int(ttl_minutes) * 60,
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def parse_token(token: str) -> McpToken:
    """校验并解析 MCP token；任何失败抛 :class:`McpTokenError`。

    校验链：签名/算法/过期 → ``type==mcp`` → mandatory claims（client_id/
    sub/scope 各自非空且合法）→ scope 全部在受支持集合内 → 凭据当前可用
    （吊销/过期立即失效，≤10s 状态 TTL 兜底）。
    """
    text = str(token or "").strip()
    if not text:
        raise McpTokenError("missing")
    try:
        payload = jwt.decode(text, JWT_SECRET, algorithms=[JWT_ALGORITHM])
    except jwt.ExpiredSignatureError as exc:
        raise McpTokenError("expired") from exc
    except jwt.InvalidTokenError as exc:
        raise McpTokenError("malformed") from exc

    if str(payload.get("type") or "") != "mcp":
        raise McpTokenError("type_mismatch")
    client_id = str(payload.get("client_id") or "").strip()
    jti = str(payload.get("jti") or "").strip()
    subject_raw = str(payload.get("sub") or "").strip()
    scope_raw = str(payload.get("scope") or "").strip()
    if not client_id or not jti:
        raise McpTokenError("malformed")
    if not subject_raw.isdigit():
        raise McpTokenError("malformed")
    scopes = tuple(s for s in scope_raw.split(" ") if s in SCOPES)
    if not scopes:
        raise McpTokenError("malformed")

    # step-up token 显式吊销：jti 黑名单（step-up 的一次性语义由 grant 侧
    # 保障，黑名单只覆盖"凭据仍有效但要杀掉存量 token"的场景）。
    if cache.get(f"mcp_token_blacklist:{jti}"):
        raise McpTokenError("revoked")

    key = _load_key_state(client_id)
    if key is None:
        raise McpTokenError("key_inactive")

    # 凭据版本对账：轮换/吊销/禁用都会递增 ``ApiKey.version``，而存量 token
    # 的有效期（base 7 天）远长于变更间隔——逐请求比对 ``kver``，版本不符
    # 即刻失效且不与 10s 状态缓存窗耦合（跨进程无缓存依赖）。
    if int(payload.get("kver", 0)) != int(key.version or 0):
        raise McpTokenError("key_rotated")

    # scope 不得超出 key 的 risk_max 上限：收窄风险上限后，存量 token
    # （签发时还持有更高 scope）必须立刻拒绝，失败关闭。
    token_level = _token_level(scopes)
    max_level = _RiskMax.level(key.risk_max)
    if token_level > max_level:
        raise McpTokenError("type_mismatch")

    now = int(time.time())
    exp = int(payload.get("exp") or 0)
    return McpToken(
        jti=jti,
        client_id=client_id,
        subject_user_id=int(subject_raw),
        username=str(payload.get("username") or ""),
        scopes=scopes,
        is_step_up=token_level > _RiskMax.level(BASE_SCOPE_LEVEL),
        expires_in=max(0, exp - int(now)),
    )


def _token_level(scopes: tuple[str, ...]) -> int:
    """返回 scope 集合对应的最高风险档级序号；无有效 scope 时为 -1。"""
    levels = [_RiskMax.level(_SCOPE_BY_LEVEL_INV[s]) for s in scopes if s in _SCOPE_BY_LEVEL_INV]
    return max(levels) if levels else -1


def revoke_jti(jti: str) -> None:
    """把 jti 塞进黑名单（凭据吊销时可一并不会清空存量 token）。"""
    cache.set(f"mcp_token_blacklist:{jti}", "1", timeout=15 * 60)


__all__ = [
    "BASE_SCOPE_LEVEL",
    "BASE_TOKEN_TTL_MINUTES",
    "McpToken",
    "McpTokenError",
    "SCOPES",
    "STEP_UP_TOKEN_TTL_MINUTES",
    "invalidate_token_state",
    "issue_token",
    "parse_token",
    "revoke_jti",
    "scopes_for_level",
]
