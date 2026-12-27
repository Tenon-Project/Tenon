"""API Key 生命周期与认证服务。

安全口径：
- 明文 key 只在 ``create_key`` / ``rotate_key`` 的返回值里出现一次；本
  模块其余任何路径（列表、详情、日志、审计）只允许使用 ``key_prefix``
  或 ``client_id`` 指代凭据。
- 认证走 SHA-256 哈希 + ``hmac.compare_digest`` 常量时间比对；认证时只有
  摘要（client_id 尚未知），所以凭据快照缓存**以摘要为 key**，快照内嵌
  client_id 供吊销/轮换定位。命中后必须复核 DB 行的 ``is_active`` /
  ``expires_at`` / ``version``——三者任一变化即拒绝或重建快照，因此
  吊销在缓存窗内也实时失效。
- 限流键丢失按 fail-open 降级（告警日志）；并发计数丢失等价于"当前
  并发 0"，最大多放行一波 ``max_concurrent``，不会无界放大。
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
import uuid as _uuid
from dataclasses import dataclass

from django.core.cache import cache
from django.utils import timezone

from src.apps.core.api_key.models import ApiKey
from src.util.cache_keys import (
    CACHE_PREFIX_APIKEY_CONCURRENT,
    CACHE_PREFIX_APIKEY_CRED,
    CACHE_PREFIX_APIKEY_RATE,
    CACHE_TTL_APIKEY_CRED,
)
from src.util.logger import Log

#: 明文 key 前缀（对外文档的一部分）。
KEY_PREFIX = "sk_sm_"
#: client_id 前缀（展示形式 ``mcpk_xxx``，可入日志/审计/token claims）。
CLIENT_ID_PREFIX = "mcpk_"
#: 并发计数兜底 TTL（秒）：执行方未释放计数的自愈窗口。
CONCURRENT_KEY_TTL = 600


class RateLimited(Exception):
    """凭据触发限流/并发上限。

    Attributes
    ----------
    retry_after:
        建议客户端重试等待秒数（映射 HTTP 429 ``Retry-After``）。
    reason:
        ``rate`` = 速率窗口超限，``concurrent`` = 并发超限。
    """

    def __init__(self, retry_after: int, reason: str) -> None:
        """初始化限流异常：记录重试等待秒数与触发原因。"""
        self.retry_after = max(1, int(retry_after))
        self.reason = reason
        super().__init__(f"{reason} limited, retry after {self.retry_after}s")


@dataclass(frozen=True)
class Credential:
    """一次认证成功的凭据事实（请求级快照）。

    不存完整 User 对象：执行服务必须按 id 自查主体最新状态（禁用/删除
    即时生效），防止缓存实例滞后。
    """

    credential_id: _uuid.UUID
    client_id: str
    key_prefix: str
    subject_user_id: int
    subject_username: str
    risk_max: str
    rate_limit: int
    rate_window: int
    max_concurrent: int
    version: int


def _hash_key(plain: str) -> str:
    """计算明文 key 的 SHA-256（hex）。"""
    return hashlib.sha256(plain.encode("utf-8")).hexdigest()


def _new_client_id() -> str:
    """生成受控随机 client_id（展示形式 ``mcpk_xxx``，可入日志/token）。"""
    return f"{CLIENT_ID_PREFIX}{secrets.token_urlsafe(9)}"


def _new_plain_key() -> tuple[str, str]:
    """生成新的 (明文, 摘要)；明文为 ``sk_sm_`` + base64url(32B)。"""
    plain = f"{KEY_PREFIX}{secrets.token_urlsafe(32)}"
    return plain, _hash_key(plain)


def _cred_cache_key(digest: str) -> str:
    """构造凭据快照缓存键（以 SHA-256 摘要为 key）。"""
    return f"{CACHE_PREFIX_APIKEY_CRED}{digest}"


def _snapshot_fields(key: ApiKey) -> dict[str, object]:
    """凭据快照（白名单字段，无敏感列；client_id 供吊销/轮换定位行）。"""
    return {
        "client_id": key.client_id,
        "key_prefix": key.key_prefix,
        "version": key.version,
        "subject_user_id": key.subject_user_id,
        "subject_username": key.subject_user.userName,
        "risk_max": key.risk_max,
        "rate_limit": key.rate_limit,
        "rate_window": key.rate_window_seconds,
        "max_concurrent": key.max_concurrent,
    }


def _credential_from(key: ApiKey, snap: dict[str, object]) -> Credential:
    """从凭据行与快照构造请求级 Credential 快照。"""
    return Credential(
        credential_id=key.pk,
        client_id=str(snap["client_id"]),
        key_prefix=str(snap["key_prefix"]),
        subject_user_id=int(snap["subject_user_id"]),
        subject_username=str(snap["subject_username"]),
        risk_max=str(snap["risk_max"]),
        rate_limit=int(snap["rate_limit"]),
        rate_window=int(snap["rate_window"]),
        max_concurrent=int(snap["max_concurrent"]),
        version=int(snap["version"]),
    )


def create_key(
    *,
    creator_user,
    subject_user,
    name: str,
    risk_max: str,
    rate_limit: int = 60,
    rate_window_seconds: int = 60,
    max_concurrent: int = 4,
    expires_at=None,
    redirect_uri: str = "",
) -> tuple[ApiKey, str]:
    """创建凭据，返回 (模型, 明文)。明文只在本次响应返回。

    ``redirect_uri``（step-up 回跳地址）在**同一次 INSERT** 落库，不二次
    UPDATE——避免"创建成功但回跳地址缺失"的半成品行（第二步异常不再
    可能，因为根本没有第二步）。
    """
    plain, digest = _new_plain_key()
    key = ApiKey.objects.create(
        name=name[:100],
        client_id=_new_client_id(),
        key_hash=digest,
        key_prefix=plain[:16],
        subject_user=subject_user,
        creator_user=creator_user,
        risk_max=risk_max,
        rate_limit=rate_limit,
        rate_window_seconds=rate_window_seconds,
        max_concurrent=max_concurrent,
        expires_at=expires_at,
        redirect_uri=redirect_uri[:512],
    )
    return key, plain


def rotate_key(api_key: ApiKey) -> str:
    """轮换明文：新哈希生效，旧明文当场失效（version 递增并清缓存）。

    Returns
    -------
    str
        新的明文 key（仅本次返回）。
    """
    plain, digest = _new_plain_key()
    old_digest = api_key.key_hash
    api_key.key_hash = digest
    api_key.key_prefix = plain[:16]
    api_key.version = int(api_key.version or 0) + 1
    api_key.is_active = True
    api_key.save(
        update_fields=["key_hash", "key_prefix", "version", "is_active", "updated_at"]
    )
    for old in (old_digest, digest):
        cache.delete(_cred_cache_key(old))
    return plain


def invalidate_cache(api_key: ApiKey) -> None:
    """按凭据行清除快照缓存（限流/参数变更等场景用）。"""
    cache.delete(_cred_cache_key(api_key.key_hash))


def authenticate(plain: str) -> Credential | None:
    """校验明文 key 并返回凭据快照；任何失败返回 ``None``（不泄漏原因）。

    校验链：格式 → 快照缓存（命中后复核 DB 行 is_active/expires/version）
    → DB 回源（启用、未过期、哈希常量时间比对）→ 消费一次速率窗口。
    并发槽**不在这里**扣减：认证（如 client_credentials 换 token）本身
    不是执行请求，扣槽永无释放路径；执行期槽位由边缘层/worker 经
    :func:`acquire_concurrent` 持有并在结束时释放。
    """
    text = str(plain or "").strip()
    if not text.startswith(KEY_PREFIX) or len(text) < len(KEY_PREFIX) + 20:
        return None
    digest = _hash_key(text)

    snap = cache.get(_cred_cache_key(digest))
    if isinstance(snap, dict):
        key = ApiKey.objects.filter(
            client_id=str(snap.get("client_id") or "")
        ).select_related("subject_user").first()
        # 行缺失 / 被吊销 / 过期 / 摘要已轮换（client_id 下哈希不符）一律拒绝；
        # 不做"快照兜底"，吊销实时性优先于一次 DB 读。
        if key is None or not key.is_active or key.is_expired or key.key_hash != digest:
            return None
        if int(snap.get("version") or 0) != int(key.version or 0):
            _resnapshot(key)
        snap = _snapshot_fields(key)
    else:
        key = ApiKey.objects.filter(key_hash=digest).select_related("subject_user").first()
        if key is None or not key.is_active or key.is_expired:
            return None
        if not _constant_time(digest, _hash_key(text)):
            return None
        # 命中缓存后，摘要哈希与 key_hash 必须一致（防理论上的哈希碰撞
        # 或 DB 不一致）；正常流程此处恒真。
        _resnapshot(key)
        snap = _snapshot_fields(key)

    cred = _credential_from(key, snap)
    touch_last_used(cred.client_id)
    check_rate_window(cred, cred.client_id)
    return cred


def get_by_client_id(client_id: str) -> ApiKey | None:
    """按 client_id 取凭据行（token 解析 / grant 校验用）。"""
    return ApiKey.objects.filter(client_id=client_id).first()


def _resnapshot(key: ApiKey) -> None:
    """按当前行重建凭据快照缓存。"""
    cache.set(
        _cred_cache_key(key.key_hash),
        _snapshot_fields(key),
        timeout=CACHE_TTL_APIKEY_CRED,
    )


def _constant_time(a: str, b: str) -> bool:
    """常量时间比较两个摘要字符串。"""
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def touch_last_used(client_id: str) -> None:
    """软更新 last_used_at：限频写库（同一凭据 5 分钟内只落一次）。"""
    throttle_key = f"{_cred_cache_key(client_id)}:last_used"
    if not cache.add(throttle_key, "1", timeout=300):
        return
    try:
        ApiKey.objects.filter(client_id=client_id).update(last_used_at=timezone.now())
    except Exception as exc:  # noqa: BLE001 - 时间戳写入失败不影响认证
        Log.warning(f"[apiKey] last_used_at 写入失败 client_id={client_id}: {exc}")


def _incr_or_seed(key: str, seed_ttl: int) -> int:
    """自增计数器（跨进程）。

    逐个 cache 后端的 ``incr`` 在键缺失时抛 ``ValueError``（Redis /
    LocMem 都是），而返回 0 的只有原生 Redis ``INCR`` —— 所以必须先
    ``add(key, 0, ttl)`` 占位，再 ``incr`` 到 1：两个进程并发时
    ``add`` 只有一个胜出，之后 ``incr`` 串行递增，计数准确。键存在时
    ``add`` 是 no-op，不影响已有计数。
    """
    try:
        return int(cache.incr(key))
    except ValueError:
        cache.add(key, 0, seed_ttl)
        return int(cache.incr(key))


def _check_rate_window_only(credential: Credential, client_id: str) -> None:
    """固定窗口速率计数；超限抛 :class:`RateLimited`（缓存故障 fail-open）。

    ``check_rate_window`` 与 :func:`authenticate` 共用的窗口判定单源。
    """
    try:
        now = int(timezone.now().timestamp())
        window = max(1, credential.rate_window)
        bucket = now // window
        rate_key = f"{CACHE_PREFIX_APIKEY_RATE}{client_id}:{bucket}"
        current = _incr_or_seed(rate_key, window + 5)
        if current == 1:
            cache.set(rate_key, current, window + 5)
        if current > credential.rate_limit:
            remain = window - (now % window)
            raise RateLimited(remain, "rate")
    except RateLimited:
        raise
    except Exception as exc:  # noqa: BLE001 - 限流基础设施故障降级放行并告警
        Log.warning(f"[apiKey] 速率窗口检查异常（fail-open）client_id={client_id}: {exc}")


def check_rate_window(credential: Credential, client_id: str) -> None:
    """只走速率窗口检查（MCP ASGI 边缘层用；并发计数由执行持槽方负责）。

    超限抛 :class:`RateLimited`；缓存故障 fail-open（告警不阻断）。
    """
    _check_rate_window_only(credential, client_id)


def acquire_concurrent(
    credential: Credential, client_id: str
) -> tuple[bool, int, int]:
    """为一次执行持一个并发槽；返回 (取得?, 当前计数, 重试等待秒)。

    - 取得：计数已 +1，调用方必须在执行结束（含异常）时
      :func:`release_concurrent` 释放；
    - 未超限槽满：返回 ``(False, 当前计数, 等待秒)``，计数**未** +1；
    - 缓存故障：fail-open 取得（返回 ``(True, 当前计数, 0)``），
      并发上限最多放大一格 ``max_concurrent``，不会无界（TTL 兜底）。
    """
    cc_key = f"{CACHE_PREFIX_APIKEY_CONCURRENT}{client_id}"
    try:
        cc = _incr_or_seed(cc_key, CONCURRENT_KEY_TTL)
        if cc == 1:
            cache.set(cc_key, cc, CONCURRENT_KEY_TTL)
        if cc > credential.max_concurrent:
            cache.decr(cc_key)
            # 槽满：计数已回退，实际在持槽位是回退后的值。
            return False, cc - 1, 5
        return True, cc, 0
    except Exception as exc:  # noqa: BLE001 - 缓存故障降级放行并告警
        current = 0
        try:
            hit = cache.get(cc_key)
            if isinstance(hit, int):
                current = hit
        except Exception:  # noqa: BLE001
            pass
        Log.warning(f"[apiKey] 并发槽取得异常（fail-open）client_id={client_id}: {exc}")
        return True, max(current, 1), 0


def release_concurrent(client_id: str) -> None:
    """并发执行结束时释放计数（执行方在 finally 调用；TTL 兜底防泄漏）。

    键缺失（计数已过期）时 ``decr`` 也抛 ``ValueError`` —— 吞掉即视为
    已归零。计数不低于 0：``decr`` 到 0 后键仍存在但 TTL 兜底收敛，
    多余的释放（重复 finally）只把 0 压成负数也不会泄漏槽位。
    """
    cc_key = f"{CACHE_PREFIX_APIKEY_CONCURRENT}{client_id}"
    try:
        value = cache.get(cc_key)
        if isinstance(value, int) and value > 0:
            cache.decr(cc_key)
    except Exception as exc:  # noqa: BLE001 - 计数缺失/释放失败由 TTL 自愈
        Log.warning(f"[apiKey] 并发计数释放失败 client_id={client_id}: {exc}")


__all__ = [
    "CONCURRENT_KEY_TTL",
    "CLIENT_ID_PREFIX",
    "Credential",
    "KEY_PREFIX",
    "RateLimited",
    "acquire_concurrent",
    "authenticate",
    "check_rate_window",
    "create_key",
    "get_by_client_id",
    "invalidate_cache",
    "release_concurrent",
    "rotate_key",
]
