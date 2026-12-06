"""二次验证的信任窗：一次 step-up 通过后的免重复验证窗口。

问题：此前**不存在任何信任机制**——每次进入需要 step-up 的路径（Agent
系统级操作审批、核心审批、修改安全设置）都要用户重新输一遍验证码。
频繁打断会让用户养成"闭眼输码"的习惯，反而削弱验证的意义。

语义（安全边界）：
- **登录认证不走信任窗**：登录是建立会话，与"会话内的再次确认"不同层，
  不能因为刚刚绑过 TOTP 就跳过登录时的二次验证。
- 窗口由用户在验证时**显式选择**时长（10 分钟 / 1 小时 / 4 小时），
  默认 1 小时；上限由安全设置 `security.otp_trust_max_hours` 约束
  （0 = 完全禁用信任窗）。
- 窗口按**用户**记账，不按设备或 IP：同一账号在别处登录也会共享窗口。
  这是刻意的取舍——本系统的前提是账号即身份，把窗口绑到设备会引入
  "哪台设备算同一台"的判定，而那个判定本身比窗口更容易被绕过。
- 缓存**丢失即要求重新验证**（fail-closed）：读不到窗口一律按"没有信任"
  处理。因此窗口是安全侧的降级项，不是越权风险。

窗口写入必须在验证**成功之后**：先写窗口再校验会让验证失败也获得信任。
"""
from __future__ import annotations

import time

from django.core.cache import cache

from src.util.cache_keys import CACHE_PREFIX_TWO_FACTOR_TRUST
from src.util.logger import Log

#: 允许的窗口时长（秒）。用户只能从这几个档位里选，避免"自选 30 天"。
ALLOWED_TRUST_SECONDS: tuple[int, ...] = (600, 3600, 4 * 3600)

#: 未显式选择时使用的窗口；必须落在 `ALLOWED_TRUST_SECONDS` 里，
#: 否则会被"向下收敛"逻辑改写成更短的档位（3600 介于 600 与 3600 之间
#: 时曾因此退化为 600）。
DEFAULT_TRUST_SECONDS = 3600

#: 安全设置里允许的最大窗口时长（小时）；0 表示禁用信任窗。
MAX_TRUST_HOURS_DEFAULT = 4


def _cache_key(user_id: int) -> str:
    """信任窗的缓存键。

    Parameters
    ----------
    user_id:
        用户主键。

    Returns
    -------
    str
        缓存键。
    """
    return f"{CACHE_PREFIX_TWO_FACTOR_TRUST}{int(user_id)}"


def max_trust_seconds() -> int:
    """读取安全设置允许的最大窗口时长（秒）。

    读取顺序（早返回，避免为一次校验拉起整套配置）：
    1. `AppConfig.get_config()` —— 生产路径，走已加载的配置服务；
    2. 配置服务尚未初始化时（`initialize_runtime` 未跑，例如测试进程或
       只读检查命令），**直接读 `Settings` 表**；
    3. 都不可用则回落默认上限。

    为什么不能只依赖第 1 条：`SKIP_READY_DB_ACCESS=1`（项目测试约定）下
    `_service` 为空，`get_config()` 会返回**默认值代理**——此时无论库里
    写什么都会读到默认值，表现为"管理员设置不生效"。

    设置不可用或非法时回落到默认上限——**不回落到 0**：把配置读取失败
    解释成"禁用信任窗"会让功能在配置异常时静默消失。

    Returns
    -------
    int
        最大窗口秒数；0 表示禁用。
    """
    hours: int | None = None
    try:
        from django.apps import apps

        config = apps.get_app_config("setting").get_config()
        value = config.security.otp_trust_max_hours
        # `get_config()` 返回的是**已解包的裸值**（实测 `type=int`），不是
        # `ConfigItem`。此前这里调 `.unwrap()` 抛 AttributeError 并被下面的
        # except 吞掉，导致管理员设置的上限**完全失效**（设 0/1/24 小时都
        # 恒定回落 4 小时）——而默认值恰好也是 4，表面看不出问题。
        if hasattr(value, "unwrap"):
            value = value.unwrap()
        # 默认值代理会给出 ConfigItem 声明的默认值；它与库里的实际设置无法
        # 区分，因此下面再用库值兜一层（仅当配置服务未初始化时才会走到）。
        hours = int(value)
    except Exception as error:  # noqa: BLE001 - 配置不可用不应炸掉验证流程
        Log.warning(f"读取 OTP 信任窗上限失败，按默认 {MAX_TRUST_HOURS_DEFAULT} 小时处理: {error}")
        hours = None

    stored = _stored_max_hours()
    if stored is not None:
        # 库里有显式设置时以它为准：配置服务未初始化时的默认值代理会掩盖
        # 管理员的真实配置（实测：设 0/1/24 都读到 4）。
        hours = stored
    if hours is None:
        hours = MAX_TRUST_HOURS_DEFAULT
    return max(0, hours) * 3600


def _stored_max_hours() -> int | None:
    """直接读设置表里的信任窗上限；读不到时返回 None。

    只在配置服务未初始化时起兜底作用（见 `max_trust_seconds`）。任何异常
    都吞掉并返回 None——调用方会用默认值，而不是让验证流程失败。

    Returns
    -------
    int | None
        库中显式配置的小时数；没有该行或读取失败时为 None。
    """
    try:
        from src.apps.setting.models import Settings

        row = Settings.objects.filter(key="security.otp_trust_max_hours").only("value").first()
        if row is None:
            return None
        return int(str(row.value).strip() or MAX_TRUST_HOURS_DEFAULT)
    except Exception:  # noqa: BLE001 - 表不可用/未建时按无显式配置处理
        return None


def resolve_grant_seconds(requested: object) -> int:
    """把用户请求的窗口时长收敛到允许范围内。

    Parameters
    ----------
    requested:
        客户端传来的秒数；非法值时用默认窗口。

    Returns
    -------
    int
        实际可授予的秒数；0 表示不授予（禁用或用户选了"仅本次"）。
    """
    limit = max_trust_seconds()
    if limit <= 0:
        return 0
    try:
        seconds = int(requested) if requested is not None else DEFAULT_TRUST_SECONDS
    except (TypeError, ValueError):
        seconds = DEFAULT_TRUST_SECONDS
    if seconds <= 0:
        # 用户显式选择"仅本次操作"：不写窗口。
        return 0
    # 档位收敛：请求值恰好等于某档就用该档；否则取不超过它的最大档
    # （宁可短不可长）；比最小档还小则退化为最小档。
    if seconds in ALLOWED_TRUST_SECONDS:
        candidate = seconds
    else:
        candidate = max(
            (value for value in ALLOWED_TRUST_SECONDS if value <= seconds),
            default=min(ALLOWED_TRUST_SECONDS),
        )
    # 最后按安全设置上限封顶：设置比档位小时，以设置为准（管理员可收紧）。
    return min(candidate, limit)


def grant_trust(user_id: int, *, seconds: int) -> int:
    """在验证成功后登记信任窗。

    Parameters
    ----------
    user_id:
        通过验证的用户。
    seconds:
        窗口时长；0 时不写（仅本次操作生效）。

    Returns
    -------
    int
        实际写入的窗口秒数。
    """
    if seconds <= 0 or not user_id:
        return 0
    cache.set(_cache_key(user_id), time.time() + seconds, timeout=seconds)
    Log.info(f"[2FA] 已登记信任窗 user={user_id} seconds={seconds}")
    return seconds


def trust_active(user_id: int) -> bool:
    """当前用户是否处于信任窗内。

    Parameters
    ----------
    user_id:
        用户主键。

    Returns
    -------
    bool
        窗内返回 True；读不到或已过期返回 False（fail-closed）。
    """
    if not user_id:
        return False
    try:
        expires_at = cache.get(_cache_key(user_id))
    except Exception as error:  # noqa: BLE001 - 缓存不可用按无信任处理
        Log.warning(f"[2FA] 读取信任窗失败，按未验证处理 user={user_id}: {error}")
        return False
    if expires_at is None:
        return False
    try:
        return float(expires_at) > time.time()
    except (TypeError, ValueError):
        return False


def revoke_trust(user_id: int) -> None:
    """撤销某用户的信任窗（解绑 2FA、改密、管理员强制下线时调用）。

    Parameters
    ----------
    user_id:
        用户主键。
    """
    if not user_id:
        return
    try:
        cache.delete(_cache_key(user_id))
    except Exception as error:  # noqa: BLE001 - 撤销失败不能阻断调用方
        Log.warning(f"[2FA] 撤销信任窗失败 user={user_id}: {error}")


def trust_remaining(user_id: int) -> int:
    """信任窗剩余秒数，供前端展示"免验证剩余时间"。

    Parameters
    ----------
    user_id:
        用户主键。

    Returns
    -------
    int
        剩余秒数；无窗口时为 0。
    """
    if not user_id:
        return 0
    try:
        expires_at = cache.get(_cache_key(user_id))
        if expires_at is None:
            return 0
        remaining = int(float(expires_at) - time.time())
    except Exception:  # noqa: BLE001 - 读不到按无窗口处理
        return 0
    return max(0, remaining)


__all__ = [
    "ALLOWED_TRUST_SECONDS",
    "DEFAULT_TRUST_SECONDS",
    "MAX_TRUST_HOURS_DEFAULT",
    "grant_trust",
    "max_trust_seconds",
    "resolve_grant_seconds",
    "revoke_trust",
    "trust_active",
    "trust_remaining",
]
