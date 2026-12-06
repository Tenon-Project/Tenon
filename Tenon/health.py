import asyncio

from django.conf import settings
from django.core.cache import cache
from django.db import connection
from django.http import JsonResponse
from django.views.decorators.http import require_safe

# 关键依赖缺失必须让探测器失败（503），否则编排会把半死容器当成可用；
# 可选依赖缺失只降级报告，不能阻断容器就绪——低配/精简部署会显式关闭时序库。
CRITICAL_CHECKS = ("database", "cache")

# 可选检查只在响应体里报告，不参与就绪判定。给它一个很短的预算：外部实例
# 网络可达但无响应时，默认 30s 的客户端超时会让 /healthz 超过容器探针超时，
# 反而让"可选依赖"阻断就绪，与降级目标相反。
OPTIONAL_CHECK_TIMEOUT_SECONDS = 2.0


def _required_checks() -> frozenset[str]:
    """返回参与整体健康判定的依赖集合。

    `database`、`cache` 恒为必需，不受配置影响；其余项只有被显式配置才
    参与判定，用于不提供对应外部服务的精简部署。
    """
    configured = frozenset(settings.HEALTH_REQUIRED_CHECKS)
    return frozenset(CRITICAL_CHECKS) | configured


def _check_database() -> tuple[bool, str]:
    try:
        with connection.cursor() as cursor:
            cursor.execute("SELECT 1")
            cursor.fetchone()
        return True, "ok"
    except Exception:
        # 异常原文含内网地址与账号名，/healthz 是公开端点，只回分类码。
        return False, "database_unavailable"


def _check_cache() -> tuple[bool, str]:
    key = "healthz:cache"
    try:
        cache.set(key, "ok", timeout=5)
        if cache.get(key) != "ok":
            return False, "cache_roundtrip_failed"
        return True, "ok"
    except Exception:
        return False, "cache_unavailable"


async def _tdengine_health_probe() -> bool:
    """在受限时间内探测 TDengine。"""

    from src.apps.tdengine.client import tdengine_client

    return await asyncio.wait_for(
        tdengine_client.health_check(),
        timeout=OPTIONAL_CHECK_TIMEOUT_SECONDS,
    )


def _check_tdengine() -> tuple[bool, str]:
    """TDengine 健康检查。

    未配置（主库降级常驻）或已降级（降级表兜底中）均视为 ok：这两种
    状态下系统功能完整，把 TDengine 当作必需项会让编排重启本无故障的
    容器。仅"已配置、未标记降级但探测失败"这一瞬态报告失败，由
    下一次写入失败标记降级后自愈。
    """
    from src.apps.tdengine import degradation

    mode = degradation.current_mode()
    if not mode.enabled:
        return True, "not_configured"
    if mode.degraded:
        return True, "degraded_fallback_active"
    try:
        healthy = asyncio.run(_tdengine_health_probe())
        return (True, "ok") if healthy else (False, "tdengine_unhealthy")
    except asyncio.TimeoutError:
        return False, "tdengine_timeout"
    except Exception:
        return False, "tdengine_unavailable"


@require_safe
def healthz(request):
    """报告各依赖状态；只有必需依赖失败才返回 503。"""

    required = _required_checks()
    checks = {
        "database": _check_database(),
        "cache": _check_cache(),
        "tdengine": _check_tdengine(),
    }
    blocking = {
        name: result for name, result in checks.items() if name in required
    }
    payload = {
        "status": "ok" if all(ok for ok, _message in blocking.values()) else "degraded",
        "checks": {
            name: {
                "ok": ok,
                "message": message,
                "required": name in required,
            }
            for name, (ok, message) in checks.items()
        },
    }
    return JsonResponse(payload, status=200 if payload["status"] == "ok" else 503)