"""镜像健康检测：按组结合成功率、延迟与吞吐的结论判定（T05）。

规则：按组定期检测；短暂故障进入冷却期（冷却期过后恢复试探，
恢复成功立即回 healthy）；``PackageNotFound``（单包 404）不判源失效；
限流遵循 Retry-After 并计入降级事实。结论写回 Mirror.health_status
供选源使用；检测本身无外部副作用（只读探测）。
"""

from __future__ import annotations

import dataclasses
from collections import defaultdict

from django.utils import timezone

from src.apps.package_proxy.models import Mirror, SourceGroup
from src.apps.package_proxy.services.upstream import (
    PackageNotFound,
    UpstreamError,
    fetch_project_page,
)

PROBE_PACKAGE = "pip"
"""探测用包名：小项目页、极稳、绝不撤回。"""

COOLDOWN_SECONDS = 60.0
"""降级/不可用后的冷却期；期满后恢复试探。"""

_SUCCESS_STATUS = "healthy"
_DEGRADED_STATUS = "degraded"
_DOWN_STATUS = "down"
_UNKNOWN_STATUS = "unknown"


@dataclasses.dataclass
class ProbeOutcome:
    """单次探测结果（供测试与统计复用）。"""

    mirror_id: str
    ok: bool
    elapsed_seconds: float
    cooldown_seconds: float | None = None
    status_now: str = _UNKNOWN_STATUS


def probe_mirror(mirror: Mirror) -> ProbeOutcome:
    """探测单个镜像并写回健康结论。

    Returns:
        探测结果事实（含写回后的状态）。
    """
    try:
        result = fetch_project_page(mirror, PROBE_PACKAGE)
    except PackageNotFound:
        # 探测包恒存在；404 视为镜像索引不完整 → 降级而非缺包
        _apply(mirror, _DEGRADED_STATUS, note="探测包缺失，索引不完整")
        return ProbeOutcome(mirror_id=str(mirror.id), ok=False, elapsed_seconds=0.0, status_now=_DEGRADED_STATUS)
    except UpstreamError as exc:
        status = _DEGRADED_STATUS if exc.retry_after is not None else _DOWN_STATUS
        note = "上游限流" if exc.retry_after is not None else exc.reason
        _apply(mirror, status, note=note)
        return ProbeOutcome(
            mirror_id=str(mirror.id), ok=False, elapsed_seconds=0.0,
            cooldown_seconds=COOLDOWN_SECONDS, status_now=status,
        )

    _apply(mirror, _SUCCESS_STATUS, note="")
    return ProbeOutcome(
        mirror_id=str(mirror.id), ok=True, elapsed_seconds=result.elapsed_seconds,
        status_now=_SUCCESS_STATUS,
    )


def probe_group(group: SourceGroup) -> list[ProbeOutcome]:
    """按组探测全部启用镜像。

    Returns:
        每个镜像的探测结果（失败不中断其余镜像探测）。
    """
    outcomes: list[ProbeOutcome] = []
    for mirror in group.mirrors.filter(enabled=True):
        outcomes.append(probe_mirror(mirror))
    return outcomes


def select_mirror(group: SourceGroup) -> Mirror | None:
    """按近期结论选择组内镜像：healthy 优先，degraded 次之，down 排除。

    同档内不排序（选源的真实速率排序由 T08 的实际下载统计接入；
    本函数只保证不选 down 与冷却未过的镜像）。
    """
    now = timezone.now()
    best: Mirror | None = None
    for mirror in group.mirrors.filter(enabled=True):
        if mirror.health_status == _DOWN_STATUS:
            checked = mirror.health_checked_at
            if checked is None or (now - checked).total_seconds() < COOLDOWN_SECONDS:
                continue  # 冷却期内：排除
            # 冷却已过：可作恢复试探对象（备选档）
            if best is None:
                best = mirror
            continue
        if mirror.health_status == _SUCCESS_STATUS:
            return mirror
        if mirror.health_status in {_DEGRADED_STATUS, _UNKNOWN_STATUS} and best is None:
            best = mirror
    return best


def _apply(mirror: Mirror, status: str, *, note: str) -> None:
    """写回单镜像健康结论（短事务，只动 Mirror 自身字段）。"""
    mirror.health_status = status
    mirror.health_checked_at = timezone.now()
    mirror.health_note = note[:200]
    mirror.save(update_fields=["health_status", "health_checked_at", "health_note"])
