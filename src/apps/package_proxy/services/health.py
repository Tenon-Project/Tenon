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
        _apply(mirror, status, note=note, retry=exc.retry_after)
        return ProbeOutcome(
            mirror_id=str(mirror.id), ok=False, elapsed_seconds=0.0,
            cooldown_seconds=COOLDOWN_SECONDS, status_now=status,
        )

    _apply(mirror, _SUCCESS_STATUS, note="", elapsed=result.elapsed_seconds)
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


def ranked_mirrors(group: SourceGroup):
    """按健康结论与吞吐排序组内可用镜像。

    冷却期内的不可用镜像与待重试镜像被排除；排序键依次为健康
    状态、吞吐降序、延迟升序、地址字典序。

    Args:
        group: 目标源组。

    Returns:
        候选镜像列表（可能为空）。
    """
    now = timezone.now()
    candidates = []
    for mirror in group.mirrors.filter(enabled=True):
        if mirror.retry_at and mirror.retry_at > now:
            continue
        if mirror.health_status == _DOWN_STATUS:
            checked = mirror.health_checked_at
            if checked is None or (now - checked).total_seconds() < COOLDOWN_SECONDS:
                continue  # 冷却期内：排除
        candidates.append(mirror)
    return sorted(candidates, key=lambda m: (
        { _SUCCESS_STATUS: 0, _UNKNOWN_STATUS: 1, _DEGRADED_STATUS: 2 }.get(m.health_status, 3),
        -(m.download_bps or 0), m.latency_ms if m.latency_ms is not None else 60000, m.index_url,
    ))


def select_mirror(group: SourceGroup) -> Mirror | None:
    """选取组内排序最优的可用镜像（无候选时返回 None）。"""
    return next(iter(ranked_mirrors(group)), None)


def _apply(mirror: Mirror, status: str, *, note: str, elapsed=None, retry=None) -> None:
    """写回单镜像健康结论（短事务，只动 Mirror 自身字段）。"""
    mirror.health_status = status
    mirror.health_checked_at = timezone.now()
    mirror.health_note = note[:200]
    mirror.retry_at = timezone.now() + timezone.timedelta(seconds=min(86400, retry)) if retry else None
    values = dict(health_status=status, health_checked_at=mirror.health_checked_at,
                  health_note=mirror.health_note, retry_at=mirror.retry_at)
    if isinstance(elapsed, (int, float)):
        mirror.latency_ms = max(0, round(elapsed * 1000))
        values["latency_ms"] = mirror.latency_ms
    Mirror.objects.filter(pk=mirror.pk, encrypted_credentials=mirror.encrypted_credentials).update(**values)


def fetch_available(mirror: Mirror, canonical_name: str):
    """获取项目页解析结果（组内镜像可切换，丢弃来源镜像只留结果）。"""
    return fetch_with_source(mirror, canonical_name)[1]


def fetch_one(mirror: Mirror, canonical_name: str):
    """访问单个镜像并保持健康反馈；缺包不影响镜像健康状态。"""
    from . import upstream

    try:
        result = upstream.fetch_project_page(mirror, canonical_name)
    except PackageNotFound:
        raise
    except (UpstreamError, upstream.SimpleIndexError) as exc:
        retry = exc.retry_after if isinstance(exc, UpstreamError) else None
        _apply(mirror, _DEGRADED_STATUS if retry else _DOWN_STATUS, note=type(exc).__name__, retry=retry)
        raise
    else:
        if isinstance(result, upstream.FetchResult):
            _apply(mirror, _SUCCESS_STATUS, note="", elapsed=result.elapsed_seconds)
        elif mirror.health_status != _SUCCESS_STATUS:
            _apply(mirror, _SUCCESS_STATUS, note="")
        return result


def fetch_with_source(mirror: Mirror, canonical_name: str):
    """只在同一源组内切换镜像，缺包不影响健康状态。"""
    from . import upstream

    def candidates():
        """产出候选镜像：当前镜像置顶，其余按健康排序，仅启用者。"""
        ranked = ranked_mirrors(mirror.group)
        for other in sorted(ranked, key=lambda m: m.pk != mirror.pk):
            if other.enabled:
                yield other

    failure = None
    for candidate in candidates():
        try:
            result = fetch_one(candidate, canonical_name)
        except PackageNotFound:
            continue
        except (UpstreamError, upstream.SimpleIndexError) as exc:
            failure = exc
        else:
            return candidate, result
    if failure is not None:
        raise failure
    raise PackageNotFound("组内镜像均未收录该包")
