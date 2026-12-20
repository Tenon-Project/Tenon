"""pip 中央代理源规则：授权范围、解析顺序与冲突拒绝。

T03 契约：先检查授权范围，再按「授权显式选择 > 清单登记映射 >
目标与包名规则 > 默认组」解析；显式来源与安全限定冲突时拒绝；
禁止把私有源与公共源无条件合并——不同信任域候选不得混给 pip。
已登记的 HTTPS 文件链接保留原指定文件并改写为受控引用。
"""

from __future__ import annotations

import dataclasses
from urllib.parse import urlsplit

from django.db import IntegrityError

from src.apps.package_proxy.models import AllowedFileOrigin, SourceGroup, SourceRule
from src.apps.package_proxy.services.requirements import (
    ParsedRequirements,
    canonical_name,
)


class PolicyError(ValueError):
    """源策略拒绝：未授权来源、冲突或禁用组。"""

    def __init__(self, reason: str, detail: str = "") -> None:
        """构造稳定业务错误。

        Args:
            reason: 稳定业务原因（可展示，不含凭证）。
            detail: 补充定位（包名/URL 摘要）。
        """
        super().__init__(f"{reason}" + (f"：{detail}" if detail else ""))
        self.reason = reason


@dataclasses.dataclass(frozen=True)
class Target:
    """统一安装目标契约（跨仓共同契约 Target 的宿主侧形态）。"""

    platform: str
    architecture: str
    python_version: str
    implementation: str
    abi: str
    accelerator: str | None = None

    def matches_rule(self, rule: SourceRule) -> bool:
        """规则的目标字段为空表示不限制；非空必须精确一致。"""
        if rule.rule_kind != SourceRule.MATCH_TARGET:
            return False
        if rule.platform and rule.platform != self.platform:
            return False
        if rule.architecture and rule.architecture != self.architecture:
            return False
        if rule.python_version and rule.python_version != self.python_version:
            return False
        return True


@dataclasses.dataclass(frozen=True)
class Resolution:
    """单包解析结果：获准源组与匹配原因。"""

    group: SourceGroup
    reason: str
    rule_revision: int


def normalize_index_url(url: str) -> str:
    """把镜像地址归一为可比较形态：去尾斜杠、scheme/host 小写。"""
    parts = urlsplit(url.strip())
    path = parts.path.rstrip("/")
    return f"{parts.scheme.lower()}://{parts.netloc.lower()}{path}"


def resolve_group_for_url(url: str, *, explicit_group_id: str | None = None) -> Resolution:
    """按清单镜像地址映射到获准源组（第二优先级）。

    Args:
        url: 清单里声明的镜像地址。
        explicit_group_id: 授权方显式指定的源组（最高优先级）。

    Returns:
        解析结果（源组 + 原因 + 配置版本）。

    Raises:
        PolicyError: 地址未登记（提示管理员登记对应源）、目标组禁用、
        或显式指定与登记映射指向不同信任域组（冲突拒绝）。
    """
    normalized = normalize_index_url(url)

    if explicit_group_id is not None:
        try:
            explicit = SourceGroup.objects.get(group_id=explicit_group_id)
        except SourceGroup.DoesNotExist as exc:
            raise PolicyError("显式指定的源组不存在", explicit_group_id) from exc
        if not explicit.enabled:
            raise PolicyError("显式指定的源组已禁用", explicit_group_id)
        registered = _find_group_by_registered_mirror(normalized)
        if registered is not None and registered.pk != explicit.pk:
            raise PolicyError(
                "显式来源与登记映射冲突",
                f"{explicit_group_id} vs {registered.group_id}",
            )
        return Resolution(group=explicit, reason="explicit", rule_revision=explicit.policy_revision)

    registered = _find_group_by_registered_mirror(normalized)
    if registered is None:
        raise PolicyError(
            "镜像地址未登记为获准源，已停止安装；请管理员在源组登记该镜像",
            normalized,
        )
    if not registered.enabled:
        raise PolicyError("镜像所属源组已禁用", registered.group_id)
    return Resolution(
        group=registered, reason="registered_mirror", rule_revision=registered.policy_revision
    )


def resolve_group_for_package(
    package_name: str,
    target: Target | None = None,
    *,
    explicit_group_id: str | None = None,
) -> Resolution:
    """按包名（与目标环境）解析源组（第三优先级，默认组兜底）。

    匹配顺序：启用规则中同优先级数值小者优先；同优先级命中多个不同组
    视为冲突拒绝（不降级到公共源）。

    Raises:
        PolicyError: 规则冲突、无可达默认组或显式指定非法。
    """
    canonical = canonical_name(package_name)

    if explicit_group_id is not None:
        try:
            explicit = SourceGroup.objects.get(group_id=explicit_group_id)
        except SourceGroup.DoesNotExist as exc:
            raise PolicyError("显式指定的源组不存在", explicit_group_id) from exc
        if not explicit.enabled:
            raise PolicyError("显式指定的源组已禁用", explicit_group_id)
        return Resolution(group=explicit, reason="explicit", rule_revision=explicit.policy_revision)

    candidates: list[tuple[int, SourceGroup]] = []
    target_rules = SourceRule.objects.filter(
        enabled=True, rule_kind=SourceRule.MATCH_TARGET
    ).order_by("priority")
    if target is not None:
        for rule in target_rules:
            if target.matches_rule(rule) and rule.group.enabled:
                candidates.append((rule.priority, rule.group))

    package_rules = SourceRule.objects.filter(
        enabled=True, rule_kind=SourceRule.MATCH_PACKAGE, package_pattern__in=_pattern_candidates(canonical)
    ).order_by("priority")
    for rule in package_rules:
        if _pattern_matches(rule.package_pattern, canonical) and rule.group.enabled:
            candidates.append((rule.priority, rule.group))

    if candidates:
        best_priority = min(p for p, _ in candidates)
        best_groups = {g.pk for p, g in candidates if p == best_priority}
        if len(best_groups) > 1:
            raise PolicyError("多个源组规则同优先级冲突，已停止解析", canonical)
        group = next(g for p, g in candidates if p == best_priority)
        return Resolution(group=group, reason="rule", rule_revision=group.policy_revision)

    default_group = SourceGroup.objects.filter(is_default=True, enabled=True).first()
    if default_group is None:
        raise PolicyError("无可用的默认源组；请管理员配置默认源", canonical)
    return Resolution(
        group=default_group, reason="default_group", rule_revision=default_group.policy_revision
    )


def check_parsed_requirements_scope(parsed: ParsedRequirements) -> dict[str, Resolution]:
    """对清单解析结果执行授权范围检查并逐源解析。

    清单里的 index / extra-index / find-links URL 与直接 URL 引用全部
    必须能映射到获准源组（或已登记直链）；任一失败即整体拒绝。
    主源与附加源若解析到不同信任域组，视为冲突拒绝——不无条件合并。

    Returns:
        依赖名（规范名）到解析结果的映射；无依赖时为空映射。

    Raises:
        PolicyError / RequirementsError: 任一来源未获准。
    """
    resolutions: dict[str, Resolution] = {}

    primary: Resolution | None = None
    for url in parsed.index_urls:
        resolution = resolve_group_for_url(url)
        if primary is None:
            primary = resolution
        elif resolution.group.pk != primary.group.pk:
            raise PolicyError(
                "多个主镜像指向不同信任域源组",
                f"{primary.group.group_id} vs {resolution.group.group_id}",
            )

    extras: list[Resolution] = [
        resolve_group_for_url(url) for url in parsed.extra_index_urls
    ]
    # 主源与附加源必须同组：私有源与公共源不得无条件合并
    if primary is not None:
        for extra in extras:
            if extra.group.pk != primary.group.pk:
                raise PolicyError(
                    "主源与附加源指向不同信任域源组",
                    f"{primary.group.group_id} vs {extra.group.group_id}",
                )

    for url in parsed.find_links_urls:
        # 远程 find-links 视同镜像地址，必须登记
        resolve_group_for_url(url)

    for url in parsed.direct_urls:
        if not _origin_allowed(url):
            raise PolicyError(
                "直接下载链接未登记为获准地址，已停止安装；请管理员登记该直链",
                url,
            )

    base = primary
    for entry in parsed.requirements:
        resolution = (
            base
            if base is not None
            else resolve_group_for_package(entry.name)
        )
        resolutions[entry.canonical] = resolution
    return resolutions


def rewrite_direct_urls(parsed: ParsedRequirements) -> tuple[str, ...]:
    """把已登记直链改写为受控引用标识（网关按引用逐次校验授权）。

    未登记直链已在 ``check_parsed_requirements_scope`` 拒绝；本函数
    只做改写，保留原始指定文件语义（非直链行原样保真）。
    """
    lines: list[str] = []
    for entry in parsed.requirements:
        if entry.direct_url is not None:
            head = entry.raw_line.split("@", 1)[0].rstrip()
            lines.append(f"{head} @ <origin:{entry.direct_url}>")
        else:
            lines.append(entry.raw_line)
    return tuple(lines)


def ensure_rule_assignable(rule: SourceRule) -> None:
    """校验一条规则可安全分配到其目标源组（禁用组不可分配）。"""
    if rule.group_id is None:
        raise PolicyError("规则缺少目标源组")
    try:
        group = SourceGroup.objects.get(pk=rule.group_id)
    except SourceGroup.DoesNotExist as exc:
        raise PolicyError("目标源组不存在") from exc
    if not group.enabled:
        raise PolicyError(f"目标源组已禁用，不可分配: {group.group_id}")


def upsert_rule(rule: SourceRule) -> SourceRule:
    """登记一条源规则：先校验分配合法性再落库（同载荷幂等）。

    Raises:
        IntegrityError: 并发同载荷写入撞唯一约束时向上抛出。
    """
    from django.db import transaction

    with transaction.atomic():
        ensure_rule_assignable(rule)
        try:
            rule.save()
        except IntegrityError:
            # 并发或重复登记同 (group, kind, pattern)：取既有实体收敛
            existing = SourceRule.objects.filter(
                group_id=rule.group_id,
                rule_kind=rule.rule_kind,
                package_pattern=rule.package_pattern,
            ).first()
            if existing is None:
                raise
            return existing
        return rule


# ---------------------------------------------------------------------------
# 内部工具
# ---------------------------------------------------------------------------

def _find_group_by_registered_mirror(normalized_url: str) -> SourceGroup | None:
    """按镜像地址归一形态查获准源组；命中多个启用组视为冲突。

    镜像命中但所属组禁用时显式抛「组已禁用」，不与「未登记」混淆。
    """
    from src.apps.package_proxy.models import Mirror

    matches: list[SourceGroup] = []
    disabled_owner: SourceGroup | None = None
    for mirror in (
        Mirror.objects.filter(enabled=True)
        .select_related("group")
        .only("index_url", "group", "group__group_id", "group__enabled", "group__policy_revision")
    ):
        if normalize_index_url(mirror.index_url) != normalized_url:
            continue
        if not mirror.group.enabled:
            disabled_owner = mirror.group
            continue
        matches.append(mirror.group)
    unique_groups = {g.pk: g for g in matches}
    if len(unique_groups) > 1:
        raise PolicyError(
            "镜像地址登记在多个源组，配置冲突",
            normalized_url,
        )
    if unique_groups:
        return next(iter(unique_groups.values()))
    if disabled_owner is not None:
        raise PolicyError("镜像所属源组已禁用", disabled_owner.group_id)
    return None


def _pattern_candidates(canonical: str) -> list[str]:
    """包名规则的可能命中形态：精确名与各前缀段的 ``<prefix>-*`` 通配名。"""
    candidates = [canonical]
    parts = canonical.split("-")
    for i in range(1, len(parts)):
        candidates.append("-".join(parts[:i]) + "-*")
    return candidates


def _pattern_matches(pattern: str, canonical: str) -> bool:
    """包名 pattern 匹配：精确或尾部 * 前缀通配。"""
    if not pattern:
        return False
    if pattern == canonical:
        return True
    if pattern.endswith("*"):
        return canonical.startswith(pattern[:-1])
    return False


def _origin_allowed(url: str) -> bool:
    """直链是否已登记为获准来源（启用状态）。"""
    return AllowedFileOrigin.objects.filter(url=url, enabled=True).exists()
