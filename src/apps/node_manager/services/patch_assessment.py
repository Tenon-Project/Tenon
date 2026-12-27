"""补丁基线与软件包快照的确定性评估。"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from datetime import date, datetime

from django.db import transaction
from django.utils import timezone

from src.apps.group.manager.models import NodeGroupMembership, Node_Group
from src.apps.node_manager.models import NodeInventorySnapshot, NodePackageSnapshot, NodePatchAssessment, PatchBaseline


MAX_BASELINE_PACKAGES = 2_000


class PatchAssessmentError(Exception):
    """补丁评估校验失败时抛出，携带错误码、消息与 HTTP 状态码。"""

    def __init__(self, code: str, message: str, http_status: int = 400):
        """初始化错误码、消息与 HTTP 状态码。"""
        super().__init__(message)
        self.code, self.message, self.http_status = code, message, http_status


@dataclass(frozen=True)
class PatchBaselineRequest:
    """创建补丁基线的请求数据。"""

    name: str
    description: str
    platform: str
    package_manager: str
    required_packages: tuple[dict[str, str], ...]
    enabled: bool
    target_group_ids: tuple[int, ...] = ()
    required_tags: tuple[str, ...] = ()
    minimum_kernel_version: str = ""
    minimum_agent_version: str = ""
    os_support_ends_at: date | None = None
    maintenance_grace_until: datetime | None = None
    prohibited_packages: tuple[dict[str, str], ...] = ()


def _normalized_rules(value: object, *, required: bool = True, require_version: bool = False) -> list[dict[str, str]]:
    """归一并校验软件包规则；非法、超限或重复时抛 PatchAssessmentError。"""
    if not isinstance(value, (list, tuple)) or len(value) > MAX_BASELINE_PACKAGES or (required and not value):
        raise PatchAssessmentError("PATCH_BASELINE_RULES_INVALID", "补丁基线必须包含受限的软件包规则")
    rules: list[dict[str, str]] = []
    identities: set[tuple[str, str]] = set()
    for raw in value:
        if not isinstance(raw, dict) or set(raw) - {"name", "version", "source"} or "name" not in raw:
            raise PatchAssessmentError("PATCH_BASELINE_RULES_INVALID", "补丁基线规则字段非法")
        name = raw.get("name")
        version = raw.get("version", "")
        source = raw.get("source", "")
        if not all(isinstance(item, str) and len(item) <= 256 for item in (name, version, source)) or not name or (require_version and not version):
            raise PatchAssessmentError("PATCH_BASELINE_RULES_INVALID", "补丁基线规则值非法")
        identity = (name, source, version) if require_version else (name, source)
        if identity in identities:
            raise PatchAssessmentError("PATCH_BASELINE_RULES_INVALID", "补丁基线规则不能重复")
        identities.add(identity)
        rules.append({"name": name, "version": version, "source": source})
    return sorted(rules, key=lambda item: (item["name"], item["source"], item["version"]))


def _normalized_group_ids(value: object) -> list[int]:
    """归一并校验分组 ID 列表；非法或超限时抛 PatchAssessmentError。"""
    if not isinstance(value, (tuple, list)) or len(value) > 200:
        raise PatchAssessmentError("PATCH_BASELINE_SCOPE_INVALID", "补丁基线分组作用域非法")
    if not all(isinstance(item, int) and not isinstance(item, bool) and item > 0 for item in value):
        raise PatchAssessmentError("PATCH_BASELINE_SCOPE_INVALID", "补丁基线分组标识非法")
    return sorted(set(value))


def _normalized_tags(value: object) -> list[str]:
    """归一并校验标签列表；非法或超限时抛 PatchAssessmentError。"""
    if not isinstance(value, (tuple, list)) or len(value) > 100:
        raise PatchAssessmentError("PATCH_BASELINE_SCOPE_INVALID", "补丁基线标签作用域非法")
    if not all(isinstance(item, str) and item.strip() and len(item.strip()) <= 64 for item in value):
        raise PatchAssessmentError("PATCH_BASELINE_SCOPE_INVALID", "补丁基线标签非法")
    return sorted({item.strip() for item in value})


_VERSION_PART_RE = re.compile(r"[0-9]+|[A-Za-z]+")


def _compare_versions(actual: str, expected: str) -> int | None:
    """返回 actual 相对 expected 的比较结果；无法安全比较时返回 None。"""
    if not isinstance(actual, str) or not isinstance(expected, str) or not actual or not expected:
        return None
    def parts(value: str) -> tuple[tuple[int, int | str], ...] | None:
        """将版本串拆为可比对的 token 序列；含空白或过长时返回 None。"""
        if len(value) > 256 or any(char.isspace() for char in value):
            return None
        tokens = _VERSION_PART_RE.findall(value.removeprefix("v").split(":", 1)[-1])
        if not tokens:
            return None
        normalized: list[tuple[int, int | str]] = []
        for token in tokens:
            normalized.append((0, int(token)) if token.isdigit() else (1, token.lower()))
        return tuple(normalized)
    left, right = parts(actual), parts(expected)
    if left is None or right is None:
        return None
    width = max(len(left), len(right))
    left += ((0, 0),) * (width - len(left))
    right += ((0, 0),) * (width - len(right))
    if left == right:
        return 0
    return 1 if left > right else -1


def baseline_to_dict(item: PatchBaseline) -> dict[str, object]:
    """将补丁基线模型转换为响应 dict。"""
    return {
        "baseline_id": str(item.baseline_id), "name": item.name, "description": item.description,
        "platform": item.platform, "package_manager": item.package_manager,
        "required_packages": item.required_packages, "prohibited_packages": item.prohibited_packages, "enabled": item.enabled,
        "target_group_ids": item.target_group_ids, "required_tags": item.required_tags,
        "minimum_kernel_version": item.minimum_kernel_version, "minimum_agent_version": item.minimum_agent_version,
        "os_support_ends_at": item.os_support_ends_at, "maintenance_grace_until": item.maintenance_grace_until,
        "created_at": item.created_at, "updated_at": item.updated_at,
    }


def assessment_to_dict(item: NodePatchAssessment) -> dict[str, object]:
    """将补丁评估模型转换为响应 dict。"""
    return {
        "assessment_id": str(item.assessment_id), "node_uuid": str(item.node_id),
        "baseline_id": str(item.baseline_id), "package_snapshot_id": str(item.package_snapshot_id),
        "status": item.status, "summary": item.summary, "findings": item.findings,
        "content_sha256": item.content_sha256, "assessed_at": item.assessed_at,
    }


class PatchAssessmentService:
    """补丁基线与软件包快照的评估服务。"""

    @classmethod
    def create_baseline(cls, request: PatchBaselineRequest, *, actor) -> PatchBaseline:
        """校验并创建补丁基线，事务提交后写入审计。

        Args:
            request: 补丁基线创建请求。
            actor: 操作者用户。

        Returns:
            创建的 PatchBaseline 实例。

        Raises:
            PatchAssessmentError: 字段非法、名称重复或分组不存在时抛出。
        """
        if not request.name.strip() or len(request.name) > 128 or len(request.description) > 512:
            raise PatchAssessmentError("PATCH_BASELINE_INVALID", "补丁基线名称或说明非法")
        if not all(isinstance(item, str) and len(item) <= 32 for item in (request.platform, request.package_manager)):
            raise PatchAssessmentError("PATCH_BASELINE_INVALID", "补丁基线平台字段非法")
        rules = _normalized_rules(request.required_packages)
        prohibited_rules = _normalized_rules(request.prohibited_packages, required=False, require_version=True)
        group_ids, required_tags = _normalized_group_ids(request.target_group_ids), _normalized_tags(request.required_tags)
        if not all(isinstance(item, str) and len(item) <= limit for item, limit in ((request.minimum_kernel_version, 256), (request.minimum_agent_version, 64))):
            raise PatchAssessmentError("PATCH_BASELINE_INVALID", "补丁基线最低版本字段非法")
        if request.os_support_ends_at is not None and not isinstance(request.os_support_ends_at, date):
            raise PatchAssessmentError("PATCH_BASELINE_INVALID", "操作系统支持到期日非法")
        if request.maintenance_grace_until is not None and (not isinstance(request.maintenance_grace_until, datetime) or timezone.is_naive(request.maintenance_grace_until)):
            raise PatchAssessmentError("PATCH_BASELINE_INVALID", "维护宽限期必须为带时区时间")
        with transaction.atomic():
            if PatchBaseline.objects.filter(name=request.name.strip()).exists():
                raise PatchAssessmentError("PATCH_BASELINE_EXISTS", "补丁基线名称已存在", 409)
            if group_ids and Node_Group.objects.filter(id__in=group_ids).count() != len(group_ids):
                raise PatchAssessmentError("PATCH_BASELINE_SCOPE_INVALID", "补丁基线包含不存在的节点分组")
            baseline = PatchBaseline.objects.create(
                name=request.name.strip(), description=request.description.strip(), platform=request.platform,
                package_manager=request.package_manager, required_packages=rules, prohibited_packages=prohibited_rules, enabled=request.enabled,
                target_group_ids=group_ids, required_tags=required_tags,
                minimum_kernel_version=request.minimum_kernel_version, minimum_agent_version=request.minimum_agent_version,
                os_support_ends_at=request.os_support_ends_at, maintenance_grace_until=request.maintenance_grace_until,
                created_by=actor,
            )
            transaction.on_commit(lambda: cls._audit_baseline(str(baseline.baseline_id), actor.id, "created"))
            return baseline

    @classmethod
    def assess_current(cls, *, node_uuid: str, baseline_id: str, actor) -> NodePatchAssessment:
        """以基线对比节点当前软件包快照，生成或复用补丁评估记录。

        Args:
            node_uuid: 目标节点 UUID。
            baseline_id: 补丁基线 ID。
            actor: 操作者用户。

        Returns:
            NodePatchAssessment 实例（内容不变时复用已有记录）。

        Raises:
            PatchAssessmentError: 基线不存在、无快照、平台/包管理器/作用域不匹配时抛出。
        """
        with transaction.atomic():
            baseline = PatchBaseline.objects.select_for_update().filter(baseline_id=baseline_id, enabled=True).first()
            if baseline is None:
                raise PatchAssessmentError("PATCH_BASELINE_NOT_FOUND", "补丁基线不存在或已停用", 404)
            snapshot = NodePackageSnapshot.objects.select_for_update().select_related("node").filter(node_id=node_uuid, is_current=True).first()
            if snapshot is None:
                raise PatchAssessmentError("PACKAGE_SNAPSHOT_NOT_FOUND", "节点没有当前软件包快照", 409)
            rules = _normalized_rules(baseline.required_packages)
            prohibited_rules = _normalized_rules(baseline.prohibited_packages, required=False, require_version=True)
            if baseline.platform and baseline.platform != snapshot.platform:
                raise PatchAssessmentError("PATCH_BASELINE_PLATFORM_MISMATCH", "补丁基线不适用于该节点平台", 409)
            if baseline.package_manager and baseline.package_manager != snapshot.package_manager:
                raise PatchAssessmentError("PATCH_BASELINE_MANAGER_MISMATCH", "补丁基线不适用于该节点包管理器", 409)
            group_ids = set(NodeGroupMembership.objects.filter(node_id=node_uuid).values_list("group_id", flat=True))
            if snapshot.node.group_id:
                group_ids.add(snapshot.node.group_id)
            if baseline.target_group_ids and not group_ids.intersection(baseline.target_group_ids):
                raise PatchAssessmentError("PATCH_BASELINE_SCOPE_MISMATCH", "补丁基线不适用于该节点分组", 409)
            node_tags = set(snapshot.node.tags.values_list("tag_name", flat=True))
            missing_tags = sorted(set(baseline.required_tags) - node_tags)
            if missing_tags:
                raise PatchAssessmentError("PATCH_BASELINE_SCOPE_MISMATCH", "补丁基线不适用于该节点标签", 409)
            installed: dict[tuple[str, str], str] = {}
            for package in snapshot.packages:
                if not isinstance(package, dict):
                    continue
                name, version, source = package.get("name"), package.get("version"), package.get("source")
                if all(isinstance(value, str) for value in (name, version, source)):
                    installed[(name, source)] = version
                    installed.setdefault((name, ""), version)
            findings: list[dict[str, object]] = []
            matched = 0
            for rule in rules:
                actual = installed.get((rule["name"], rule["source"]))
                if actual is None:
                    findings.append({"name": rule["name"], "source": rule["source"], "expected_version": rule["version"], "actual_version": "", "status": "missing"})
                elif rule["version"]:
                    comparison = _compare_versions(actual, rule["version"])
                    if comparison is None:
                        findings.append({"name": rule["name"], "source": rule["source"], "expected_version": rule["version"], "actual_version": actual, "status": "version_uncomparable"})
                    elif comparison < 0:
                        findings.append({"name": rule["name"], "source": rule["source"], "expected_version": rule["version"], "actual_version": actual, "status": "version_mismatch"})
                    else:
                        matched += 1
                else:
                    matched += 1
            prohibited_matches = 0
            for rule in prohibited_rules:
                actual = installed.get((rule["name"], rule["source"]))
                if actual is None:
                    continue
                comparison = _compare_versions(actual, rule["version"])
                if comparison == 0:
                    prohibited_matches += 1
                    findings.append({"name": rule["name"], "source": rule["source"], "expected_version": rule["version"], "actual_version": actual, "status": "prohibited_version"})
            inventory = NodeInventorySnapshot.objects.filter(node_id=node_uuid, is_current=True).values_list("inventory", flat=True).first() or {}
            for field, actual, expected in (
                ("kernel", inventory.get("kernel") if isinstance(inventory, dict) else "", baseline.minimum_kernel_version),
                ("agent", snapshot.agent_version, baseline.minimum_agent_version),
            ):
                if not expected:
                    continue
                comparison = _compare_versions(actual, expected)
                if comparison is None:
                    findings.append({"name": field, "source": "inventory", "expected_version": expected, "actual_version": actual or "", "status": f"{field}_version_uncomparable"})
                elif comparison < 0:
                    findings.append({"name": field, "source": "inventory", "expected_version": expected, "actual_version": actual, "status": f"{field}_version_mismatch"})
            support_ended = bool(baseline.os_support_ends_at and baseline.os_support_ends_at < timezone.localdate())
            maintenance_deferred = bool(support_ended and baseline.maintenance_grace_until and baseline.maintenance_grace_until > timezone.now())
            if support_ended:
                findings.append({"name": "operating_system", "source": "support", "expected_version": str(baseline.os_support_ends_at), "actual_version": str(timezone.localdate()), "status": "os_support_ended", "maintenance_deferred": maintenance_deferred})
            status = (
                NodePatchAssessment.Status.UNKNOWN if snapshot.truncated or any(item["status"].endswith("uncomparable") for item in findings)
                else NodePatchAssessment.Status.COMPLIANT if not findings
                else NodePatchAssessment.Status.NONCOMPLIANT
            )
            summary = {"required_count": len(rules), "matched_count": matched, "prohibited_count": len(prohibited_rules), "prohibited_match_count": prohibited_matches, "finding_count": len(findings), "snapshot_truncated": snapshot.truncated, "reboot_required": snapshot.reboot_required, "os_support_ended": support_ended, "maintenance_deferred": maintenance_deferred}
            content = {"baseline": str(baseline.baseline_id), "snapshot": snapshot.content_sha256, "status": status, "summary": summary, "findings": findings}
            digest = hashlib.sha256(json.dumps(content, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
            assessment, created = NodePatchAssessment.objects.get_or_create(
                baseline=baseline, package_snapshot=snapshot,
                defaults={"node_id": node_uuid, "status": status, "summary": summary, "findings": findings, "content_sha256": digest, "assessed_by": actor},
            )
            if created:
                transaction.on_commit(lambda: cls._audit_assessment(str(assessment.assessment_id), actor.id))
            return assessment

    @staticmethod
    def _audit_baseline(baseline_id: str, actor_id: int, phase: str) -> None:
        """写入补丁基线变更的审计记录（事务提交后调用）。"""
        baseline = PatchBaseline.objects.filter(baseline_id=baseline_id).first()
        if baseline is None:
            return
        from src.apps.core.audit.publisher import default_audit_publisher
        default_audit_publisher.write(action_id="node_manager.patch_baseline", actor=actor_id, target_type="patch_baseline", target_id=str(baseline.baseline_id), content=f"补丁基线 {phase}: {baseline.name}", payload={"phase": phase, "name": baseline.name}, idempotency_key=f"patch-baseline:{baseline.baseline_id}:{phase}")

    @staticmethod
    def _audit_assessment(assessment_id: str, actor_id: int) -> None:
        """写入补丁评估的审计记录（事务提交后调用）。"""
        assessment = NodePatchAssessment.objects.select_related("node").filter(assessment_id=assessment_id).first()
        if assessment is None:
            return
        from src.apps.core.audit.publisher import default_audit_publisher
        default_audit_publisher.write(action_id="node_manager.patch_assessment", actor=actor_id, node=assessment.node, target_type="node_patch_assessment", target_id=str(assessment.assessment_id), related_node_uuid=str(assessment.node_id), content=f"评估节点补丁基线: {assessment.status}", payload={"baseline_id": str(assessment.baseline_id), "status": assessment.status}, idempotency_key=f"patch-assessment:{assessment.assessment_id}")
