"""Playbook 只读预演服务。"""
from __future__ import annotations

from dataclasses import dataclass

from src.apps.group.manager.models import Node_Group
from src.apps.group.manager.services.group_resolver import group_resolver
from src.apps.group.playbook.models import Playbook, PlaybookStep
from src.apps.group.playbook.services.dangerous_command_detector import MatchResult, detect
from src.apps.group.playbook.services.template_service import render_template, validate_template_params
from src.apps.user_manager.models import User


@dataclass(frozen=True)
class PreviewRisk:
    pattern_id: str
    pattern_name: str
    matched_line: str
    matched_text: str

    @classmethod
    def from_match(cls, match: MatchResult) -> "PreviewRisk":
        return cls(
            pattern_id=match.pattern_id,
            pattern_name=match.pattern_name,
            matched_line=match.matched_line,
            matched_text=match.matched_text,
        )

    def to_dict(self) -> dict:
        return {
            "pattern_id": self.pattern_id,
            "pattern_name": self.pattern_name,
            "matched_line": self.matched_line,
            "matched_text": self.matched_text,
        }


@dataclass(frozen=True)
class PreviewNode:
    uuid: str
    name: str

    def to_dict(self) -> dict:
        return {"uuid": self.uuid, "name": self.name}


@dataclass(frozen=True)
class PreviewStep:
    order: int
    name: str
    rendered_command: str
    risks: tuple[PreviewRisk, ...]

    def to_dict(self) -> dict:
        return {
            "order": self.order,
            "name": self.name,
            "rendered_command": self.rendered_command,
            "risks": [risk.to_dict() for risk in self.risks],
        }


@dataclass(frozen=True)
class PlaybookPreview:
    playbook_uuid: str
    playbook_name: str
    group_id: int
    group_name: str
    nodes: tuple[PreviewNode, ...]
    steps: tuple[PreviewStep, ...]
    stored_audit_level: str
    effective_audit_level: str

    def to_dict(self) -> dict:
        return {
            "mode": "dry_run",
            "playbook": {
                "uuid": self.playbook_uuid,
                "name": self.playbook_name,
            },
            "target": {
                "group_id": self.group_id,
                "group_name": self.group_name,
                "node_count": len(self.nodes),
                "nodes": [node.to_dict() for node in self.nodes],
            },
            "steps": [step.to_dict() for step in self.steps],
            "risk_summary": {
                "total": sum(len(step.risks) for step in self.steps),
                "stored_audit_level": self.stored_audit_level,
                "effective_audit_level": self.effective_audit_level,
            },
        }


class PlaybookPreviewService:
    """解析真实目标和命令，但不创建运行记录、不审批也不派发。"""

    @staticmethod
    def preview(
        *,
        playbook: Playbook,
        target_group: Node_Group,
        actor: User,
        variables: dict,
    ) -> PlaybookPreview:
        selection = group_resolver.resolve(target_group, user=actor)
        preview_steps: list[PreviewStep] = []
        all_risks: list[PreviewRisk] = []

        steps = (
            PlaybookStep.objects.filter(playbook=playbook)
            .select_related("template")
            .order_by("order")
        )
        for step in steps:
            params = dict(step.params_override or {})
            validate_template_params(step.template, params, runtime_context=variables)
            command = render_template(step.template, params, variables)
            risks = tuple(PreviewRisk.from_match(match) for match in detect(command))
            all_risks.extend(risks)
            preview_steps.append(
                PreviewStep(
                    order=step.order,
                    name=step.name,
                    rendered_command=command,
                    risks=risks,
                )
            )

        stored_audit_level = playbook.audit_level or "low"
        effective_audit_level = "high" if all_risks else stored_audit_level
        return PlaybookPreview(
            playbook_uuid=str(playbook.uuid),
            playbook_name=playbook.name,
            group_id=target_group.id,
            group_name=target_group.name,
            nodes=tuple(
                PreviewNode(uuid=str(node.uuid), name=node.name)
                for node in selection.nodes
            ),
            steps=tuple(preview_steps),
            stored_audit_level=stored_audit_level,
            effective_audit_level=effective_audit_level,
        )
