"""Playbook CRUD 服务。"""
from __future__ import annotations

from django.db import transaction

from src.apps.group.playbook.models import (
    CommandTemplate,
    Playbook,
    PlaybookStep,
    PlaybookRun,
)
from src.apps.group.playbook.services.template_service import validate_params_schema, validate_template_params


MAX_PLAYBOOK_DESCRIPTION_LENGTH = 2000


def _validate_playbook_description(description: str | None) -> str:
    value = description or ""
    if len(value) > MAX_PLAYBOOK_DESCRIPTION_LENGTH:
        raise ValueError(f"Playbook 描述长度不能超过 {MAX_PLAYBOOK_DESCRIPTION_LENGTH} 字符")
    return value


class TemplateService:
    """命令模板 CRUD 服务。"""

    @staticmethod
    def list_templates(*, page: int = 1, page_size: int = 20, search: str = ""):
        """获取模板列表（分页）。"""
        qs = CommandTemplate.objects.all()
        if search:
            qs = qs.filter(name__icontains=search)
        total = qs.count()
        start = (page - 1) * page_size
        items = qs[start:start + page_size]
        return {
            "total": total,
            "page": page,
            "page_size": page_size,
            "items": items,
        }

    @staticmethod
    def get_template(*, template_uuid: str) -> CommandTemplate | None:
        """根据UUID获取模板。"""
        return CommandTemplate.objects.filter(uuid=template_uuid).first()

    @staticmethod
    @transaction.atomic
    def create_template(*, name: str, body: str, description: str = "",
                        params_schema: list | None = None,
                        audit_level: str = "command",
                        owner_id: int | None = None) -> CommandTemplate:
        """创建命令模板。"""
        from src.apps.user_manager.util.userUtils import get_user_by_id
        owner = get_user_by_id(owner_id) if owner_id else None
        return CommandTemplate.objects.create(
            name=name,
            body=body,
            description=description,
            params_schema=validate_params_schema(params_schema),
            audit_level=audit_level,
            owner=owner,
        )

    @staticmethod
    @transaction.atomic
    def update_template(*, template_uuid: str, **kwargs) -> CommandTemplate | None:
        """更新命令模板。"""
        template = CommandTemplate.objects.filter(uuid=template_uuid).first()
        if not template:
            return None
        if kwargs.get("name") is not None:
            template.name = kwargs["name"]
        if kwargs.get("body") is not None:
            template.body = kwargs["body"]
        if kwargs.get("description") is not None:
            template.description = kwargs["description"]
        if kwargs.get("params_schema") is not None:
            template.params_schema = validate_params_schema(kwargs["params_schema"])
        if kwargs.get("audit_level") is not None:
            template.audit_level = kwargs["audit_level"]
        template.version += 1
        template.save()
        return template

    @staticmethod
    @transaction.atomic
    def delete_template(*, template_uuid: str) -> bool:
        """删除命令模板。"""
        deleted, _ = CommandTemplate.objects.filter(uuid=template_uuid).delete()
        return deleted > 0


class PlaybookService:
    """Playbook CRUD 服务。"""

    @staticmethod
    def _create_steps(playbook: Playbook, steps: list[dict]) -> None:
        for i, step_data in enumerate(steps):
            template_uuid = step_data.get("template_uuid")
            template = CommandTemplate.objects.filter(uuid=template_uuid).first()
            if not template:
                raise ValueError(f"模板 '{template_uuid}' 不存在")
            validate_template_params(template, step_data.get("params_override", {}))
            rollback_template = None
            rollback_uuid = step_data.get("rollback_template_uuid")
            if rollback_uuid:
                rollback_template = CommandTemplate.objects.filter(uuid=rollback_uuid).first()
                if not rollback_template:
                    raise ValueError(f"回滚模板 '{rollback_uuid}' 不存在")
                validate_template_params(rollback_template, step_data.get("rollback_params", {}))
            PlaybookStep.objects.create(
                playbook=playbook,
                order=step_data.get("order", i),
                name=step_data.get("name", f"Step {i}"),
                template=template,
                params_override=step_data.get("params_override", {}),
                on_failure=step_data.get("on_failure", "stop"),
                rollback_template=rollback_template,
                rollback_params=step_data.get("rollback_params", {}),
                register_as=step_data.get("register_as", ""),
            )

    @staticmethod
    def list_playbooks(*, page: int = 1, page_size: int = 20, search: str = ""):
        """获取Playbook列表（分页）。"""
        qs = Playbook.objects.all()
        if search:
            qs = qs.filter(name__icontains=search)
        total = qs.count()
        start = (page - 1) * page_size
        items = qs[start:start + page_size]
        return {
            "total": total,
            "page": page,
            "page_size": page_size,
            "items": items,
        }

    @staticmethod
    def get_playbook(*, playbook_uuid: str) -> Playbook | None:
        """根据UUID获取Playbook。"""
        return Playbook.objects.filter(uuid=playbook_uuid).prefetch_related(
            "steps__template",
            "steps__rollback_template",
        ).first()

    @staticmethod
    @transaction.atomic
    def create_playbook(*, name: str, description: str = "",
                        steps: list[dict] | None = None,
                        owner_id: int | None = None) -> Playbook:
        """创建Playbook。"""
        from src.apps.user_manager.util.userUtils import get_user_by_id
        owner = get_user_by_id(owner_id) if owner_id else None
        playbook = Playbook.objects.create(
            name=name,
            description=_validate_playbook_description(description),
            owner=owner,
        )
        if steps:
            PlaybookService._create_steps(playbook, steps)
        return playbook

    @staticmethod
    @transaction.atomic
    def update_playbook(*, playbook_uuid: str, **kwargs) -> Playbook | None:
        """更新Playbook基础信息。"""
        playbook = Playbook.objects.filter(uuid=playbook_uuid).first()
        if not playbook:
            return None
        if kwargs.get("name") is not None:
            playbook.name = kwargs["name"]
        if kwargs.get("description") is not None:
            playbook.description = _validate_playbook_description(kwargs["description"])
        if "steps" in kwargs:
            playbook.steps.all().delete()
            PlaybookService._create_steps(playbook, kwargs.get("steps") or [])
        playbook.save()
        return playbook

    @staticmethod
    @transaction.atomic
    def delete_playbook(*, playbook_uuid: str) -> bool:
        """删除Playbook。"""
        deleted, _ = Playbook.objects.filter(uuid=playbook_uuid).delete()
        return deleted > 0

    @staticmethod
    def get_run(*, run_uuid: str) -> PlaybookRun | None:
        """根据UUID获取Playbook运行记录。"""
        return PlaybookRun.objects.filter(uuid=run_uuid).select_related(
            "playbook", "target_group", "started_by",
        ).prefetch_related("step_runs__step__template", "step_runs__execute").first()
