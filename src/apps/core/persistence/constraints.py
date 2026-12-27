"""ConstraintSpec 校验——唯一约束和业务约束校验。"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from django.apps import apps


@dataclass(frozen=True)
class ConstraintSpec:
    """单条约束声明：名称、目标模型、字段组合与违反原因说明。"""

    name: str
    model: str
    fields: tuple[str, ...]
    reason: str


class ConstraintViolation(Exception):
    """约束违反异常。"""
    def __init__(self, spec: ConstraintSpec, actual_values: dict):
        """记录被违反的约束声明与实际字段值，并拼装错误消息。"""
        self.spec = spec
        self.actual_values = actual_values
        super().__init__(
            f"Constraint '{spec.name}' violated on {spec.model} "
            f"(fields={spec.fields}): {spec.reason}. Got: {actual_values}"
        )


class ConstraintValidator:
    """约束校验器，根据 ConstraintSpec 校验数据。"""

    @staticmethod
    def validate_unique(spec: ConstraintSpec, **field_values: Any) -> None:
        """校验唯一约束。如果存在冲突则抛出 ConstraintViolation。"""
        model_label, _, field_name = spec.model.rpartition(".")
        if not model_label:
            model_label = spec.model
        try:
            model = apps.get_model(model_label)
        except LookupError:
            return

        qs = model.objects.all()
        for field in spec.fields:
            value = field_values.get(field)
            if value is not None:
                qs = qs.filter(**{field: value})

        if qs.exists():
            raise ConstraintViolation(spec, field_values)

    @staticmethod
    def validate_all(specs: tuple[ConstraintSpec, ...], **field_values: Any) -> list[ConstraintViolation]:
        """批量校验多个约束，返回所有违反的约束。"""
        violations = []
        for spec in specs:
            try:
                ConstraintValidator.validate_unique(spec, **field_values)
            except ConstraintViolation as e:
                violations.append(e)
        return violations

    @staticmethod
    def validate_or_raise(specs: tuple[ConstraintSpec, ...], **field_values: Any) -> None:
        """校验所有约束，有任何违反则抛出第一个异常。"""
        for spec in specs:
            ConstraintValidator.validate_unique(spec, **field_values)
