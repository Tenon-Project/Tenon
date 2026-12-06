"""探针服务 — 探针 CRUD 与配置校验。"""
from __future__ import annotations

from django.db import transaction

from src.apps.group.drift.models import CustomCommandSchema, DriftProbe, DriftProfile


class ProbeService:
    """探针管理服务。"""

    @staticmethod
    @transaction.atomic
    def create_probe(
        *,
        profile: DriftProfile,
        name: str,
        probe_type: str,
        config: dict,
        severity: str = "warning",
        comparator: str = "strict",
    ) -> DriftProbe:
        """创建探针，含配置校验。

        Raises:
            ValueError: 探针类型或配置不合法
        """
        valid_types = {c[0] for c in DriftProbe.ProbeType.choices}
        if probe_type not in valid_types:
            raise ValueError(f"无效探针类型: {probe_type}，支持: {valid_types}")

        valid_severities = {c[0] for c in DriftProbe.Severity.choices}
        if severity not in valid_severities:
            raise ValueError(f"无效严重程度: {severity}")

        valid_comparators = {c[0] for c in DriftProbe.Comparator.choices}
        if comparator not in valid_comparators:
            raise ValueError(f"无效比较器: {comparator}")

        # 自定义命令需额外校验
        if probe_type == DriftProbe.ProbeType.CUSTOM_COMMAND:
            CustomCommandSchema.validate_command_config(config)

        return DriftProbe.objects.create(
            profile=profile,
            name=name,
            probe_type=probe_type,
            config=config,
            severity=severity,
            comparator=comparator,
        )

    @staticmethod
    @transaction.atomic
    def update_probe(probe: DriftProbe, *, name: str | None = None, config: dict | None = None,
                     severity: str | None = None, comparator: str | None = None) -> DriftProbe:
        """更新探针配置。"""
        if name is not None:
            probe.name = name
        if config is not None:
            if probe.probe_type == DriftProbe.ProbeType.CUSTOM_COMMAND:
                CustomCommandSchema.validate_command_config(config)
            probe.config = config
        if severity is not None:
            probe.severity = severity
        if comparator is not None:
            probe.comparator = comparator
        probe.save()
        return probe

    @staticmethod
    @transaction.atomic
    def delete_probe(probe: DriftProbe) -> None:
        """删除探针（级联删除基线和发现记录）。"""
        probe.delete()
