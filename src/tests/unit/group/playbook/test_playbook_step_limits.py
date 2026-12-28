"""Playbook 步骤数量上限测试。

校验 PlaybookCreateSerializer / PlaybookUpdateSerializer 在步骤数超过
MAX_PLAYBOOK_STEPS 时正确拒绝，并在合法数量时通过。
"""
import pytest
from rest_framework.exceptions import ValidationError

from src.apps.group.playbook.serializers import MAX_PLAYBOOK_STEPS, PlaybookCreateSerializer, PlaybookUpdateSerializer


def _valid_step(order=0):
    """构造一个字段完整的合法 Playbook 步骤字典。"""
    return {
        "order": order,
        "name": f"step-{order}",
        "template_uuid": "00000000-0000-0000-0000-000000000000",
        "on_failure": "stop",
    }


class TestPlaybookStepLimits:
    """步骤数量上限在创建与更新序列化器上的边界校验。"""

    def test_max_steps_constant_is_reasonable(self):
        """上限常量落在合理区间，避免被误改成极端值。"""
        assert 8 <= MAX_PLAYBOOK_STEPS <= 256

    def test_create_within_limit_passes(self):
        """低于上限的步骤数通过创建校验。"""
        steps = [_valid_step(i) for i in range(5)]
        serializer = PlaybookCreateSerializer(data={"name": "pb", "steps": steps})
        assert serializer.is_valid(), serializer.errors
        assert len(serializer.validated_data["steps"]) == 5

    def test_create_at_limit_passes(self):
        """恰好等于上限的步骤数仍通过创建校验。"""
        steps = [_valid_step(i) for i in range(MAX_PLAYBOOK_STEPS)]
        serializer = PlaybookCreateSerializer(data={"name": "pb", "steps": steps})
        assert serializer.is_valid(), serializer.errors

    def test_create_over_limit_rejected(self):
        """超出上限的步骤数被创建序列化器拒绝，并定位到 steps 字段。"""
        steps = [_valid_step(i) for i in range(MAX_PLAYBOOK_STEPS + 1)]
        serializer = PlaybookCreateSerializer(data={"name": "pb", "steps": steps})
        assert not serializer.is_valid()
        assert "steps" in serializer.errors

    def test_update_over_limit_rejected(self):
        """超出上限的步骤数被更新序列化器拒绝。"""
        steps = [_valid_step(i) for i in range(MAX_PLAYBOOK_STEPS + 1)]
        serializer = PlaybookUpdateSerializer(data={"steps": steps})
        assert not serializer.is_valid()
        assert "steps" in serializer.errors

    def test_update_empty_steps_passes(self):
        """更新时不提交 steps 字段则不做数量校验。"""
        serializer = PlaybookUpdateSerializer(data={})
        assert serializer.is_valid(), serializer.errors

    def test_update_none_steps_does_not_validate_count(self):
        """只改其他字段时不因缺少 steps 而触发数量校验。"""
        serializer = PlaybookUpdateSerializer(data={"name": "renamed"})
        assert serializer.is_valid(), serializer.errors
