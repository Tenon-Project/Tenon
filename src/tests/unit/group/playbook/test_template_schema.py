"""Playbook 模板参数 schema 与运行时参数校验测试。"""
import pytest
from unittest.mock import MagicMock

from src.apps.group.playbook.services.template_service import (
    validate_params_schema,
    validate_template_params,
)


class TestTemplateParamSchema:
    """参数声明与运行时取值的校验边界。"""

    def test_rejects_unknown_schema_field(self):
        """schema 中出现未声明字段时被拒绝。"""
        with pytest.raises(ValueError, match="未知字段"):
            validate_params_schema([{"name": "path", "type": "path", "unsafe": True}])

    def test_rejects_duplicate_param_names(self):
        """同名参数重复声明时被拒绝。"""
        with pytest.raises(ValueError, match="重复"):
            validate_params_schema([
                {"name": "target", "type": "string"},
                {"name": "target", "type": "int"},
            ])

    def test_rejects_choice_without_choices(self):
        """choice 类型缺少候选值列表时被拒绝。"""
        with pytest.raises(ValueError, match="choices"):
            validate_params_schema([{"name": "mode", "type": "choice"}])

    def test_runtime_rejects_unknown_override_param(self):
        """运行时传入 schema 未声明的参数时被拒绝。"""
        template = MagicMock()
        template.body = "echo ${target}"
        template.params_schema = [{"name": "target", "type": "string"}]

        with pytest.raises(ValueError, match="未知参数"):
            validate_template_params(template, {"target": "node-a", "extra": "nope"})

    def test_runtime_rejects_path_traversal_param(self):
        """path 类型参数含路径穿越时被拒绝。"""
        template = MagicMock()
        template.body = "cat ${path}"
        template.params_schema = [{"name": "path", "type": "path", "required": True}]

        with pytest.raises(ValueError, match="不允许包含"):
            validate_template_params(template, {"path": "../etc/passwd"})

    def test_runtime_context_can_satisfy_required_template_param(self):
        """必填参数可由运行时上下文提供，无关键被忽略。"""
        template = MagicMock()
        template.body = "echo ${target}"
        template.params_schema = [{"name": "target", "type": "string", "required": True}]

        validate_template_params(template, {}, runtime_context={"target": "node-a", "unrelated": "ignored"})
