import pytest
from unittest.mock import MagicMock

from src.apps.group.playbook.services.template_service import (
    validate_params_schema,
    validate_template_params,
)


class TestTemplateParamSchema:
    def test_rejects_unknown_schema_field(self):
        with pytest.raises(ValueError, match="未知字段"):
            validate_params_schema([{"name": "path", "type": "path", "unsafe": True}])

    def test_rejects_duplicate_param_names(self):
        with pytest.raises(ValueError, match="重复"):
            validate_params_schema([
                {"name": "target", "type": "string"},
                {"name": "target", "type": "int"},
            ])

    def test_rejects_choice_without_choices(self):
        with pytest.raises(ValueError, match="choices"):
            validate_params_schema([{"name": "mode", "type": "choice"}])

    def test_runtime_rejects_unknown_override_param(self):
        template = MagicMock()
        template.body = "echo ${target}"
        template.params_schema = [{"name": "target", "type": "string"}]

        with pytest.raises(ValueError, match="未知参数"):
            validate_template_params(template, {"target": "node-a", "extra": "nope"})

    def test_runtime_rejects_path_traversal_param(self):
        template = MagicMock()
        template.body = "cat ${path}"
        template.params_schema = [{"name": "path", "type": "path", "required": True}]

        with pytest.raises(ValueError, match="不允许包含"):
            validate_template_params(template, {"path": "../etc/passwd"})

    def test_runtime_context_can_satisfy_required_template_param(self):
        template = MagicMock()
        template.body = "echo ${target}"
        template.params_schema = [{"name": "target", "type": "string", "required": True}]

        validate_template_params(template, {}, runtime_context={"target": "node-a", "unrelated": "ignored"})
