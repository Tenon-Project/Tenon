"""插件 SDK 可选成员读取的单元测试。"""
from types import SimpleNamespace
import pytest

from src.plugin_sdk.optional_member import has_optional_member, read_optional_member


@pytest.mark.parametrize("value", [None, False, 0, "", []])
def test_present_falsy_member_does_not_default(value):
    """存在但为假的成员不回退默认值。"""
    dto = SimpleNamespace(state=value)
    assert read_optional_member(dto, lambda member: member.state, "fallback") is value
    assert has_optional_member(dto, lambda member: member.state)


def test_absent_member_defaults_and_presence_is_false():
    """缺失成员回退默认值且存在性为假。"""
    dto = SimpleNamespace()
    assert read_optional_member(dto, lambda member: member.state, "fallback") == "fallback"
    assert not has_optional_member(dto, lambda member: member.state)


def test_public_property_read_once_and_other_errors_propagate():
    """公共属性只读一次，其他异常向上传播。"""
    calls = []
    class DTO:
        """属性始终抛出运行时异常的测试 DTO。"""

        @property
        def state(self):
            """记录读取次数并抛出运行时异常。"""
            calls.append(1)
            raise RuntimeError("broken field")
    with pytest.raises(RuntimeError, match="broken field"):
        read_optional_member(DTO(), lambda member: member.state, None)
    assert calls == [1]
    with pytest.raises(TypeError):
        read_optional_member(DTO(), "state", None)


def test_property_attribute_error_preserves_legacy_default_semantics():
    """属性抛 AttributeError 时保留旧默认值语义。"""
    class DTO:
        """属性抛 AttributeError 的测试 DTO，模拟缺失的可选字段。"""

        @property
        def state(self):
            """抛出 AttributeError 模拟可选字段不存在。"""
            raise AttributeError("absent optional field")
    assert read_optional_member(DTO(), lambda member: member.state, "fallback") == "fallback"
    assert not has_optional_member(DTO(), lambda member: member.state)
