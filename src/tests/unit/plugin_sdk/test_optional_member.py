from types import SimpleNamespace
import pytest

from src.plugin_sdk.optional_member import has_optional_member, read_optional_member


@pytest.mark.parametrize("value", [None, False, 0, "", []])
def test_present_falsy_member_does_not_default(value):
    dto = SimpleNamespace(state=value)
    assert read_optional_member(dto, lambda member: member.state, "fallback") is value
    assert has_optional_member(dto, lambda member: member.state)


def test_absent_member_defaults_and_presence_is_false():
    dto = SimpleNamespace()
    assert read_optional_member(dto, lambda member: member.state, "fallback") == "fallback"
    assert not has_optional_member(dto, lambda member: member.state)


def test_public_property_read_once_and_other_errors_propagate():
    calls = []
    class DTO:
        @property
        def state(self):
            calls.append(1)
            raise RuntimeError("broken field")
    with pytest.raises(RuntimeError, match="broken field"):
        read_optional_member(DTO(), lambda member: member.state, None)
    assert calls == [1]
    with pytest.raises(TypeError):
        read_optional_member(DTO(), "state", None)


def test_property_attribute_error_preserves_legacy_default_semantics():
    class DTO:
        @property
        def state(self):
            raise AttributeError("absent optional field")
    assert read_optional_member(DTO(), lambda member: member.state, "fallback") == "fallback"
    assert not has_optional_member(DTO(), lambda member: member.state)
