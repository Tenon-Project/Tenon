from src.plugin_sdk.validation import (
    MAX_CALL_ARGS,
    MAX_KWARGS_SERIALIZED_BYTES,
    ValidationFailed,
    ValidationIssue,
    reject_unknown_fields,
    require_fields,
    require_mapping,
    validate_enum,
    validate_int_range,
    validate_payload_size,
    validate_serializable,
    validate_string,
    validate_uuid,
)


def test_validation_helpers_cover_common_payload_checks():
    assert require_mapping({"name": "hello"}) == []
    assert require_mapping([], field="payload") == [
        ValidationIssue(code="NOT_OBJECT", message="payload 必须是对象", field="payload")
    ]
    assert require_fields({"name": "hello", "enabled": False}, {"name", "enabled"}) == []
    assert reject_unknown_fields({"name": "hello", "extra": True}, {"name"}) == [
        ValidationIssue(code="UNKNOWN_FIELD", message="不支持的字段: extra", field="extra")
    ]
    assert validate_enum("pending", {"pending", "done"}, "status") == []
    assert validate_enum("other", {"pending", "done"}, "status") == [
        ValidationIssue(code="INVALID_ENUM", message="status 不在允许范围内", field="status")
    ]
    assert validate_int_range("12", "count", 1, 20) == []
    assert validate_int_range("0", "count", 1, 20) == [
        ValidationIssue(code="OUT_OF_RANGE", message="count 超出范围", field="count")
    ]
    assert validate_string("hello", "title", 10) == []
    assert validate_uuid("550e8400-e29b-41d4-a716-446655440000") == []


def test_validation_failed_exposes_issues():
    issue = ValidationIssue(code="INVALID", message="不合法", field="name")
    error = ValidationFailed([issue])

    assert error.issues == [issue]
    assert "不合法" in str(error)


class TestValidateStringEdgeCases:
    """validate_string 边界条件。"""

    def test_control_chars_rejected(self):
        issues = validate_string("hello\x00world", "field", 100)
        assert any(i.code == "CONTROL_CHAR" for i in issues)

    def test_blank_rejected_when_not_allowed(self):
        issues = validate_string("  ", "field", 100, allow_blank=False)
        assert any(i.code == "BLANK_STRING" for i in issues)

    def test_blank_allowed(self):
        assert validate_string("  ", "field", 100, allow_blank=True) == []

    def test_too_long_rejected(self):
        issues = validate_string("a" * 11, "field", 10)
        assert any(i.code == "STRING_TOO_LONG" for i in issues)

    def test_non_string_rejected(self):
        issues = validate_string(123, "field", 10)
        assert any(i.code == "INVALID_STRING" for i in issues)


class TestValidateIntRangeEdgeCases:
    """validate_int_range 边界条件。"""

    def test_bool_rejected(self):
        """bool 是 int 子类但不应被接受。"""
        issues = validate_int_range(True, "field", 0, 10)
        assert any(i.code == "INVALID_INTEGER" for i in issues)

    def test_float_string_rejected(self):
        issues = validate_int_range("3.5", "field", 0, 10)
        assert any(i.code == "INVALID_INTEGER" for i in issues)

    def test_none_rejected(self):
        issues = validate_int_range(None, "field", 0, 10)
        assert any(i.code == "INVALID_INTEGER" for i in issues)


class TestRequireFieldsEdgeCases:
    """require_fields 边界条件。"""

    def test_none_value_treated_as_missing(self):
        issues = require_fields({"name": None}, {"name"})
        assert any(i.code == "MISSING_FIELD" for i in issues)

    def test_empty_string_treated_as_missing(self):
        issues = require_fields({"name": ""}, {"name"})
        assert any(i.code == "MISSING_FIELD" for i in issues)

    def test_zero_value_not_missing(self):
        """0 和 False 不是缺失。"""
        assert require_fields({"count": 0}, {"count"}) == []
        assert require_fields({"active": False}, {"active"}) == []


class TestRejectUnknownFieldsEdgeCases:
    """reject_unknown_fields 边界条件。"""

    def test_empty_allowed_rejects_all(self):
        issues = reject_unknown_fields({"a": 1, "b": 2}, set())
        assert len(issues) == 2

    def test_empty_data_no_issues(self):
        assert reject_unknown_fields({}, {"name"}) == []


class TestValidateUuidEdgeCases:
    """validate_uuid 边界条件。"""

    def test_invalid_format(self):
        issues = validate_uuid("not-a-uuid")
        assert any(i.code == "INVALID_UUID" for i in issues)

    def test_none_rejected(self):
        issues = validate_uuid(None)
        assert any(i.code == "INVALID_UUID" for i in issues)

    def test_integer_rejected(self):
        issues = validate_uuid(12345)
        assert any(i.code == "INVALID_UUID" for i in issues)


class TestValidatePayloadSize:
    """validate_payload_size 测试。"""

    def test_within_limits(self):
        assert validate_payload_size(("a", "b"), {"key": "value"}) == []

    def test_too_many_args(self):
        issues = validate_payload_size(tuple(range(MAX_CALL_ARGS + 1)), {})
        assert any(i.code == "TOO_MANY_ARGS" for i in issues)

    def test_within_args_limit(self):
        assert validate_payload_size(tuple(range(MAX_CALL_ARGS)), {}) == []

    def test_kwargs_too_large(self):
        big_value = "x" * (MAX_KWARGS_SERIALIZED_BYTES + 1)
        issues = validate_payload_size((), {"data": big_value})
        assert any(i.code == "KWARGS_TOO_LARGE" for i in issues)

    def test_kwargs_normal_size(self):
        assert validate_payload_size((), {"key": "short_value"}) == []

    def test_custom_limits(self):
        issues = validate_payload_size(("a", "b"), {}, max_args=1)
        assert any(i.code == "TOO_MANY_ARGS" for i in issues)

    def test_empty_args_kwargs(self):
        assert validate_payload_size((), {}) == []


class TestValidateSerializable:
    """validate_serializable 测试。"""

    def test_none_allowed(self):
        assert validate_serializable(None, "field") == []

    def test_string_allowed(self):
        assert validate_serializable("hello", "field") == []

    def test_int_allowed(self):
        assert validate_serializable(42, "field") == []

    def test_float_allowed(self):
        assert validate_serializable(3.14, "field") == []

    def test_bool_allowed(self):
        assert validate_serializable(True, "field") == []

    def test_list_allowed(self):
        assert validate_serializable([1, "a", None], "field") == []

    def test_dict_allowed(self):
        assert validate_serializable({"key": "value"}, "field") == []

    def test_nested_structures(self):
        assert validate_serializable({"a": [1, {"b": True}]}, "field") == []

    def test_callable_rejected(self):
        issues = validate_serializable(lambda: None, "field")
        assert any(i.code == "NOT_SERIALIZABLE" for i in issues)

    def test_file_object_rejected(self):
        import io
        issues = validate_serializable(io.StringIO(), "field")
        assert any(i.code == "NOT_SERIALIZABLE" for i in issues)

    def test_set_rejected(self):
        issues = validate_serializable({1, 2}, "field")
        assert any(i.code == "NOT_SERIALIZABLE" for i in issues)

    def test_non_string_key_in_dict_rejected(self):
        issues = validate_serializable({1: "value"}, "field")
        assert any(i.code == "NON_STRING_KEY" for i in issues)

    def test_nested_non_serializable_rejected(self):
        issues = validate_serializable({"key": [1, lambda: None]}, "field")
        assert any(i.code == "NOT_SERIALIZABLE" for i in issues)

    def test_tuple_treated_as_list(self):
        assert validate_serializable((1, 2, 3), "field") == []
