from collections.abc import Mapping

from rest_framework import serializers


class RejectUnknownFieldsMixin:
    """Reject undeclared query/body fields before service code sees them."""

    unknown_fields_label = "未知查询参数"

    def to_internal_value(self, data):
        unknown_fields = set(data.keys()) - set(self.fields) if isinstance(data, Mapping) else set()
        if unknown_fields:
            raise serializers.ValidationError(
                {
                    field: f"{self.unknown_fields_label}: {field}"
                    for field in sorted(unknown_fields)
                }
            )
        return super().to_internal_value(data)
