"""插件 serializer 共享工具：未知字段拒绝等输入约束。"""
from collections.abc import Mapping

from rest_framework import serializers


class RejectUnknownFieldsMixin:
    """在服务代码看到请求前拒绝未声明的查询/请求体字段。"""

    unknown_fields_label = "未知查询参数"

    def to_internal_value(self, data):
        """先比对字段名集合，出现未知字段即抛校验错误。

        Args:
            data: 待校验的原始输入（应为 Mapping）。

        Returns:
            父类 ``to_internal_value`` 的转换结果。

        Raises:
            serializers.ValidationError: 输入包含未声明字段。
        """
        unknown_fields = set(data.keys()) - set(self.fields) if isinstance(data, Mapping) else set()
        if unknown_fields:
            raise serializers.ValidationError(
                {
                    field: f"{self.unknown_fields_label}: {field}"
                    for field in sorted(unknown_fields)
                }
            )
        return super().to_internal_value(data)
