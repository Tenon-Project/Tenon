from copy import deepcopy

from rest_framework import serializers
from drf_spectacular.extensions import OpenApiSerializerFieldExtension
from drf_spectacular.utils import extend_schema_field
from src.util.pageUtils import DEFAULT_MAX_PAGE_SIZE


class RejectUnknownFieldsMixin:
    """在字段转换前拒绝未声明键。"""

    def to_internal_value(self, data):
        if hasattr(data, "keys"):
            unknown_fields = sorted(set(data.keys()) - set(self.fields.keys()))
            if unknown_fields:
                raise serializers.ValidationError({field: "未知字段" for field in unknown_fields})
        return super().to_internal_value(data)


JSON_SCALAR_SCHEMA = {
    "oneOf": [
        {"type": "string"},
        {"type": "integer"},
        {"type": "number"},
        {"type": "boolean"},
    ]
}


def structured_map_schema(value_schema, *, example_key="key"):
    return {
        "type": "object",
        "properties": {example_key: deepcopy(value_schema)},
        "additionalProperties": deepcopy(value_schema),
    }


JSON_PRIMITIVE_SCHEMA = {
    "oneOf": [
        {"type": "string"},
        {"type": "integer"},
        {"type": "number"},
        {"type": "boolean"},
        {
            "type": "array",
            "items": deepcopy(JSON_SCALAR_SCHEMA),
        },
        structured_map_schema(JSON_SCALAR_SCHEMA),
    ]
}


@extend_schema_field(JSON_PRIMITIVE_SCHEMA)
class JSONPrimitiveField(serializers.Field):
    """设置项和插件元数据中允许的 JSON 标量、数组或一层对象。"""

    def to_internal_value(self, data):
        return data

    def to_representation(self, value):
        return value


class StructuredMapField(serializers.Field):
    """动态键对象，schema 中明确描述每个键对应的值结构。"""

    def __init__(self, *args, value_schema=None, example_key="key", **kwargs):
        self.value_schema = deepcopy(value_schema or {})
        self.example_key = example_key
        super().__init__(*args, **kwargs)

    def to_internal_value(self, data):
        if data in (None, ""):
            return {}
        if not isinstance(data, dict):
            raise serializers.ValidationError("请求数据必须是对象")
        return dict(data)

    def to_representation(self, value):
        return value if isinstance(value, dict) else value


class StructuredMapFieldSchema(OpenApiSerializerFieldExtension):
    target_class = "src.util.drf_serializers.StructuredMapField"

    def map_serializer_field(self, auto_schema, direction):
        return structured_map_schema(self.target.value_schema, example_key=self.target.example_key)


class StructuredDictField(serializers.DictField):
    def __init__(self, *args, value_schema=None, example_key="key", **kwargs):
        self.value_schema = deepcopy(value_schema or {})
        self.example_key = example_key
        super().__init__(*args, **kwargs)


class StructuredDictFieldSchema(OpenApiSerializerFieldExtension):
    target_class = "src.util.drf_serializers.StructuredDictField"

    def map_serializer_field(self, auto_schema, direction):
        return structured_map_schema(self.target.value_schema, example_key=self.target.example_key)


def structured_map_field(value_schema, *, example_key="key", **kwargs):
    return StructuredMapField(value_schema=value_schema, example_key=example_key, **kwargs)


def structured_dict_field(child, value_schema, *, example_key="key", **kwargs):
    return StructuredDictField(
        child=child,
        value_schema=value_schema,
        example_key=example_key,
        **kwargs,
    )


class AnyObjectSerializer(serializers.Serializer):
    """兼容历史自由 JSON 对象输入，后续各接口逐步收窄字段。"""

    def to_internal_value(self, data):
        if data in (None, ""):
            return {}
        if not isinstance(data, dict):
            raise serializers.ValidationError("请求数据必须是对象")
        return dict(data)


class EmptySerializer(serializers.Serializer):
    pass


class PaginationQuerySerializer(serializers.Serializer):
    page = serializers.IntegerField(required=False, default=1, min_value=1, help_text="页码")
    pageSize = serializers.IntegerField(required=False, default=20, min_value=1, max_value=DEFAULT_MAX_PAGE_SIZE, help_text="每页数量")
    search = serializers.CharField(required=False, allow_blank=True, default="", help_text="搜索关键词")


class IdCodeSerializer(serializers.Serializer):
    id = serializers.IntegerField(required=False, help_text="资源 ID")
    uuid = serializers.CharField(required=False, allow_blank=True, help_text="资源 UUID")
    code = serializers.CharField(required=False, allow_blank=True, help_text="操作验证码")


class CodeSerializer(serializers.Serializer):
    code = serializers.CharField(required=True, allow_blank=False, help_text="操作验证码")


class UuidQuerySerializer(serializers.Serializer):
    uuid = serializers.CharField(required=True, allow_blank=False, help_text="资源 UUID")


class FlexibleObjectSerializer(serializers.Serializer):
    """用于插件透传、动态配置这类字段由运行时决定的标准 DRF 对象输入。"""

    def to_internal_value(self, data):
        if data in (None, ""):
            return {}
        if not isinstance(data, dict):
            raise serializers.ValidationError("请求数据必须是对象")
        return dict(data)


def serializer_data(request, serializer_class, *, source="data", partial=False):
    payload = request.query_params if source == "query" else request.data
    serializer = serializer_class(data=payload, partial=partial, context={"request": request})
    serializer.is_valid(raise_exception=True)
    request.validated_data = serializer.validated_data
    return serializer.validated_data
