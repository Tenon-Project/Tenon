from copy import deepcopy

from rest_framework import serializers
from drf_spectacular.extensions import OpenApiSerializerFieldExtension
from drf_spectacular.utils import extend_schema_field
from src.util.pageUtils import DEFAULT_MAX_PAGE_SIZE


class RejectUnknownFieldsMixin:
    """在字段转换前拒绝未声明键的序列化器混入类。"""

    def to_internal_value(self, data):
        """校验输入字典不包含未在序列化器中声明的字段。

        Args:
            data: 待反序列化的原始请求载荷。

        Returns:
            父类转换后的内部数据字典。

        Raises:
            serializers.ValidationError: 存在未知字段时抛出。
        """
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
    """构建动态键映射字段的 OpenAPI Schema 定义。

    Args:
        value_schema: 每个值对应的 OpenAPI Schema 字典。
        example_key: Schema 示例属性中展示的键名。

    Returns:
        OpenAPI 对象 Schema 字典。
    """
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
    """设置项和插件元数据中允许的 JSON 标量、数组或一层对象字段。"""

    def to_internal_value(self, data):
        """原样返回输入的 JSON 标量或浅层结构值。

        Args:
            data: 待反序列化的原始值。

        Returns:
            原始输入值 ``data``。
        """
        return data

    def to_representation(self, value):
        """原样序列化输出的 JSON 标量或浅层结构值。

        Args:
            value: 内部值对象。

        Returns:
            原样返回的 ``value``。
        """
        return value


class StructuredMapField(serializers.Field):
    """动态键对象字段，在 Schema 中明确描述每个键对应的值结构。"""

    def __init__(self, *args, value_schema=None, example_key="key", **kwargs):
        """初始化动态键映射字段及其值 Schema。

        Args:
            *args: 透传给 ``serializers.Field`` 的位置参数。
            value_schema: 映射值对应的 OpenAPI Schema 定义。
            example_key: Schema 示例键名。
            **kwargs: 透传给 ``serializers.Field`` 的关键字参数。
        """
        self.value_schema = deepcopy(value_schema or {})
        self.example_key = example_key
        super().__init__(*args, **kwargs)

    def to_internal_value(self, data):
        """校验输入为字典并返回其浅拷贝。

        Args:
            data: 原始输入值。

        Returns:
            浅拷贝后的字典；为 ``None`` 或空串时返回 ``{}``。

        Raises:
            serializers.ValidationError: 输入不是字典对象时抛出。
        """
        if data in (None, ""):
            return {}
        if not isinstance(data, dict):
            raise serializers.ValidationError("请求数据必须是对象")
        return dict(data)

    def to_representation(self, value):
        """返回字段的序列化表示。

        Args:
            value: 内部值对象。

        Returns:
            原样返回的值对象。
        """
        return value if isinstance(value, dict) else value


class StructuredMapFieldSchema(OpenApiSerializerFieldExtension):
    """为 ``StructuredMapField`` 提供 OpenAPI Schema 扩展。"""
    target_class = "src.util.drf_serializers.StructuredMapField"

    def map_serializer_field(self, auto_schema, direction):
        """将 ``StructuredMapField`` 映射为对应的 OpenAPI Schema。

        Args:
            auto_schema: ``drf-spectacular`` 自动 Schema 生成器。
            direction: 序列化方向（请求或响应）。

        Returns:
            OpenAPI 对象 Schema 字典。
        """
        return structured_map_schema(self.target.value_schema, example_key=self.target.example_key)


class StructuredDictField(serializers.DictField):
    """携带显式值 Schema 元数据的 DRF ``DictField`` 子类。"""
    def __init__(self, *args, value_schema=None, example_key="key", **kwargs):
        """初始化结构化字典字段及其值 Schema。

        Args:
            *args: 透传给 ``serializers.DictField`` 的位置参数。
            value_schema: 字典值对应的 OpenAPI Schema 定义。
            example_key: Schema 示例键名。
            **kwargs: 透传给 ``serializers.DictField`` 的关键字参数。
        """
        self.value_schema = deepcopy(value_schema or {})
        self.example_key = example_key
        super().__init__(*args, **kwargs)


class StructuredDictFieldSchema(OpenApiSerializerFieldExtension):
    """为 ``StructuredDictField`` 提供 OpenAPI Schema 扩展。"""
    target_class = "src.util.drf_serializers.StructuredDictField"

    def map_serializer_field(self, auto_schema, direction):
        """将 ``StructuredDictField`` 映射为对应的 OpenAPI Schema。

        Args:
            auto_schema: ``drf-spectacular`` 自动 Schema 生成器。
            direction: 序列化方向（请求或响应）。

        Returns:
            OpenAPI 对象 Schema 字典。
        """
        return structured_map_schema(self.target.value_schema, example_key=self.target.example_key)


def structured_map_field(value_schema, *, example_key="key", **kwargs):
    """便捷构建 ``StructuredMapField`` 实例。

    Args:
        value_schema: 映射值的 OpenAPI Schema 定义。
        example_key: Schema 示例键名。
        **kwargs: 透传给 ``StructuredMapField`` 的其他选项。

    Returns:
        新建的 ``StructuredMapField`` 实例。
    """
    return StructuredMapField(value_schema=value_schema, example_key=example_key, **kwargs)


def structured_dict_field(child, value_schema, *, example_key="key", **kwargs):
    """便捷构建 ``StructuredDictField`` 实例。

    Args:
        child: DRF 子字段校验器实例。
        value_schema: 字典值的 OpenAPI Schema 定义。
        example_key: Schema 示例键名。
        **kwargs: 透传给 ``StructuredDictField`` 的其他选项。

    Returns:
        新建的 ``StructuredDictField`` 实例。
    """
    return StructuredDictField(
        child=child,
        value_schema=value_schema,
        example_key=example_key,
        **kwargs,
    )


class AnyObjectSerializer(serializers.Serializer):
    """兼容历史自由 JSON 对象输入，后续各接口逐步收窄字段。"""

    def to_internal_value(self, data):
        """校验输入为字典并返回其浅拷贝。

        Args:
            data: 原始输入载荷。

        Returns:
            浅拷贝字典；为空时返回 ``{}``。

        Raises:
            serializers.ValidationError: 输入不是字典对象时抛出。
        """
        if data in (None, ""):
            return {}
        if not isinstance(data, dict):
            raise serializers.ValidationError("请求数据必须是对象")
        return dict(data)


class EmptySerializer(serializers.Serializer):
    """无字段的空序列化器占位类。"""
    pass


class PaginationQuerySerializer(serializers.Serializer):
    """通用分页与关键词搜索查询参数序列化器。"""
    page = serializers.IntegerField(required=False, default=1, min_value=1, help_text="页码")
    pageSize = serializers.IntegerField(required=False, default=20, min_value=1, max_value=DEFAULT_MAX_PAGE_SIZE, help_text="每页数量")
    search = serializers.CharField(required=False, allow_blank=True, default="", help_text="搜索关键词")


class IdCodeSerializer(serializers.Serializer):
    """同时支持资源 ID、UUID 与可选验证码的通用请求序列化器。"""
    id = serializers.IntegerField(required=False, help_text="资源 ID")
    uuid = serializers.CharField(required=False, allow_blank=True, help_text="资源 UUID")
    code = serializers.CharField(required=False, allow_blank=True, help_text="操作验证码")


class CodeSerializer(serializers.Serializer):
    """仅接收操作验证码字段的序列化器。"""
    code = serializers.CharField(required=True, allow_blank=False, help_text="操作验证码")


class UuidQuerySerializer(serializers.Serializer):
    """仅接收必填资源 UUID 查询参数的序列化器。"""
    uuid = serializers.CharField(required=True, allow_blank=False, help_text="资源 UUID")


class FlexibleObjectSerializer(serializers.Serializer):
    """用于插件透传、动态配置这类字段由运行时决定的标准 DRF 对象输入。"""

    def to_internal_value(self, data):
        """校验输入为字典并返回其浅拷贝。

        Args:
            data: 原始输入载荷。

        Returns:
            浅拷贝字典；为空时返回 ``{}``。

        Raises:
            serializers.ValidationError: 输入不是字典对象时抛出。
        """
        if data in (None, ""):
            return {}
        if not isinstance(data, dict):
            raise serializers.ValidationError("请求数据必须是对象")
        return dict(data)


def serializer_data(request, serializer_class, *, source="data", partial=False):
    """使用指定序列化器校验请求体或查询参数并写回 ``request.validated_data``。

    Args:
        request: 入站 DRF 请求对象。
        serializer_class: 待实例化的序列化器类。
        source: 数据来源（``"data"`` 读取请求体，``"query"`` 读取查询参数）。
        partial: 是否允许部分字段更新校验。

    Returns:
        校验通过的 ``serializer.validated_data`` 字典。

    Raises:
        serializers.ValidationError: 输入未通过序列化器校验时抛出。
    """
    payload = request.query_params if source == "query" else request.data
    serializer = serializer_class(data=payload, partial=partial, context={"request": request})
    serializer.is_valid(raise_exception=True)
    request.validated_data = serializer.validated_data
    return serializer.validated_data
