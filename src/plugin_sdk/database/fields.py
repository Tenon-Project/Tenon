"""插件自有表的声明式模型字段描述符。"""

from __future__ import annotations


class _FieldDescriptor:
    """字段描述符基类；在类创建期把字段登记到所属模型。"""

    _field_type = ""

    def __init__(self, **kwargs):
        """保存字段的关键字参数，等待类创建期命名。"""
        self.kwargs = dict(kwargs)
        self.name = None

    def contribute_to_class(self, cls, name):
        """把字段以给定名称登记到模型类的字段表。"""
        self.name = name
        if cls is not None:
            if "_field_descriptors" not in cls.__dict__:
                cls._field_descriptors = {}
            cls._field_descriptors[name] = self


class AutoField(_FieldDescriptor):
    """自增主键字段。"""

    _field_type = "auto"


class IntegerField(_FieldDescriptor):
    """整数类型字段。"""

    _field_type = "int"


class BigIntegerField(_FieldDescriptor):
    """大整数类型字段。"""

    _field_type = "bigint"


class FloatField(_FieldDescriptor):
    """浮点数类型字段。"""

    _field_type = "float"


class BooleanField(_FieldDescriptor):
    """布尔类型字段。"""

    _field_type = "bool"


class CharField(_FieldDescriptor):
    """定长字符串类型字段。"""

    _field_type = "str"

    def __init__(self, max_length=255, **kwargs):
        """记录最大长度并保存其余字段参数。"""
        super().__init__(**kwargs)
        self.kwargs["max_length"] = max_length


class DecimalField(_FieldDescriptor):
    """定点小数字段，声明总位数与小数位。"""

    _field_type = "decimal"

    def __init__(self, max_digits=18, decimal_places=6, **kwargs):
        """记录总位数与小数位并保存其余字段参数。"""
        super().__init__(**kwargs)
        self.kwargs["max_digits"] = max_digits
        self.kwargs["decimal_places"] = decimal_places


class TextField(_FieldDescriptor):
    """长文本类型字段。"""

    _field_type = "text"


class DateTimeField(_FieldDescriptor):
    """日期时间类型字段。"""

    _field_type = "datetime"


class DateField(_FieldDescriptor):
    """日期类型字段。"""

    _field_type = "date"


class JSONField(_FieldDescriptor):
    """JSON 结构化数据字段。"""

    _field_type = "json"


class UUIDField(_FieldDescriptor):
    """UUID 类型字段。"""

    _field_type = "uuid"


class ForeignKey(_FieldDescriptor):
    """外键字段，指向另一模型的主键。"""

    _field_type = "fk"

    def __init__(self, to, on_delete=None, related_name=None, **kwargs):
        """记录目标模型、删除策略与反向关联名。"""
        super().__init__(**kwargs)
        self.kwargs["to"] = to
        if on_delete:
            self.kwargs["on_delete"] = on_delete
        if related_name:
            self.kwargs["related_name"] = related_name
