"""插件自有表的声明式模型基类。"""

from __future__ import annotations

from src.plugin_sdk.database.fields import _FieldDescriptor


class ModelMeta(type):
    """收集类命名空间中的字段描述符并合并基类字段的元类。"""

    def __new__(mcs, name, bases, namespace):
        """收集本类与基类的字段描述符，合并后写入 ``_field_descriptors``。"""
        field_descriptors = {}
        for key, value in list(namespace.items()):
            if isinstance(value, _FieldDescriptor):
                value.contribute_to_class(None, key)
                field_descriptors[key] = value
        for base in bases:
            for key, value in base._field_descriptors.items():
                field_descriptors.setdefault(key, value)
        namespace["_field_descriptors"] = field_descriptors
        return super().__new__(mcs, name, bases, namespace)


class Model(metaclass=ModelMeta):
    """插件自有表的声明式模型基类；字段通过类属性声明。"""

    _field_descriptors = {}

    class Meta:
        """模型元信息占位；当前无需声明额外选项。"""

        pass
