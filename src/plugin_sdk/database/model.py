"""Declarative model base for plugin-owned tables."""

from __future__ import annotations

from src.plugin_sdk.database.fields import _FieldDescriptor


class ModelMeta(type):
    def __new__(mcs, name, bases, namespace):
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
    _field_descriptors = {}

    class Meta:
        pass
