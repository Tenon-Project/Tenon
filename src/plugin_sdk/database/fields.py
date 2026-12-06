"""Declarative model field descriptors for plugin-owned tables."""

from __future__ import annotations


class _FieldDescriptor:
    _field_type = ""

    def __init__(self, **kwargs):
        self.kwargs = dict(kwargs)
        self.name = None

    def contribute_to_class(self, cls, name):
        self.name = name
        if cls is not None:
            if "_field_descriptors" not in cls.__dict__:
                cls._field_descriptors = {}
            cls._field_descriptors[name] = self


class AutoField(_FieldDescriptor):
    _field_type = "auto"


class IntegerField(_FieldDescriptor):
    _field_type = "int"


class BigIntegerField(_FieldDescriptor):
    _field_type = "bigint"


class FloatField(_FieldDescriptor):
    _field_type = "float"


class BooleanField(_FieldDescriptor):
    _field_type = "bool"


class CharField(_FieldDescriptor):
    _field_type = "str"

    def __init__(self, max_length=255, **kwargs):
        super().__init__(**kwargs)
        self.kwargs["max_length"] = max_length


class DecimalField(_FieldDescriptor):
    _field_type = "decimal"

    def __init__(self, max_digits=18, decimal_places=6, **kwargs):
        super().__init__(**kwargs)
        self.kwargs["max_digits"] = max_digits
        self.kwargs["decimal_places"] = decimal_places


class TextField(_FieldDescriptor):
    _field_type = "text"


class DateTimeField(_FieldDescriptor):
    _field_type = "datetime"


class DateField(_FieldDescriptor):
    _field_type = "date"


class JSONField(_FieldDescriptor):
    _field_type = "json"


class UUIDField(_FieldDescriptor):
    _field_type = "uuid"


class ForeignKey(_FieldDescriptor):
    _field_type = "fk"

    def __init__(self, to, on_delete=None, related_name=None, **kwargs):
        super().__init__(**kwargs)
        self.kwargs["to"] = to
        if on_delete:
            self.kwargs["on_delete"] = on_delete
        if related_name:
            self.kwargs["related_name"] = related_name
