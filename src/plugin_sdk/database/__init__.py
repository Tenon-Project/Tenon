"""Legacy model field declarations retained only for migration tooling."""

from src.plugin_sdk.database.fields import (
    AutoField,
    BigIntegerField,
    BooleanField,
    CharField,
    DateField,
    DateTimeField,
    DecimalField,
    FloatField,
    ForeignKey,
    IntegerField,
    JSONField,
    TextField,
    UUIDField,
)
from src.plugin_sdk.database.model import Model

__all__ = [
    "AutoField",
    "BigIntegerField",
    "BooleanField",
    "CharField",
    "DateField",
    "DateTimeField",
    "DecimalField",
    "FloatField",
    "ForeignKey",
    "IntegerField",
    "JSONField",
    "Model",
    "TextField",
    "UUIDField",
]
