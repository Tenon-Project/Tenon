"""仅为迁移工具保留的旧式模型字段声明。"""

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
