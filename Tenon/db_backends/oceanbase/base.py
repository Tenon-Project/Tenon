import pymysql

pymysql.install_as_MySQLdb()

from django.db.backends.mysql.base import DatabaseWrapper as MySQLDatabaseWrapper

from .features import DatabaseFeatures
from .schema import DatabaseSchemaEditor


class DatabaseWrapper(MySQLDatabaseWrapper):
    """面向 OceanBase MySQL 兼容模式配置的 Django 数据库包装器。"""
    SchemaEditorClass = DatabaseSchemaEditor
    features_class = DatabaseFeatures
