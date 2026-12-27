from django.db.backends.mysql.schema import DatabaseSchemaEditor as MySQLDatabaseSchemaEditor


class DatabaseSchemaEditor(MySQLDatabaseSchemaEditor):
    """禁用内联外键定义的 OceanBase 兼容 Schema 编辑器。"""
    sql_create_column_inline_fk = None
