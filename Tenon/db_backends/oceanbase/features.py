from django.db.backends.mysql.features import DatabaseFeatures as MySQLDatabaseFeatures
from django.utils.functional import cached_property


class DatabaseFeatures(MySQLDatabaseFeatures):
    """针对 OceanBase MySQL 兼容模式定制的数据库特性标志。"""
    @cached_property
    def minimum_database_version(self):
        """返回 OceanBase 兼容所需的最低 MySQL 协议版本。

        Returns:
            版本号三元组 ``(5, 7, 25)``。
        """
        return (5, 7, 25)

    @cached_property
    def supports_transactions(self):
        """标识 OceanBase 支持数据库事务。

        Returns:
            ``True``。
        """
        return True

    @cached_property
    def supports_column_check_constraints(self):
        """标识禁用内联列级 CHECK 约束。

        Returns:
            ``False``。
        """
        return False

    @cached_property
    def supports_expression_indexes(self):
        """标识为兼容性禁用表达式索引。

        Returns:
            ``False``。
        """
        return False

    @cached_property
    def has_select_for_update_skip_locked(self):
        """标识不支持 ``SELECT ... FOR UPDATE SKIP LOCKED``。

        Returns:
            ``False``。
        """
        return False

    @cached_property
    def has_select_for_update_of(self):
        """标识不支持 ``SELECT ... FOR UPDATE OF``。

        Returns:
            ``False``。
        """
        return False
