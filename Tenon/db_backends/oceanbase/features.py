from django.db.backends.mysql.features import DatabaseFeatures as MySQLDatabaseFeatures
from django.utils.functional import cached_property


class DatabaseFeatures(MySQLDatabaseFeatures):
    @cached_property
    def minimum_database_version(self):
        return (5, 7, 25)

    @cached_property
    def supports_transactions(self):
        return True

    @cached_property
    def supports_column_check_constraints(self):
        return False

    @cached_property
    def supports_expression_indexes(self):
        return False

    @cached_property
    def has_select_for_update_skip_locked(self):
        return False

    @cached_property
    def has_select_for_update_of(self):
        return False
