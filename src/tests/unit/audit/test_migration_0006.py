"""审计 0006 迁移的历史数据回填测试。"""
from importlib import import_module

from django.db import connection
from django.db.migrations.executor import MigrationExecutor
from django.test import TransactionTestCase


class AuditMigration0006Tests(TransactionTestCase):
    """审计应用 0006 迁移的回填与非空约束变更测试。"""

    def test_legacy_null_user_rows_are_backfilled_before_non_null_alter(self):
        """旧的空用户行必须在非空约束变更前完成回填。"""
        executor = MigrationExecutor(connection)
        latest_leaf_nodes = executor.loader.graph.leaf_nodes()
        target_0005 = [('audit', '0005_alter_access_log_user_alter_audit_user_and_more')]

        try:
            executor.migrate(target_0005)
            historical_apps = executor.loader.project_state(target_0005).apps
            User = historical_apps.get_model('user_manager', 'User')
            AccessLog = historical_apps.get_model('audit', 'Access_Log')
            Audit = historical_apps.get_model('audit', 'Audit')
            backfill_legacy_log_users = import_module(
                'src.apps.audit.migrations.0006_alter_access_log_user_alter_audit_user_and_more'
            ).backfill_legacy_log_users

            fallback_user = User.objects.order_by('id').first()
            if fallback_user is None:
                fallback_user = User.objects.create(
                    userName='migration-audit-user',
                    realName='migration-audit-user',
                    email='migration-audit-user@test.com',
                    password='password',
                    passwordSalt='migration-audit-salt',
                    disable=False,
                    isNewUser=False,
                )

            AccessLog.objects.create(user=None, module='旧访问日志', content='空用户')
            Audit.objects.create(user=None, action='旧审计', module='旧模块', content='空用户')

            backfill_legacy_log_users(historical_apps, None)

            self.assertEqual(AccessLog.objects.get(module='旧访问日志').user_id, fallback_user.id)
            self.assertEqual(Audit.objects.get(module='旧模块').user_id, fallback_user.id)
            self.assertEqual(AccessLog.objects.filter(user__isnull=True).count(), 0)
            self.assertEqual(Audit.objects.filter(user__isnull=True).count(), 0)
        finally:
            # 必须用「新建的」executor 恢复：上面那个 executor 的 loader 状态
            # 还停在 0005；直接复用它执行 latest 迁移不会真正把表结构升回最新，
            # 结果把 19 列的旧 schema 留给同进程后续所有测试（表现为
            # `table audit has no column named module_id`）。
            MigrationExecutor(connection).migrate(latest_leaf_nodes)
