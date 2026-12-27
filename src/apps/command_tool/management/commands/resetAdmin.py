from django.core.management import BaseCommand
from src.apps.auth.models import UserSessionRevocationEvent
from src.apps.auth.services.session_revocation_events import record_user_sessions_revoked
from src.apps.user_manager.models import User
from src.apps.user_manager.util.userUtils import write_user_new_password_to_database
from src.apps.permission_manager.services import PermissionSeedService
from src.util.logger import Log
from src.util.passwordUtils import generate_transcription_safe_password


class Command(BaseCommand):
    """重置内置 ``admin`` 账户密码并吊销其现有登录会话。"""

    help = 'Reset admin user'

    def add_arguments(self, parser):
        """注册可选密码与随机密码长度参数。

        默认密码是随机生成的，自动化与运维脚本需要可预期密码时用 ``--password``
        显式指定，避免从 stdout 里抓取随机串。

        Args:
            parser: Django 管理命令参数解析器。
        """
        parser.add_argument(
            '--password',
            dest='password',
            default='',
            help='显式指定新密码；留空则生成随机密码。',
        )
        parser.add_argument(
            '--length',
            dest='length',
            type=int,
            default=16,
            help='随机密码长度（默认 16，最小 8）。',
        )

    def handle(self, *args, **options):
        """创建或重置 ``admin`` 用户、吊销会话并广播身份事件。

        Args:
            *args: 未使用的位置参数。
            **options: 包含可选 ``password`` 与 ``length`` 的已解析选项。
        """
        explicit_password = str(options.get('password') or '').strip()
        if explicit_password:
            defaultPassword = explicit_password
        else:
            # 避开反斜杠、引号与易混淆字符：默认密码常被人工转述或粘进 shell。
            defaultPassword = generate_transcription_safe_password(
                int(options.get('length') or 16),
            )

        seed_service = PermissionSeedService()
        seed_service.sync_tables(apply_default_groups=False)
        user, _ = User.objects.update_or_create(
            userName="admin",
            defaults={
                "userName": "admin",
                "realName": "admin",
                "email": "admin@localhost.com",
                "disable": False,
                "isNewUser": False,
            },
        )
        # 密码统一走公共写入助手（P1-16）：提交后自动吊销 admin 全部登录会话。
        write_user_new_password_to_database(user, defaultPassword)
        seed_service.assign_user_group(user, 'super_admin')
        seed_service.invalidate_all_permission_cache()
        # 广播 password_reset 身份事件，便于订阅插件清理派生授权状态。
        record_user_sessions_revoked(
            user_id=user.id,
            reason=UserSessionRevocationEvent.REASON_PASSWORD_RESET,
        )

        Log.info('Admin user reset successfully')
        self.stdout.write(self.style.SUCCESS('Admin user reset successfully'))
        # 显式指定时不回显明文，避免密码进入 CI 日志；随机生成时仍需打印一次。
        if not explicit_password:
            self.stdout.write(f'Password: {defaultPassword}')
