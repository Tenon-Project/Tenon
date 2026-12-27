from django.core.management import call_command
from django.db import transaction
import os

from src.apps.install.api.config_manager import InstallConfig
from src.apps.install.api.install_logging import get_install_logger
from src.apps.install.api.progress import record_install_step, reset_install_progress
from src.apps.permission_manager.services import PermissionSeedService
from src.apps.user_manager.models import User
from src.apps.setting.models import Settings
from src.apps.setting.entity.Config import Config

from src.apps.install.api.config_manager import CONFIG_FILE, write_config
from src.apps.install.api.install_state import (
    begin_installation_attempt,
    clear_installation_attempt,
    is_system_installed,
    mark_system_installed,
)
from src.apps.install.api.runtime_config import (
    apply_runtime_config,
    apply_runtime_services,
    build_config_to_save,
    capture_runtime_config,
    restore_runtime_config,
)
from src.apps.install.api.validators import validate_external_services
from src.util.passwordUtils import encrypt_password


def execute_installation(
    data: dict,
    *,
    runtime_connection_overrides: dict[str, dict] | None = None,
) -> tuple[bool, str]:
    """执行端到端的系统首次安装流程。

    Args:
        data: 已校验的安装载荷，包含 admin、basic、security、external 及基础设施配置。
        runtime_connection_overrides: 可选的固定 DB/Redis 连接字典；用于远端安装时的实际连接，
            持久化配置文件仍保留原始主机名。

    Returns:
        二元组 ``(是否成功, 消息)``。
    """
    if is_system_installed():
        mark_system_installed()
        return False, "系统已安装，不能重复安装"

    attempt_token = begin_installation_attempt()
    if not attempt_token:
        return False, "系统正在安装或已安装，不能重复提交"
    reset_install_progress()

    admin_data = data.get('admin')
    basic_data = data.get('basic')
    security_data = data.get('security') or {}
    external_data = data.get('external') or {}

    if not admin_data:
        record_install_step("validate", "failed", data={"reason": "missing_admin"})
        clear_installation_attempt(attempt_token)
        return False, "缺少管理员账户数据"
    if not basic_data:
        record_install_step("validate", "failed", data={"reason": "missing_basic"})
        clear_installation_attempt(attempt_token)
        return False, "缺少站点配置数据"

    logger = get_install_logger()
    runtime_snapshot = capture_runtime_config()
    config_file_existed = CONFIG_FILE.exists()
    config_file_content = CONFIG_FILE.read_text(encoding='utf-8') if config_file_existed else None
    if config_file_existed and config_file_content and config_file_content.strip():
        # 覆盖前永久留档：config.json 是全局共享文件（多库/多实例环境），
        # 无头安装/重装会整体覆盖它；成功路径不回滚，旧值必须有底档可查。
        backup_path = CONFIG_FILE.with_suffix('.json.bak')
        backup_path.write_text(config_file_content, encoding='utf-8')
        try:
            os.chmod(backup_path, 0o600)
        except OSError:
            pass
    installed = False

    try:
        record_install_step("runtime_config", "pending")
        config_to_save = InstallConfig.from_mapping(build_config_to_save(data))
        runtime_config = config_to_save.to_dict()
        # 安装来源为远端时，诊断阶段已解析并固定了 DB/Redis IP。持久化配置
        # 仍保留管理员输入的主机名；本次安装的所有实际连接都只使用固定地址。
        for section in ('database', 'redis'):
            override = (runtime_connection_overrides or {}).get(section)
            if not isinstance(override, dict):
                continue
            runtime_section = dict(runtime_config.get(section) or {})
            runtime_section.update(override)
            runtime_section.pop('url', None)
            runtime_config[section] = runtime_section
        write_config(config_to_save)
        record_install_step("runtime_config", "complete")

        record_install_step("migrate", "pending", data={"database_type": config_to_save.database.type})
        if config_to_save.database.type == 'sqlite' and not config_to_save.database.prefix:
            apply_runtime_services(runtime_config)
        else:
            apply_runtime_config(runtime_config)
            call_command('migrate', interactive=False, verbosity=0)
        record_install_step("migrate", "complete")

        with transaction.atomic():
            record_install_step("seed_settings", "pending")
            config = Config()
            config.base.website_name.set(basic_data.get('website_name', 'Tenon'))
            config.base.website_url.set(basic_data.get('website_url', ''))

            config.security.password_level.set(security_data.get('password_level', 2))
            config.security.force_otp_bind.set(security_data.get('force_otp_bind', False))
            config.security.login_error_count.set(security_data.get('login_error_count', 5))
            config.security.login_expiry.set(security_data.get('login_expiry', 1))
            config.security.auth_code_length.set(security_data.get('auth_code_length', 8))
            config.security.auth_code_timeout.set(security_data.get('auth_code_timeout', 5))
            config.security.auth_code_resend_interval.set(security_data.get('auth_code_resend_interval', 60))

            email_data = external_data.get('email') if isinstance(external_data.get('email'), dict) else external_data
            if email_data and email_data.get('email_host'):
                valid, msg = validate_external_services(email_data)
                if not valid:
                    return False, f"邮件配置校验失败：{msg}"
                config.message.email_host.set(email_data.get('email_host', ''))
                config.message.email_port.set(email_data.get('email_port', 8080))
                config.message.email_username.set(email_data.get('email_username', ''))
                config.message.email_password.set(email_data.get('email_password', ''))
                config.message.email_ssl.set(email_data.get('email_ssl', True))
                config.message.email_from_address.set(email_data.get('email_from_address', ''))
                config.message.email_from_name.set(email_data.get('email_from_name', ''))

            Settings.save_config(config)
            record_install_step("seed_settings", "complete")

            record_install_step("seed_admin", "pending", data={"username": admin_data['username']})
            hashed_password, salt = encrypt_password(admin_data['password'])
            admin_user, _ = User.objects.get_or_create(
                userName=admin_data['username'],
                defaults={
                    'realName': admin_data.get('real_name', admin_data['username']),
                    'email': admin_data['email'],
                    'password': hashed_password,
                    'passwordSalt': salt,
                    'isNewUser': False,
                },
            )
            seed_service = PermissionSeedService()
            seed_service.sync_tables(apply_default_groups=True)
            seed_service.assign_user_group(admin_user, 'super_admin')
            transaction.on_commit(seed_service.invalidate_all_permission_cache)
            preset = str(basic_data.get('guard_preset') or 'personal').strip()
            if preset not in {'personal', 'small_team', 'standard', 'strict'}:
                preset = 'personal'
            Settings.objects.update_or_create(
                key='guard.preset',
                defaults={'value': preset, 'lastModifiedUser_id': admin_user.id},
            )
            record_install_step("seed_admin", "complete", data={"username": admin_data['username']})

            record_install_step("seed_extras", "pending")
            # 惰性导入插件 / playbook / 容器镜像模块的种子能力，
            # 避免安装 API 在 Django 启动期连带加载无关运行时。
            from src.apps.plugin.core.bootstrap import enable_builtin_auth_adapters
            from src.apps.group.playbook.services.seed_templates import seed_default_templates
            from src.apps.container_image.api.registry_account_manager import seed_default_docker_hub_account
            from src.apps.node_manager.pki.ca import ensure_active_ca

            adapters_enabled = enable_builtin_auth_adapters()
            templates_created, _ = seed_default_templates()
            seed_default_docker_hub_account()
            ensure_active_ca()
            record_install_step(
                "seed_extras",
                "complete",
                data={
                    "builtin_adapters_enabled": adapters_enabled,
                    "playbook_templates_created": templates_created,
                },
            )

            mark_system_installed()
            record_install_step("complete", "complete")

            installed = True
            logger.info("安装完成")
            return True, "安装成功"

    except Exception as e:
        record_install_step("complete", "failed", data={"error_type": type(e).__name__})
        logger.error(f"安装失败: {type(e).__name__}: {e}", exc_info=True)
        return False, "安装失败，请检查配置后重试"
    finally:
        if not installed:
            clear_installation_attempt(attempt_token)
            restore_runtime_config(runtime_snapshot)
            if config_file_existed:
                CONFIG_FILE.parent.mkdir(parents=True, exist_ok=True)
                CONFIG_FILE.write_text(config_file_content, encoding='utf-8')
            elif CONFIG_FILE.exists():
                CONFIG_FILE.unlink()
