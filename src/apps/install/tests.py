import os
import copy
import json
import socket
from dataclasses import is_dataclass
from pathlib import Path
from unittest.mock import patch, MagicMock
from django.conf import settings
from django.test import Client, SimpleTestCase, TestCase, TransactionTestCase, override_settings
from src.tests.base import BaseTestCase
from src.apps.setting.models import Settings
from src.apps.permission_manager.models import (
    PermissionCode,
    PermissionGroup,
    UserGroupMembership,
)
from src.apps.user_manager.models import User
from src.apps.install.api.validators import (
    validate_admin_data, validate_basic_config,
    validate_security_config, validate_external_services,
    validate_database_config, validate_redis_config,
    check_email_connection,
)
from src.apps.install.services.connection_tests import check_tdengine_connection
from src.apps.install.api.initializer import execute_installation
from src.apps.install.api.install_logging import INSTALL_LOG_HANDLER_NAME, get_install_logger
from src.apps.install.api.progress import get_install_progress
from src.apps.install.api.config_manager import (
    CONFIG_FILE,
    DatabaseConfig,
    InstallConfig,
    RedisConfig,
    read_config,
    parse_redis_url,
    write_config,
    ENCRYPTED_VALUE_MARKER,
    ENCRYPTED_VALUE_VERSION,
)
from src.apps.install.api.install_state import INSTALLING_MARKER, begin_installation_attempt, is_system_installed
from src.apps.install.api.runtime_config import build_config_to_save
from src.apps.core.modules.registry import ModuleManifestRegistry
from src.apps.permission_manager.default_roles import DEFAULT_GROUPS
from Tenon.table_prefix import get_table_prefix, set_table_prefix


def _without_generated_secret(config: dict) -> dict:
    """移除配置字典中每次运行随机生成的安全密钥以便断言比较。

    Args:
        config: 待处理的安装配置字典。

    Returns:
        移除了随机密钥字段的配置副本。
    """
    copied = dict(config)
    copied['security'] = dict(copied.get('security') or {})
    copied['security'].pop('django_secret_key', None)
    copied['security'].pop('jwt_secret', None)
    copied['security'].pop('bundle_signing_private_key', None)
    return copied


def _assert_generated_secret_key(testcase, config: dict):
    """断言配置中生成了合法且互不相同的 Django 与 JWT 密钥。

    Args:
        testcase: 当前测试用例实例。
        config: 待校验的安装配置字典。
    """
    security = config.get('security') or {}
    for name in ('django_secret_key', 'jwt_secret'):
        secret_key = security.get(name)
        testcase.assertIsInstance(secret_key, str)
        testcase.assertGreaterEqual(len(secret_key), 64)
    testcase.assertNotEqual(security['django_secret_key'], security['jwt_secret'])


def _mark_install_config_uninstalled():
    """将配置文件中的 ``installed`` 标记设为 False 以供测试隔离使用。"""
    CONFIG_FILE.parent.mkdir(parents=True, exist_ok=True)
    config = {}
    if CONFIG_FILE.exists():
        try:
            config = json.loads(CONFIG_FILE.read_text(encoding='utf-8'))
        except json.JSONDecodeError:
            config = {}
    config['installed'] = False
    CONFIG_FILE.write_text(json.dumps(config, ensure_ascii=False, indent=2), encoding='utf-8')


class InstallConfigFileIsolationMixin:
    """隔离安装配置文件与运行时服务设置的测试混入类。"""

    def setUp(self):
        """在测试前保存并隔离可变运行时配置及磁盘上的 ``config.json``。"""
        # 安装成功会主动替换运行时服务设置；这里按用例隔离这些可变设置，
        # 若只还原 config.json，后续用例会继续指向安装夹具的 Redis、Channel 层或对象存储。
        self._install_table_prefix = get_table_prefix()
        self._install_service_settings = {
            key: copy.deepcopy(getattr(settings, key))
            for key in ("CACHES", "CHANNEL_LAYERS", "S3", "TDENGINE",
                        "CONTAINER_REGISTRY", "DB_TABLE_PREFIX")
        }
        self._install_services_override = override_settings(
            **copy.deepcopy(self._install_service_settings)
        )
        self._install_services_override.enable()
        self.addCleanup(self._restore_install_runtime_services)
        super().setUp()
        self._config_file_existed = CONFIG_FILE.exists()
        self._config_file_content = CONFIG_FILE.read_text(encoding='utf-8') if self._config_file_existed else None
        self.addCleanup(self._restore_config_file)
        _mark_install_config_uninstalled()

    def _restore_install_runtime_services(self):
        """恢复测试前保存的运行时服务设置与表前缀。"""
        override = getattr(self, "_install_services_override", None)
        if override is None:
            return
        self._install_services_override = None
        override.disable()
        set_table_prefix(self._install_table_prefix)
        from src.apps.tdengine.client import tdengine_client
        tdengine_client.reconfigure()

    def tearDown(self):
        """在父类清理缓存之前先恢复回归夹具服务设置。"""
        # BaseTestCase 会在 tearDown 中清空缓存；先恢复回归夹具配置，
        # 避免误清空无关的本地 Redis。
        self._restore_install_runtime_services()
        super().tearDown()

    def install_redis_fixture(self):
        """显式获取回归测试专用的 Redis 服务配置，而非产品默认值。

        Returns:
            包含 ``host``、``port``、``password`` 与 ``db`` 的 Redis 配置字典。
        """
        import os
        config = parse_redis_url(os.environ.get("REDIS_URL", ""))
        if config is None:
            location = self._install_service_settings["CACHES"]["default"].get("LOCATION")
            config = parse_redis_url(location) if isinstance(location, str) else None
        self.assertIsNotNone(config, "安装集成测试必须配置独立的 Redis 服务")
        return {
            "host": config.host, "port": config.port, "password": config.password,
            "db": config.db,
        }

    def _restore_config_file(self):
        """将磁盘上的 ``config.json`` 恢复到测试前状态。"""
        if self._config_file_existed:
            CONFIG_FILE.parent.mkdir(parents=True, exist_ok=True)
            CONFIG_FILE.write_text(self._config_file_content, encoding='utf-8')
        elif CONFIG_FILE.exists():
            CONFIG_FILE.unlink()

    def install_token_header(self):
        """通过安装初始数据接口获取诊断接口一次性 token 请求头。

        Returns:
            包含 ``HTTP_X_INSTALL_TOKEN`` 键的请求头字典。
        """
        resp = self.client.get('/api/install/initial-data')
        self.assertEqual(resp.status_code, 200)
        token = resp.json()['data']['install_token']
        self.assertTrue(token)
        return {'HTTP_X_INSTALL_TOKEN': token}


class ValidateAdminDataTests(BaseTestCase):
    """管理员账户数据校验函数的单元测试。"""

    def test_valid_admin_data(self):
        """验证合法的管理员账户数据可通过校验。"""
        data = {
            'username': 'admin', 'password': 'Admin@123',
            'confirm_password': 'Admin@123', 'email': 'admin@test.com', 'real_name': '管理员',
        }
        valid, msg = validate_admin_data(data)
        self.assertTrue(valid, msg)

    def test_empty_data(self):
        """验证空数据会被拒绝。"""
        valid, msg = validate_admin_data(None)
        self.assertFalse(valid)

    def test_empty_username(self):
        """验证空用户名会被拒绝。"""
        data = {'username': '', 'password': 'Admin@123', 'confirm_password': 'Admin@123',
                'email': 'a@b.com', 'real_name': 'Admin'}
        valid, msg = validate_admin_data(data)
        self.assertFalse(valid)
        self.assertIn('用户名', msg)

    def test_username_too_short(self):
        """验证过短的用户名会被拒绝。"""
        data = {'username': 'ab', 'password': 'Admin@123', 'confirm_password': 'Admin@123',
                'email': 'a@b.com', 'real_name': 'Admin'}
        valid, msg = validate_admin_data(data)
        self.assertFalse(valid)

    def test_username_too_long(self):
        """验证超长用户名会被拒绝。"""
        data = {'username': 'a' * 21, 'password': 'Admin@123', 'confirm_password': 'Admin@123',
                'email': 'a@b.com', 'real_name': 'Admin'}
        valid, msg = validate_admin_data(data)
        self.assertFalse(valid)

    def test_username_invalid_chars(self):
        """验证包含非法字符的用户名会被拒绝。"""
        data = {'username': 'admin@#$', 'password': 'Admin@123', 'confirm_password': 'Admin@123',
                'email': 'a@b.com', 'real_name': 'Admin'}
        valid, msg = validate_admin_data(data)
        self.assertFalse(valid)
        self.assertIn('字母、数字和下划线', msg)

    def test_empty_password(self):
        """验证空密码会被拒绝。"""
        data = {'username': 'admin', 'password': '', 'confirm_password': '',
                'email': 'a@b.com', 'real_name': 'Admin'}
        valid, msg = validate_admin_data(data)
        self.assertFalse(valid)
        self.assertIn('密码', msg)

    def test_password_too_weak(self):
        """验证弱密码会被拒绝。"""
        data = {'username': 'admin', 'password': '123456', 'confirm_password': '123456',
                'email': 'a@b.com', 'real_name': 'Admin'}
        valid, msg = validate_admin_data(data)
        self.assertFalse(valid)
        self.assertIn('安全要求', msg)

    def test_password_alpha_only(self):
        """验证纯字母密码会被拒绝。"""
        data = {'username': 'admin', 'password': 'abcdef', 'confirm_password': 'abcdef',
                'email': 'a@b.com', 'real_name': 'Admin'}
        valid, msg = validate_admin_data(data)
        self.assertFalse(valid)

    def test_password_mismatch(self):
        """验证两次密码不一致会被拒绝。"""
        data = {'username': 'admin', 'password': 'Admin@123', 'confirm_password': 'Different@123',
                'email': 'a@b.com', 'real_name': 'Admin'}
        valid, msg = validate_admin_data(data)
        self.assertFalse(valid)
        self.assertIn('不一致', msg)

    def test_empty_email(self):
        """验证空邮箱会被拒绝。"""
        data = {'username': 'admin', 'password': 'Admin@123', 'confirm_password': 'Admin@123',
                'email': '', 'real_name': 'Admin'}
        valid, msg = validate_admin_data(data)
        self.assertFalse(valid)
        self.assertIn('邮箱', msg)

    def test_invalid_email(self):
        """验证非法格式邮箱会被拒绝。"""
        data = {'username': 'admin', 'password': 'Admin@123', 'confirm_password': 'Admin@123',
                'email': 'not-an-email', 'real_name': 'Admin'}
        valid, msg = validate_admin_data(data)
        self.assertFalse(valid)

    def test_empty_real_name(self):
        """验证空真实姓名会被拒绝。"""
        data = {'username': 'admin', 'password': 'Admin@123', 'confirm_password': 'Admin@123',
                'email': 'a@b.com', 'real_name': ''}
        valid, msg = validate_admin_data(data)
        self.assertFalse(valid)
        self.assertIn('真实姓名', msg)

    def test_real_name_too_long(self):
        """验证超长真实姓名会被拒绝。"""
        data = {'username': 'admin', 'password': 'Admin@123', 'confirm_password': 'Admin@123',
                'email': 'a@b.com', 'real_name': 'A' * 51}
        valid, msg = validate_admin_data(data)
        self.assertFalse(valid)

    def test_real_name_xss(self):
        """验证包含 HTML/XSS 字符的真实姓名会被拒绝。"""
        data = {'username': 'admin', 'password': 'Admin@123', 'confirm_password': 'Admin@123',
                'email': 'a@b.com', 'real_name': '<script>alert(1)</script>'}
        valid, msg = validate_admin_data(data)
        self.assertFalse(valid)
        self.assertIn('非法字符', msg)


class ValidateBasicConfigTests(BaseTestCase):
    """基础站点配置校验函数的单元测试。"""

    def test_valid_config(self):
        """验证合法的站点名称与 URL 可通过校验。"""
        data = {'website_name': '测试站点', 'website_url': 'https://example.com'}
        valid, msg = validate_basic_config(data)
        self.assertTrue(valid, msg)

    def test_empty_data(self):
        """验证空数据会被拒绝。"""
        valid, msg = validate_basic_config(None)
        self.assertFalse(valid)

    def test_empty_website_name(self):
        """验证空站点名称会被拒绝。"""
        data = {'website_name': '', 'website_url': ''}
        valid, msg = validate_basic_config(data)
        self.assertFalse(valid)
        self.assertIn('站点名称', msg)

    def test_website_name_too_long(self):
        """验证超长站点名称会被拒绝。"""
        data = {'website_name': 'A' * 51, 'website_url': ''}
        valid, msg = validate_basic_config(data)
        self.assertFalse(valid)

    def test_website_name_xss(self):
        """验证包含 HTML/XSS 字符的站点名称会被拒绝。"""
        data = {'website_name': '<script>alert(1)</script>', 'website_url': ''}
        valid, msg = validate_basic_config(data)
        self.assertFalse(valid)

    def test_empty_website_url(self):
        """验证允许留空站点 URL。"""
        data = {'website_name': 'Test', 'website_url': ''}
        valid, msg = validate_basic_config(data)
        self.assertTrue(valid, msg)

    def test_website_url_no_scheme(self):
        """验证缺少协议头的站点 URL 会被拒绝。"""
        data = {'website_name': 'Test', 'website_url': 'example.com'}
        valid, msg = validate_basic_config(data)
        self.assertFalse(valid)
        self.assertIn('http', msg)

    def test_website_url_https(self):
        """验证合法的 HTTPS 站点 URL 可通过校验。"""
        data = {'website_name': 'Test', 'website_url': 'https://example.com'}
        valid, msg = validate_basic_config(data)
        self.assertTrue(valid, msg)

    def test_website_url_http(self):
        """验证合法的 HTTP 站点 URL 可通过校验。"""
        data = {'website_name': 'Test', 'website_url': 'http://localhost:8000'}
        valid, msg = validate_basic_config(data)
        self.assertTrue(valid, msg)


class ValidateSecurityConfigTests(BaseTestCase):
    """安全策略配置校验函数的单元测试。"""

    def test_valid_defaults(self):
        """验证默认安全策略参数可通过校验。"""
        data = {
            'password_level': 2, 'force_otp_bind': False,
            'login_error_count': 5, 'login_expiry': 1,
            'auth_code_length': 8, 'auth_code_timeout': 5,
            'auth_code_resend_interval': 60,
        }
        valid, msg = validate_security_config(data)
        self.assertTrue(valid, msg)

    def test_empty_data(self):
        """验证空安全配置会被拒绝。"""
        valid, msg = validate_security_config(None)
        self.assertFalse(valid)

    def test_invalid_password_level_low(self):
        """验证低于下限的密码安全等级会被拒绝。"""
        data = {'password_level': 0}
        valid, msg = validate_security_config(data)
        self.assertFalse(valid)

    def test_invalid_password_level_high(self):
        """验证高于上限的密码安全等级会被拒绝。"""
        data = {'password_level': 5}
        valid, msg = validate_security_config(data)
        self.assertFalse(valid)

    def test_invalid_login_error_count_zero(self):
        """验证为 0 的登录失败次数限制会被拒绝。"""
        data = {'login_error_count': 0}
        valid, msg = validate_security_config(data)
        self.assertFalse(valid)

    def test_invalid_login_error_count_too_large(self):
        """验证超出上限的登录失败次数限制会被拒绝。"""
        data = {'login_error_count': 101}
        valid, msg = validate_security_config(data)
        self.assertFalse(valid)

    def test_invalid_login_expiry(self):
        """验证非法的登录锁定时长会被拒绝。"""
        data = {'login_expiry': 0}
        valid, msg = validate_security_config(data)
        self.assertFalse(valid)

    def test_invalid_auth_code_length(self):
        """验证过短的验证码长度会被拒绝。"""
        data = {'auth_code_length': 3}
        valid, msg = validate_security_config(data)
        self.assertFalse(valid)

    def test_invalid_auth_code_timeout(self):
        """验证超出上限的验证码超时时间会被拒绝。"""
        data = {'auth_code_timeout': 61}
        valid, msg = validate_security_config(data)
        self.assertFalse(valid)

    def test_invalid_auth_code_resend_interval(self):
        """验证过短的验证码重发间隔会被拒绝。"""
        data = {'auth_code_resend_interval': 5}
        valid, msg = validate_security_config(data)
        self.assertFalse(valid)

    def test_boundary_values(self):
        """验证允许范围内的边界值可通过校验。"""
        data = {
            'password_level': 1, 'force_otp_bind': False,
            'login_error_count': 1, 'login_expiry': 1440,
            'auth_code_length': 4, 'auth_code_timeout': 60,
            'auth_code_resend_interval': 300,
        }
        valid, msg = validate_security_config(data)
        self.assertTrue(valid, msg)


class ValidateDatabaseConfigTests(BaseTestCase):
    """数据库配置校验函数的单元测试。"""

    def test_valid_sqlite(self):
        """验证合法的 SQLite 配置可通过校验。"""
        data = {'type': 'sqlite'}
        valid, msg = validate_database_config(data)
        self.assertTrue(valid, msg)

    def test_valid_mysql(self):
        """验证合法的 MySQL 配置可通过校验。"""
        data = {
            'type': 'mysql', 'host': 'localhost', 'port': 3306,
            'user': 'root', 'password': 'pass', 'name': 'test_db',
        }
        valid, msg = validate_database_config(data)
        self.assertTrue(valid, msg)

    def test_valid_postgresql(self):
        """验证合法的 PostgreSQL 配置可通过校验。"""
        data = {
            'type': 'postgresql', 'host': 'localhost', 'port': 5432,
            'user': 'postgres', 'password': 'pass', 'name': 'test_db',
        }
        valid, msg = validate_database_config(data)
        self.assertTrue(valid, msg)

    def test_invalid_type(self):
        """验证不支持的数据库类型会被拒绝。"""
        data = {'type': 'oracle'}
        valid, msg = validate_database_config(data)
        self.assertFalse(valid)

    def test_empty_host(self):
        """验证空数据库主机会被拒绝。"""
        data = {'type': 'mysql', 'host': '', 'port': 3306, 'user': 'root', 'name': 'db'}
        valid, msg = validate_database_config(data)
        self.assertFalse(valid)

    def test_invalid_port(self):
        """验证非法数据库端口会被拒绝。"""
        data = {'type': 'mysql', 'host': 'localhost', 'port': 0, 'user': 'root', 'name': 'db'}
        valid, msg = validate_database_config(data)
        self.assertFalse(valid)

    def test_invalid_db_name(self):
        """验证包含非法字符的数据库名会被拒绝。"""
        data = {'type': 'mysql', 'host': 'localhost', 'port': 3306, 'user': 'root', 'name': 'test db!'}
        valid, msg = validate_database_config(data)
        self.assertFalse(valid)

    def test_valid_table_prefix(self):
        """验证合法表前缀可通过校验。"""
        data = {
            'type': 'mysql', 'host': 'localhost', 'port': 3306,
            'user': 'root', 'password': 'pass', 'name': 'test_db',
            'prefix': 'sm_',
        }
        valid, msg = validate_database_config(data)
        self.assertTrue(valid, msg)

    def test_invalid_table_prefix(self):
        """验证非法表前缀会被拒绝。"""
        data = {
            'type': 'mysql', 'host': 'localhost', 'port': 3306,
            'user': 'root', 'password': 'pass', 'name': 'test_db',
            'prefix': '123bad',
        }
        valid, msg = validate_database_config(data)
        self.assertFalse(valid)
        self.assertIn('表前缀', msg)


class ValidateRedisConfigTests(BaseTestCase):
    """Redis 配置校验函数的单元测试。"""

    def test_empty_data(self):
        """验证未配置 Redis 时可通过校验。"""
        valid, msg = validate_redis_config(None)
        self.assertTrue(valid, msg)

    def test_valid_config(self):
        """验证合法的 Redis 主机和端口可通过校验。"""
        data = {'host': 'localhost', 'port': 6379}
        valid, msg = validate_redis_config(data)
        self.assertTrue(valid, msg)

    def test_empty_host(self):
        """验证空 Redis 主机会被拒绝。"""
        data = {'host': '', 'port': 6379}
        valid, msg = validate_redis_config(data)
        self.assertFalse(valid)

    def test_invalid_port(self):
        """验证非法 Redis 端口会被拒绝。"""
        data = {'host': 'localhost', 'port': 0}
        valid, msg = validate_redis_config(data)
        self.assertFalse(valid)


class ValidateExternalServicesTests(BaseTestCase):
    """外部服务配置校验函数的单元测试。"""

    def test_empty_data(self):
        """验证空外部服务配置可通过校验。"""
        valid, msg = validate_external_services(None)
        self.assertTrue(valid, msg)

    def test_empty_dict(self):
        """验证空字典配置可通过校验。"""
        valid, msg = validate_external_services({})
        self.assertTrue(valid, msg)

    def test_valid_email_config(self):
        """验证合法的邮件配置可通过校验。"""
        data = {
            'email_host': 'smtp.test.com', 'email_port': 465,
            'email_username': 'user', 'email_password': 'pass',
            'email_from_address': 'a@b.com',
        }
        valid, msg = validate_external_services(data)
        self.assertTrue(valid, msg)

    def test_invalid_email_port(self):
        """验证为 0 的邮件端口会被拒绝。"""
        data = {
            'email_host': 'smtp.test.com', 'email_port': 0,
            'email_username': 'user', 'email_password': 'pass',
        }
        valid, msg = validate_external_services(data)
        self.assertFalse(valid)

    def test_email_port_too_large(self):
        """验证超出上限的邮件端口会被拒绝。"""
        data = {
            'email_host': 'smtp.test.com', 'email_port': 65536,
            'email_username': 'user', 'email_password': 'pass',
        }
        valid, msg = validate_external_services(data)
        self.assertFalse(valid)

    def test_empty_email_username(self):
        """验证空邮件用户名会被拒绝。"""
        data = {
            'email_host': 'smtp.test.com', 'email_port': 465,
            'email_username': '', 'email_password': 'pass',
        }
        valid, msg = validate_external_services(data)
        self.assertFalse(valid)

    def test_invalid_s3_bucket(self):
        """验证不符合命名规范的 S3 存储桶名称会被拒绝。"""
        data = {
            'endpoint': 'localhost:9000',
            'access_key': 'key', 'secret_key': 'secret',
            'bucket': 'INVALID BUCKET!',
        }
        valid, msg = validate_external_services(data)
        self.assertFalse(valid)

    def test_s3_credentials_require_endpoint(self):
        """验证填写 S3 凭证但缺少 Endpoint 会被拒绝。"""
        data = {'access_key': 'key', 'secret_key': 'secret', 'bucket': 'file-distribution'}
        valid, msg = validate_external_services(data)
        self.assertFalse(valid)
        self.assertIn('S3存储 Endpoint', msg)

    def test_invalid_tdengine_url(self):
        """验证缺少协议头的 TDengine URL 会被拒绝。"""
        data = {
            'url': 'localhost:6041',
            'user': 'root', 'password': 'pass',
            'database': 'test',
        }
        valid, msg = validate_external_services(data)
        self.assertFalse(valid)

    def test_invalid_tdengine_database(self):
        """验证包含非法字符的 TDengine 数据库名会被拒绝。"""
        data = {
            'url': 'http://localhost:6041',
            'user': 'root', 'password': 'pass',
            'database': 'test db!',
        }
        valid, msg = validate_external_services(data)
        self.assertFalse(valid)


class TestEmailConnectionTests(BaseTestCase):
    """邮件连通性测试函数的单元测试。"""

    @patch('smtplib.SMTP_SSL')
    def test_email_success(self, mock_smtp_class):
        """验证 SSL SMTP 登录并发送测试邮件成功。

        Args:
            mock_smtp_class: Mock 后的 ``smtplib.SMTP_SSL`` 类。
        """
        mock_smtp = MagicMock()
        mock_smtp_class.return_value = mock_smtp
        params = {
            'email_host': 'smtp.test.com', 'email_port': 465,
            'email_username': 'user', 'email_password': 'pass',
            'email_ssl': True, 'email_from_address': 'a@b.com',
            'email_from_name': 'Test', 'test_recipient': 'test@test.com',
        }
        success, msg = check_email_connection(params)
        self.assertTrue(success)
        mock_smtp.login.assert_called_once()
        mock_smtp.send_message.assert_called_once()
        mock_smtp.quit.assert_called_once()

    @patch('smtplib.SMTP_SSL', side_effect=ConnectionRefusedError('Connection refused'))
    def test_email_connection_refused(self, mock_smtp_class):
        """验证连接被拒绝时返回失败消息。

        Args:
            mock_smtp_class: Mock 后的 ``smtplib.SMTP_SSL`` 类。
        """
        params = {
            'email_host': 'smtp.test.com', 'email_port': 465,
            'email_username': 'user', 'email_password': 'pass',
            'email_ssl': True, 'test_recipient': 'test@test.com',
        }
        success, msg = check_email_connection(params)
        self.assertFalse(success)
        self.assertIn('失败', msg)

    @patch('smtplib.SMTP_SSL')
    def test_email_auth_failed(self, mock_smtp_class):
        """验证 SMTP 认证失败时返回相应错误提示。

        Args:
            mock_smtp_class: Mock 后的 ``smtplib.SMTP_SSL`` 类。
        """
        import smtplib
        mock_smtp = MagicMock()
        mock_smtp.login.side_effect = smtplib.SMTPAuthenticationError(535, b'Auth failed')
        mock_smtp_class.return_value = mock_smtp
        params = {
            'email_host': 'smtp.test.com', 'email_port': 465,
            'email_username': 'user', 'email_password': 'wrong',
            'email_ssl': True, 'test_recipient': 'test@test.com',
        }
        success, msg = check_email_connection(params)
        self.assertFalse(success)
        self.assertIn('认证失败', msg)

    @patch('smtplib.SMTP_SSL')
    def test_email_send_failed(self, mock_smtp_class):
        """验证邮件发送抛出 SMTPException 时返回失败。

        Args:
            mock_smtp_class: Mock 后的 ``smtplib.SMTP_SSL`` 类。
        """
        import smtplib
        mock_smtp = MagicMock()
        mock_smtp.send_message.side_effect = smtplib.SMTPException('Send failed')
        mock_smtp_class.return_value = mock_smtp
        params = {
            'email_host': 'smtp.test.com', 'email_port': 465,
            'email_username': 'user', 'email_password': 'pass',
            'email_ssl': True, 'test_recipient': 'test@test.com',
        }
        success, msg = check_email_connection(params)
        self.assertFalse(success)
        self.assertIn('失败', msg)

    @patch('smtplib.SMTP_SSL', side_effect=socket.timeout('timed out'))
    def test_email_timeout(self, mock_smtp_class):
        """验证连接超时时返回失败消息。

        Args:
            mock_smtp_class: Mock 后的 ``smtplib.SMTP_SSL`` 类。
        """
        params = {
            'email_host': 'smtp.test.com', 'email_port': 465,
            'email_username': 'user', 'email_password': 'pass',
            'email_ssl': True, 'test_recipient': 'test@test.com',
        }
        success, msg = check_email_connection(params)
        self.assertFalse(success)
        self.assertIn('失败', msg)

    @patch('smtplib.SMTP')
    def test_email_no_ssl(self, mock_smtp_class):
        """验证关闭 SSL 时会调用 STARTTLS 建立加密连接。

        Args:
            mock_smtp_class: Mock 后的 ``smtplib.SMTP`` 类。
        """
        mock_smtp = MagicMock()
        mock_smtp_class.return_value = mock_smtp
        params = {
            'email_host': 'smtp.test.com', 'email_port': 587,
            'email_username': 'user', 'email_password': 'pass',
            'email_ssl': False, 'test_recipient': 'test@test.com',
        }
        success, msg = check_email_connection(params)
        self.assertTrue(success)
        mock_smtp.starttls.assert_called_once()

    def test_email_missing_fields(self):
        """验证缺少必填邮件参数时返回失败。"""
        params = {'email_host': '', 'email_port': 465}
        success, msg = check_email_connection(params)
        self.assertFalse(success)


class TestTDengineConnectionTests(SimpleTestCase):
    """TDengine 连通性检测函数的单元测试。"""

    @patch('src.apps.install.services.connection_tests.requests.post')
    def test_tdengine_success_uses_rest_sql_post(self, mock_post):
        """验证 TDengine 探测通过 REST SQL POST 执行版本查询。

        Args:
            mock_post: Mock 后的 ``requests.post`` 函数。
        """
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = {'code': 0, 'data': [['3.3.0.0']]}
        mock_post.return_value = mock_resp

        success, msg = check_tdengine_connection({
            'url': 'http://localhost:6041',
            'user': 'root',
            'password': 'taosdata',
            'database': 'tenon',
        })

        self.assertTrue(success, msg)
        mock_post.assert_called_once()
        args, kwargs = mock_post.call_args
        self.assertEqual(args[0], 'http://localhost:6041/rest/sql')
        self.assertEqual(kwargs['auth'], ('root', 'taosdata'))
        self.assertEqual(kwargs['data'], b'SELECT SERVER_VERSION()')
        self.assertEqual(kwargs['timeout'], 5)

    @patch('src.apps.install.services.connection_tests.requests.post')
    def test_tdengine_http_error_reports_status_code(self, mock_post):
        """验证 TDengine 返回非 200 状态码时错误消息包含状态码。

        Args:
            mock_post: Mock 后的 ``requests.post`` 函数。
        """
        mock_resp = MagicMock()
        mock_resp.status_code = 401
        mock_resp.text = 'unauthorized'
        mock_post.return_value = mock_resp

        success, msg = check_tdengine_connection({
            'url': 'http://localhost:6041',
            'user': 'root',
            'password': 'wrong',
            'database': 'tenon',
        })

        self.assertFalse(success)
        self.assertIn('401', msg)

    @patch('src.apps.install.services.connection_tests.requests.post')
    def test_tdengine_sql_error_reports_description(self, mock_post):
        """验证 TDengine SQL 业务错误时错误消息包含 desc 描述。

        Args:
            mock_post: Mock 后的 ``requests.post`` 函数。
        """
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = {'code': 123, 'desc': 'Authentication failure'}
        mock_post.return_value = mock_resp

        success, msg = check_tdengine_connection({
            'url': 'http://localhost:6041',
            'user': 'root',
            'password': 'wrong',
            'database': 'tenon',
        })

        self.assertFalse(success)
        self.assertIn('Authentication failure', msg)


class ExecuteInstallationTests(InstallConfigFileIsolationMixin, TransactionTestCase):
    """系统安装执行管线 ``execute_installation`` 的集成测试。"""

    def setUp(self):
        """清理安装状态与权限数据并准备合法安装载荷。"""
        super().setUp()
        Settings.objects.filter(key='system.installed').delete()
        User.objects.all().delete()
        UserGroupMembership.objects.all().delete()
        PermissionGroup.objects.all().delete()
        PermissionCode.objects.all().delete()

        self.valid_data = {
            'admin': {
                'username': 'admin', 'password': 'Admin@123',
                'email': 'admin@test.com', 'real_name': '管理员',
            },
            'basic': {
                'website_name': '测试站点',
                'website_url': 'https://example.com',
            },
            'security': {
                'password_level': 2, 'force_otp_bind': False,
                'login_error_count': 5, 'login_expiry': 1,
                'auth_code_length': 8, 'auth_code_timeout': 5,
                'auth_code_resend_interval': 60,
            },
            'external': {},
            'redis': self.install_redis_fixture(),
        }

    def test_install_success(self):
        """验证合法数据能成功完成安装并写入标记、管理员与权限表。"""
        success, msg = execute_installation(self.valid_data)
        self.assertTrue(success, msg)
        self.assertTrue(Settings.objects.filter(key='system.installed').exists())
        self.assertFalse(Settings.objects.filter(key=INSTALLING_MARKER).exists())
        self.assertTrue(User.objects.filter(userName='admin').exists())
        self.assertTrue(PermissionCode.objects.exists())
        self.assertTrue(PermissionGroup.objects.exists())

    def test_install_seeds_extras_adapters_templates_and_docker_hub(self):
        """安装管线吸收原 initial_data 独有的三项种子，随事务回滚一致。"""
        from src.apps.group.playbook.models import CommandTemplate
        from src.apps.container_image.models import DockerRegistryAccount
        from src.apps.plugin.models import Plugin

        for plugin_id in ('2fa-totp', 'captcha-traditional'):
            Plugin.objects.create(
                name=plugin_id,
                version='1.0.0',
                directory_name=plugin_id,
                status='disabled',
                permissions=[f'{plugin_id}.permission'],
                approved_permissions=[],
                manifest={
                    'id': plugin_id,
                    'bootstrap_auth_adapter': True,
                },
            )

        success, msg = execute_installation(self.valid_data)

        self.assertTrue(success, msg)
        for plugin_id in ('2fa-totp', 'captcha-traditional'):
            plugin = Plugin.objects.get(name=plugin_id)
            self.assertEqual(plugin.status, 'enabled', plugin_id)
            self.assertEqual(plugin.approved_permissions, [f'{plugin_id}.permission'], plugin_id)
            self.assertTrue(plugin.sandbox_confirmed, plugin_id)
        self.assertEqual(
            CommandTemplate.objects.filter(name='查看系统信息').count(), 1
        )
        self.assertTrue(DockerRegistryAccount.objects.filter(is_default=True).exists())
        # 进度表中记录了扩展种子步骤
        steps = {step['step']: step['status'] for step in get_install_progress()['steps']}
        self.assertEqual(steps.get('seed_extras'), 'complete')

    def test_install_already_installed(self):
        """验证已安装状态下再次调用会被拒绝。"""
        execute_installation(self.valid_data)
        success, msg = execute_installation(self.valid_data)
        self.assertFalse(success)
        self.assertIn('已安装', msg)

    def test_missing_admin_data(self):
        """验证缺少管理员配置时安装失败并释放安装锁。"""
        data = {**self.valid_data, 'admin': None}
        success, msg = execute_installation(data)
        self.assertFalse(success)
        self.assertIn('管理员', msg)
        self.assertFalse(Settings.objects.filter(key=INSTALLING_MARKER).exists())

    def test_missing_basic_data(self):
        """验证缺少站点配置时安装失败并释放安装锁。"""
        data = {**self.valid_data, 'basic': None}
        success, msg = execute_installation(data)
        self.assertFalse(success)
        self.assertIn('站点配置', msg)
        self.assertFalse(Settings.objects.filter(key=INSTALLING_MARKER).exists())

    def test_permission_items_count(self):
        """验证安装后权限码包含全部模块 manifest 声明的权限。"""
        execute_installation(self.valid_data)
        expected_permissions = ModuleManifestRegistry().permission_codes()
        actual_permissions = set(PermissionCode.objects.values_list('code', flat=True))
        self.assertTrue(expected_permissions.issubset(actual_permissions))

    def test_permission_groups_count(self):
        """验证安装后内置权限组集合与 ``DEFAULT_GROUPS`` 一致。"""
        execute_installation(self.valid_data)
        group_names = {group.name for group in DEFAULT_GROUPS}
        actual_names = set(PermissionGroup.objects.filter(builtin=True).values_list('name', flat=True))
        self.assertEqual(actual_names, group_names)

    def test_permissions_are_not_seeded_from_install_hardcoded_lists(self):
        """验证安装器不再保留硬编码权限列表常量。"""
        execute_installation(self.valid_data)
        import src.apps.install.api.initializer as initializer

        self.assertFalse(hasattr(initializer, 'PERMISSION_ITEMS'))
        self.assertFalse(hasattr(initializer, 'PERMISSION_GROUPS'))

    def test_admin_is_assigned_super_admin_group(self):
        """验证初始管理员会被加入 ``super_admin`` 权限组。"""
        execute_installation(self.valid_data)
        admin = User.objects.get(userName='admin')
        self.assertTrue(
            UserGroupMembership.objects.filter(user=admin, group__key='super_admin').exists()
        )
        self.assertFalse(hasattr(admin, 'permission'))

    def test_initializer_does_not_write_legacy_permission_field_directly(self):
        """验证安装实现源码不再直接写入旧版 ``permission`` 字段。"""
        import inspect
        import src.apps.install.api.initializer as initializer

        source = inspect.getsource(initializer.execute_installation)

        self.assertNotIn("'permission':", source)
        self.assertNotIn('"permission":', source)
        self.assertNotIn('get_legacy_group_for_role', source)

    def test_install_marks_installed_in_database(self):
        """验证安装成功后 ``is_system_installed()`` 返回 True。"""
        success, msg = execute_installation(self.valid_data)
        self.assertTrue(success, msg)
        self.assertTrue(is_system_installed())

    def test_install_rejects_concurrent_attempt(self):
        """验证存在活跃安装锁时并发安装会被拒绝。"""
        self.assertTrue(begin_installation_attempt())

        success, msg = execute_installation(self.valid_data)

        self.assertFalse(success)
        self.assertIn('正在安装', msg)
        self.assertFalse(Settings.objects.filter(key='system.installed').exists())
        self.assertFalse(User.objects.filter(userName='admin').exists())

    @patch('src.apps.install.api.initializer.call_command', side_effect=RuntimeError('migrate failed'))
    @patch('src.apps.install.api.initializer.apply_runtime_config')
    def test_install_failure_rolls_back_state_and_config_file(self, mock_apply, mock_migrate):
        """验证迁移失败时回滚安装状态与原 ``config.json`` 内容。

        Args:
            mock_apply: Mock 后的 ``apply_runtime_config`` 函数。
            mock_migrate: Mock 后抛错的 ``call_command`` 函数。
        """
        original_content = '{"installed": false, "database": {"type": "sqlite"}}'
        CONFIG_FILE.write_text(original_content, encoding='utf-8')
        data = {
            **self.valid_data,
            'database': {
                'type': 'postgresql',
                'host': 'db.example.test',
                'port': 5432,
                'user': 'sm_user',
                'password': 'secret',
                'name': 'tenon',
            },
        }

        success, msg = execute_installation(data)

        self.assertFalse(success)
        self.assertIn('失败', msg)
        self.assertEqual(CONFIG_FILE.read_text(encoding='utf-8'), original_content)
        self.assertFalse(Settings.objects.filter(key='system.installed').exists())
        self.assertFalse(Settings.objects.filter(key=INSTALLING_MARKER).exists())
        self.assertFalse(User.objects.filter(userName='admin').exists())
        mock_apply.assert_called_once()
        mock_migrate.assert_called_once()

    def test_admin_password_encrypted(self):
        """验证初始管理员密码经过加盐加密存储。"""
        execute_installation(self.valid_data)
        admin = User.objects.get(userName='admin')
        self.assertNotEqual(admin.password, 'Admin@123')
        self.assertTrue(len(admin.passwordSalt) > 0)

    def test_server_token_not_seeded(self):
        """安装管线不得再播种已退役的 base.server_token。"""
        execute_installation(self.valid_data)
        self.assertFalse(Settings.objects.filter(key='base.server_token').exists())

    def test_runtime_config_generates_django_secret_key(self):
        """验证每次构建保存配置都会生成长度合规且唯一的 ``django_secret_key``。"""
        config = build_config_to_save(self.valid_data)
        secret_key = config['security']['django_secret_key']
        self.assertIsInstance(secret_key, str)
        self.assertGreaterEqual(len(secret_key), 64)
        self.assertNotEqual(secret_key, build_config_to_save(self.valid_data)['security']['django_secret_key'])

    def test_write_config_keeps_bootstrap_secrets_plaintext(self):
        """自举密钥必须明文落盘，业务私钥必须加密。

        django_secret_key / jwt_secret 是启动自举密钥：settings 必须先读到明文
        才能建立 SECRET_KEY，若加密则重启时读到密文 dict 会直接崩溃。
        """
        import json

        config = build_config_to_save(self.valid_data)
        write_config(InstallConfig.from_mapping(config))

        raw = json.loads(CONFIG_FILE.read_text(encoding='utf-8'))['security']
        self.assertIsInstance(raw['django_secret_key'], str)
        self.assertIsInstance(raw['jwt_secret'], str)
        self.assertIsInstance(raw['config_encryption_key'], str)
        self.assertIsInstance(raw['bundle_signing_private_key'], dict)

    def test_write_config_bootstrap_key_survives_reinstall(self):
        """重装轮换 django_secret_key 时，自举根密钥必须保持不变。"""
        import json

        write_config(InstallConfig.from_mapping(build_config_to_save(self.valid_data)))
        first_key = json.loads(CONFIG_FILE.read_text(encoding='utf-8'))['security']['config_encryption_key']

        write_config(InstallConfig.from_mapping(build_config_to_save(self.valid_data)))
        second_key = json.loads(CONFIG_FILE.read_text(encoding='utf-8'))['security']['config_encryption_key']

        self.assertEqual(first_key, second_key)

    def test_encrypted_secrets_are_readable_after_reload(self):
        """写入后重新读取，业务密文应能解密回原值。"""
        config = build_config_to_save(self.valid_data)
        write_config(InstallConfig.from_mapping(config))
        reloaded = read_config()
        self.assertTrue(reloaded.security.bundle_signing_private_key)

    def test_install_blocked_when_config_file_already_installed(self):
        """验证磁盘配置文件已标记安装时会阻止重复安装并修复数据库标记。"""
        CONFIG_FILE.parent.mkdir(parents=True, exist_ok=True)
        CONFIG_FILE.write_text('{"installed": true}', encoding='utf-8')

        success, msg = execute_installation(self.valid_data)

        self.assertFalse(success)
        self.assertIn('已安装', msg)
        self.assertTrue(Settings.objects.filter(key='system.installed').exists())

    def test_admin_real_name_saved(self):
        """验证管理员真实姓名正确落库。"""
        execute_installation(self.valid_data)
        admin = User.objects.get(userName='admin')
        self.assertEqual(admin.realName, '管理员')

    def test_admin_email_saved(self):
        """验证管理员邮箱正确落库。"""
        execute_installation(self.valid_data)
        admin = User.objects.get(userName='admin')
        self.assertEqual(admin.email, 'admin@test.com')

    def test_website_name_saved(self):
        """验证站点名称正确写入系统设置表。"""
        execute_installation(self.valid_data)
        name = Settings.objects.get(key='base.website_name')
        self.assertEqual(name.value, '测试站点')

    def test_install_progress_is_recorded_without_sensitive_data(self):
        """验证安装进度表会记录步骤状态且不包含密码等敏感信息。"""
        success, msg = execute_installation(self.valid_data)

        self.assertTrue(success, msg)
        progress = get_install_progress()
        steps = {item['step']: item for item in progress['steps']}
        self.assertEqual(steps['complete']['status'], 'complete')
        self.assertEqual(steps['seed_admin']['data'], {'username': 'admin'})
        self.assertNotIn('password', json.dumps(progress, ensure_ascii=False))

    def test_install_logger_uses_rotating_handler(self):
        """验证安装日志器挂载了指定的轮转文件 handler。"""
        logger = get_install_logger()

        self.assertTrue(any(getattr(handler, 'name', '') == INSTALL_LOG_HANDLER_NAME for handler in logger.handlers))

    @patch('src.apps.install.api.initializer.call_command')
    @patch('src.apps.install.api.initializer.apply_runtime_config')
    def test_install_applies_target_runtime_config_before_initializing(self, mock_apply, mock_migrate):
        """验证外部数据库安装会在迁移初始化前应用目标运行时配置。

        Args:
            mock_apply: Mock 后的 ``apply_runtime_config`` 函数。
            mock_migrate: Mock 后的 ``call_command`` 函数。
        """
        data = {
            **self.valid_data,
            'database': {
                'type': 'postgresql', 'host': 'db.example.test', 'port': 5432,
                'user': 'sm_user', 'password': 'secret', 'name': 'tenon',
            },
            'redis': {'host': 'redis.example.test', 'port': 6380, 'password': 'redis-pass'},
            's3': {
                'endpoint': 'minio.example.test:9000',
                'access_key': 'minio',
                'secret_key': 'minio-secret',
                'bucket': 'file-distribution',
                'secure': True,
            },
            'tdengine': {
                'url': 'http://tdengine.example.test:6041',
                'user': 'root',
                'password': 'taosdata',
                'database': 'tenon',
            },
        }

        success, msg = execute_installation(data)

        self.assertTrue(success, msg)
        expected_config = build_config_to_save(data)
        actual_config = mock_apply.call_args.args[0]
        self.assertEqual(
            _without_generated_secret(InstallConfig.from_mapping(actual_config).to_dict()),
            _without_generated_secret(InstallConfig.from_mapping(expected_config).to_dict()),
        )
        _assert_generated_secret_key(self, actual_config)
        mock_migrate.assert_called_once_with('migrate', interactive=False, verbosity=0)
        self.assertTrue(Settings.objects.filter(key='system.installed').exists())

    @patch('src.apps.install.api.initializer.call_command')
    @patch('src.apps.install.api.initializer.apply_runtime_config')
    def test_install_migrates_sqlite_when_table_prefix_is_configured(self, mock_apply, mock_migrate):
        """验证配置表前缀的 SQLite 安装也会执行运行时配置应用与迁移。

        Args:
            mock_apply: Mock 后的 ``apply_runtime_config`` 函数。
            mock_migrate: Mock 后的 ``call_command`` 函数。
        """
        data = {
            **self.valid_data,
            'database': {'type': 'sqlite', 'prefix': 'sm_'},
        }

        success, msg = execute_installation(data)

        self.assertTrue(success, msg)
        expected_config = build_config_to_save(data)
        actual_config = mock_apply.call_args.args[0]
        self.assertEqual(
            _without_generated_secret(InstallConfig.from_mapping(actual_config).to_dict()),
            _without_generated_secret(InstallConfig.from_mapping(expected_config).to_dict()),
        )
        _assert_generated_secret_key(self, actual_config)
        mock_migrate.assert_called_once_with('migrate', interactive=False, verbosity=0)

    def test_install_config_file_matches_settings_config_path(self):
        """验证 ``CONFIG_FILE`` 与 ``settings.BASE_DIR/data/config.json`` 路径一致。"""
        self.assertEqual(Path(settings.BASE_DIR) / 'data' / 'config.json', CONFIG_FILE)

    def test_build_config_preserves_table_prefix(self):
        """验证构建持久化配置时会保留自定义表前缀。"""
        data = {
            **self.valid_data,
            'database': {
                'type': 'postgresql', 'host': 'db.example.test', 'port': 5432,
                'user': 'sm_user', 'password': 'secret', 'name': 'tenon',
                'prefix': 'sm_',
            },
        }

        config = build_config_to_save(data)

        self.assertEqual(config['database']['prefix'], 'sm_')


class TablePrefixTests(SimpleTestCase):
    """动态数据库表前缀切换的单元测试。"""

    def setUp(self):
        """记录当前表前缀并注册恢复清理钩子。"""
        super().setUp()
        self._prefix_before = get_table_prefix()
        self.addCleanup(set_table_prefix, self._prefix_before)

    def test_table_prefix_updates_loaded_models(self):
        """验证切换表前缀会同步更新已加载模型与迁移记录表的 ``db_table``。"""
        from src.apps.user_manager.models import User
        from src.apps.node_manager.models import Node
        from src.apps.permission_manager.models import PermissionGroup
        from django.db.migrations.recorder import MigrationRecorder

        set_table_prefix('sm_')

        self.assertEqual(User._meta.db_table, 'sm_users')
        self.assertEqual(PermissionGroup._meta.db_table, 'sm_perm_group')
        self.assertEqual(MigrationRecorder.Migration._meta.db_table, 'sm_django_migrations')

        set_table_prefix('node_')
        self.assertEqual(Node._meta.db_table, 'node_node_list')


class InstallMigrationReversibilityTests(SimpleTestCase):
    """安装模块迁移可逆性检查测试。"""

    def test_install_migrations_have_reversible_custom_operations(self):
        """安装迁移不得包含不可逆的 RunPython 或 RunSQL 操作。"""
        from importlib import import_module
        from django.db import migrations

        migration_dir = Path(__file__).resolve().parent / 'migrations'
        for migration_file in sorted(migration_dir.glob('[0-9][0-9][0-9][0-9]_*.py')):
            # src 重构后统一 src.* 导入；迁移文件被 gitignore（**/migrations/0*），
            # 干净检出无迁移时本用例空转通过，本地生成迁移后才会真正执行校验。
            module = import_module(f'src.apps.install.migrations.{migration_file.stem}')
            for index, operation in enumerate(module.Migration.operations):
                label = f'{migration_file.name} operation {index}'
                if isinstance(operation, migrations.RunPython):
                    self.assertIsNotNone(operation.reverse_code, label)
                if isinstance(operation, migrations.RunSQL):
                    self.assertIsNotNone(operation.reverse_sql, label)


class InstallStatusAPITests(InstallConfigFileIsolationMixin, BaseTestCase):
    """安装状态查询接口 ``/api/install/status`` 的测试。"""

    def test_status_not_installed(self):
        """验证未安装时返回 ``installed=False``。"""
        Settings.objects.filter(key='system.installed').delete()
        resp = self.client.get('/api/install/status')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertFalse(data['data']['installed'])

    def test_status_installed(self):
        """验证已安装时返回站点名称与 OTP 强制绑定标志。"""
        Settings.objects.get_or_create(key='system.installed', defaults={'value': 'true'})
        self.create_setting('base.website_name', '测试站点')
        self.create_setting('security.force_otp_bind', 'True')
        resp = self.client.get('/api/install/status')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertTrue(data['data']['installed'])
        self.assertEqual(data['data']['webSite_name'], '测试站点')
        self.assertTrue(data['data']['forceOTP_Bind'])

    def test_status_detects_initialized_system_when_marker_is_missing(self):
        """验证缺少安装标记但存在已初始化站点名时仍判定为已安装。"""
        Settings.objects.filter(key='system.installed').delete()
        self.create_setting('base.website_name', '已安装站点')

        resp = self.client.get('/api/install/status')

        self.assertEqual(resp.status_code, 200)
        self.assertTrue(resp.json()['data']['installed'])
        self.assertEqual(resp.json()['data']['webSite_name'], '已安装站点')

    def test_status_repairs_false_marker_when_database_is_initialized(self):
        """验证数据库已初始化但安装标记为 false 时会自动修复为 true。"""
        Settings.objects.update_or_create(key='system.installed', defaults={'value': 'false'})
        self.create_setting('base.website_name', '已安装站点')

        resp = self.client.get('/api/install/status')

        self.assertEqual(resp.status_code, 200)
        self.assertTrue(resp.json()['data']['installed'])
        self.assertEqual(Settings.objects.get(key='system.installed').value, 'true')

    def test_status_returns_true_when_database_marker_exists(self):
        """验证数据库中存在 ``system.installed=true`` 标记时返回已安装。"""
        Settings.objects.filter(key='system.installed').delete()
        Settings.objects.create(key='system.installed', value='true')

        resp = self.client.get('/api/install/status')

        self.assertEqual(resp.status_code, 200)
        self.assertTrue(resp.json()['data']['installed'])


class InstallCheckEnvAPITests(InstallConfigFileIsolationMixin, BaseTestCase):
    """环境连通性检测接口 ``/api/install/check-env`` 的测试。"""

    def setUp(self):
        """清理安装标记以确保检测接口可访问。"""
        super().setUp()
        Settings.objects.filter(key='system.installed').delete()

    @patch('src.apps.install.api.install_api.check_tdengine_connection')
    @patch('src.apps.install.api.install_api.test_s3_connection')
    @patch('src.apps.install.api.install_api.test_redis_connection')
    @patch('src.apps.install.api.install_api.test_database_connection')
    def test_check_env_tests_posted_infrastructure_config(
            self, mock_db, mock_redis, mock_s3, mock_tdengine):
        """验证接口会使用请求提交的基础设施配置逐项调用探测函数。

        Args:
            mock_db: Mock 后的数据库探测函数。
            mock_redis: Mock 后的 Redis 探测函数。
            mock_s3: Mock 后的 S3 探测函数。
            mock_tdengine: Mock 后的 TDengine 探测函数。
        """
        mock_db.return_value = (True, "数据库连接正常")
        mock_redis.return_value = (True, "Redis连接正常")
        mock_s3.return_value = (True, "S3存储 连接正常")
        mock_tdengine.return_value = (True, "TDengine连接正常")
        payload = {
            'database': {
                'type': 'postgresql', 'host': 'db.example.test', 'port': 5432,
                'user': 'sm_user', 'password': 'secret', 'name': 'tenon',
            },
            'redis': {'host': 'redis.example.test', 'port': 6380, 'password': 'redis-pass'},
            's3': {
                'endpoint': 'minio.example.test:9000',
                'access_key': 'minio',
                'secret_key': 'minio-secret',
                'bucket': 'file-distribution',
                'secure': True,
            },
            'tdengine': {
                'url': 'http://tdengine.example.test:6041',
                'user': 'root',
                'password': 'taosdata',
                'database': 'tenon',
            },
        }

        resp = self.client.post('/api/install/check-env', payload, format='json', **self.install_token_header())

        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(len(data['data']), 4)
        mock_db.assert_called_once_with({**payload['database'], 'prefix': ''})
        mock_redis.assert_called_once_with({**payload['redis'], 'db': 0})
        mock_s3.assert_called_once_with(payload['s3'])
        mock_tdengine.assert_called_once_with({**payload['tdengine'], 'keep_days': 180})

    def test_check_env_requires_install_token(self):
        """验证缺少安装会话 token 时检测接口返回 403。"""
        resp = self.client.post('/api/install/check-env', {
            'database': {'type': 'sqlite'},
            'redis': {},
            's3': {},
            'tdengine': {},
        }, format='json')

        self.assertEqual(resp.status_code, 403)
        self.assertEqual(resp.json()['code'], 'INSTALL_TOKEN_INVALID')

    def test_check_env_allows_private_targets_for_remote_client(self):
        """远程客户端不再按 IP 归属拒绝：私网/回环目标放行，连通性逐项报告。"""
        token_resp = self.client.get('/api/install/initial-data', REMOTE_ADDR='203.0.113.10')
        token = token_resp.json()['data']['install_token']
        resp = self.client.post('/api/install/check-env', {
            'database': {
                'type': 'postgresql',
                'host': '127.0.0.1',
                'port': 5432,
                'user': 'sm_user',
                'password': 'secret',
                'name': 'tenon',
            },
            'redis': {'host': '127.0.0.1', 'port': 6380},
            's3': {'endpoint': '127.0.0.1:9000', 'access_key': 'minio', 'secret_key': 'secret', 'bucket': 'tenon'},
            'tdengine': {'url': 'http://127.0.0.1:6041', 'user': 'root', 'password': 'taosdata', 'database': 'tenon'},
        }, format='json', REMOTE_ADDR='203.0.113.10', HTTP_X_INSTALL_TOKEN=token)

        self.assertEqual(resp.status_code, 200)
        # 目标不再被 INSTALL_NETWORK_TARGET_UNSAFE 拦截；连通性结果逐项返回
        # （测试环境无对应服务监听，各检查项如实报告 fail）
        self.assertNotEqual(resp.json().get('code'), 'INSTALL_NETWORK_TARGET_UNSAFE')
        self.assertEqual(len(resp.json()['data']), 4)

    def test_check_env_rejects_get(self):
        """验证检测接口拒绝 GET 方法并返回 405。"""
        resp = self.client.get('/api/install/check-env')
        self.assertEqual(resp.status_code, 405)


class InstallValidateAdminAPITests(InstallConfigFileIsolationMixin, BaseTestCase):
    """管理员校验接口 ``/api/install/validate/admin`` 的测试。"""

    def setUp(self):
        """清理安装标记以确保校验接口可访问。"""
        super().setUp()
        Settings.objects.filter(key='system.installed').delete()

    def test_validate_admin_success(self):
        """验证合法管理员参数返回 200。"""
        resp = self.client.post('/api/install/validate/admin', {
            'username': 'admin', 'password': 'Admin@123',
            'confirm_password': 'Admin@123', 'email': 'a@b.com', 'real_name': 'Admin',
        }, format='json')
        self.assertEqual(resp.status_code, 200)

    def test_validate_admin_weak_password(self):
        """验证弱密码返回业务失败状态 ``status=0``。"""
        resp = self.client.post('/api/install/validate/admin', {
            'username': 'admin', 'password': '123456',
            'confirm_password': '123456', 'email': 'a@b.com', 'real_name': 'Admin',
        }, format='json')
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()['status'], 0)

    def test_validate_admin_password_mismatch(self):
        """验证两次密码不一致返回业务失败状态 ``status=0``。"""
        resp = self.client.post('/api/install/validate/admin', {
            'username': 'admin', 'password': 'Admin@123',
            'confirm_password': 'Different@123', 'email': 'a@b.com', 'real_name': 'Admin',
        }, format='json')
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()['status'], 0)

    def test_validate_admin_xss_username(self):
        """验证包含 XSS 载荷的用户名在序列化阶段返回 400。"""
        resp = self.client.post('/api/install/validate/admin', {
            'username': '<script>alert(1)</script>', 'password': 'Admin@123',
            'confirm_password': 'Admin@123', 'email': 'a@b.com', 'real_name': 'Admin',
        }, format='json')
        self.assertEqual(resp.status_code, 400)


class InstallValidateBasicConfigAPITests(InstallConfigFileIsolationMixin, BaseTestCase):
    """基础站点配置校验接口 ``/api/install/validate/basic-config`` 的测试。"""

    def setUp(self):
        """清理安装标记以确保校验接口可访问。"""
        super().setUp()
        Settings.objects.filter(key='system.installed').delete()

    def test_validate_basic_success(self):
        """验证合法站点配置返回 200。"""
        resp = self.client.post('/api/install/validate/basic-config', {
            'website_name': '测试站点', 'website_url': 'https://example.com',
        }, format='json')
        self.assertEqual(resp.status_code, 200)

    def test_validate_basic_xss_name(self):
        """验证包含 XSS 载荷的站点名称返回业务失败状态 ``status=0``。"""
        resp = self.client.post('/api/install/validate/basic-config', {
            'website_name': '<script>alert(1)</script>', 'website_url': '',
        }, format='json')
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()['status'], 0)


class InstallCompleteAPITests(InstallConfigFileIsolationMixin, BaseTestCase):
    """完成安装接口 ``/api/install/complete`` 的集成测试。"""

    def setUp(self):
        """重置安装与用户权限数据并构造合法请求载荷。"""
        super().setUp()
        Settings.objects.filter(key='system.installed').delete()
        UserGroupMembership.objects.all().delete()
        PermissionGroup.objects.all().delete()
        PermissionCode.objects.all().delete()
        User.objects.all().delete()

        self.valid_payload = {
            'admin': {
                'username': 'admin', 'password': 'Admin@123',
                'email': 'admin@test.com', 'real_name': '管理员',
            },
            'basic': {'website_name': '测试站点', 'website_url': 'https://example.com'},
            'security': {
                'password_level': 2, 'force_otp_bind': False,
                'login_error_count': 5, 'login_expiry': 1,
                'auth_code_length': 8, 'auth_code_timeout': 5,
                'auth_code_resend_interval': 60,
            },
            'external': {},
            'redis': self.install_redis_fixture(),
        }

    def test_complete_success(self):
        """验证合法载荷可完成安装并可正确恢复夹具运行时设置。"""
        resp = self.client.post('/api/install/complete', self.valid_payload, format='json')
        self.assertEqual(resp.status_code, 200, resp.json().get('msg', ''))
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertTrue(Settings.objects.filter(key='system.installed').exists())
        live = parse_redis_url(settings.CACHES["default"]["LOCATION"])
        expected = self.valid_payload["redis"]
        self.assertEqual((live.host, live.port, live.db),
                         (expected["host"], expected["port"], expected["db"]))
        self._restore_install_runtime_services()
        self.assertEqual(settings.CACHES, self._install_service_settings["CACHES"])
        self.assertEqual(settings.CHANNEL_LAYERS, self._install_service_settings["CHANNEL_LAYERS"])

    def test_complete_without_optional_security_block(self):
        """security 为可选字段：前端省略安全设置块时不得 500（裸索引 KeyError 回归）。"""
        payload = {k: v for k, v in self.valid_payload.items() if k != 'security'}
        resp = self.client.post('/api/install/complete', payload, format='json')
        self.assertEqual(resp.status_code, 200, resp.json().get('msg', ''))
        self.assertEqual(resp.json()['status'], 1)
        self.assertTrue(Settings.objects.filter(key='system.installed').exists())

    def test_complete_already_installed(self):
        """验证系统已安装时完成接口返回 403。"""
        Settings.objects.create(key='system.installed', value='true')
        resp = self.client.post('/api/install/complete', self.valid_payload, format='json')
        self.assertEqual(resp.status_code, 403)

    def test_complete_missing_admin(self):
        """验证缺少 ``admin`` 块时返回 400。"""
        payload = {**self.valid_payload, 'admin': None}
        resp = self.client.post('/api/install/complete', payload, format='json')
        self.assertEqual(resp.status_code, 400)

    def test_complete_missing_basic(self):
        """验证缺少 ``basic`` 块时返回 400。"""
        payload = {**self.valid_payload, 'basic': None}
        resp = self.client.post('/api/install/complete', payload, format='json')
        self.assertEqual(resp.status_code, 400)

    def test_complete_invalid_admin(self):
        """验证无效管理员密码时完成接口返回业务失败状态 ``status=0``。"""
        payload = {**self.valid_payload}
        payload['admin'] = {**payload['admin'], 'password': '123'}
        resp = self.client.post('/api/install/complete', payload, format='json')
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()['status'], 0)

    def test_complete_malformed_json(self):
        """验证非法 JSON 请求体返回 400。"""
        resp = self.client.post('/api/install/complete', data='not json',
                                content_type='application/json')
        self.assertEqual(resp.status_code, 400)

    def test_complete_empty_body(self):
        """验证空请求体返回 400。"""
        resp = self.client.post('/api/install/complete', data='',
                                content_type='application/json')
        self.assertEqual(resp.status_code, 400)


class InstallTestEmailAPITests(InstallConfigFileIsolationMixin, BaseTestCase):
    """邮件测试接口 ``/api/install/test-email`` 的测试。"""

    def setUp(self):
        """清理安装标记以确保测试邮件接口可访问。"""
        super().setUp()
        Settings.objects.filter(key='system.installed').delete()

    @patch('smtplib.SMTP_SSL')
    def test_email_success(self, mock_smtp_class):
        """验证携带有效安装令牌且 SMTP 成功时返回 200。

        Args:
            mock_smtp_class: Mock 后的 ``smtplib.SMTP_SSL`` 类。
        """
        mock_smtp = MagicMock()
        mock_smtp_class.return_value = mock_smtp
        resp = self.client.post('/api/install/test-email', {
            'email_host': 'smtp.test.com', 'email_port': 465,
            'email_username': 'user', 'email_password': 'pass',
            'email_ssl': True, 'email_from_address': 'a@b.com',
            'email_from_name': 'Test', 'test_recipient': 'test@test.com',
        }, format='json', **self.install_token_header())
        self.assertEqual(resp.status_code, 200)

    @patch('smtplib.SMTP_SSL', side_effect=ConnectionRefusedError)
    def test_email_fail(self, mock_smtp_class):
        """验证 SMTP 连接失败时返回业务失败状态 ``status=0``。

        Args:
            mock_smtp_class: Mock 后的 ``smtplib.SMTP_SSL`` 类。
        """
        resp = self.client.post('/api/install/test-email', {
            'email_host': 'smtp.test.com', 'email_port': 465,
            'email_username': 'user', 'email_password': 'pass',
            'email_ssl': True, 'test_recipient': 'test@test.com',
        }, format='json', **self.install_token_header())
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()['status'], 0)

    def test_email_requires_install_token(self):
        """验证缺少安装会话令牌时测试邮件接口返回 403。"""
        resp = self.client.post('/api/install/test-email', {
            'email_host': 'smtp.test.com', 'email_port': 465,
            'email_username': 'user', 'email_password': 'pass',
            'email_ssl': True, 'test_recipient': 'test@test.com',
        }, format='json')

        self.assertEqual(resp.status_code, 403)
        self.assertEqual(resp.json()['code'], 'INSTALL_TOKEN_INVALID')


class InstallSecurityTests(InstallConfigFileIsolationMixin, BaseTestCase):
    """安装接口安全边界与安装后封锁策略的测试。"""

    def setUp(self):
        """清理安装标记以初始化用例环境。"""
        super().setUp()
        Settings.objects.filter(key='system.installed').delete()

    def test_all_write_apis_blocked_when_installed(self):
        """验证系统安装完成后所有写入类安装接口均返回 403。"""
        Settings.objects.create(key='system.installed', value='true')
        blocked_urls = [
            '/api/install/validate/admin',
            '/api/install/validate/basic-config',
            '/api/install/validate/database',
            '/api/install/validate/redis',
            '/api/install/validate/security',
            '/api/install/validate/external-services',
            '/api/install/test-email',
            '/api/install/complete',
        ]
        for url in blocked_urls:
            resp = self.client.post(url, {}, format='json')
            self.assertEqual(resp.status_code, 403,
                             f"URL {url} returned {resp.status_code}")

    def test_check_env_blocked_when_installed(self):
        """验证系统已安装时环境检测接口返回 403。"""
        Settings.objects.create(key='system.installed', value='true')
        resp = self.client.post('/api/install/check-env', {}, format='json')
        self.assertEqual(resp.status_code, 403)

    def test_install_prefill_blocked_when_installed(self):
        """验证系统已安装时初始表单预填接口返回 403。"""
        Settings.objects.create(key='system.installed', value='true')
        resp = self.client.get('/api/install/initial-data')
        self.assertEqual(resp.status_code, 403)

    def test_status_always_accessible(self):
        """验证系统已安装后状态查询接口仍可正常访问。"""
        Settings.objects.create(key='system.installed', value='true')
        resp = self.client.get('/api/install/status')
        self.assertEqual(resp.status_code, 200)

    @patch('src.apps.install.api.install_state.read_config')
    @patch('src.apps.install.api.install_state.Settings.objects')
    def test_status_uses_config_file_when_database_check_fails(self, mock_objects, mock_config):
        """验证数据库查询失败时状态接口会回退读取配置文件。

        Args:
            mock_objects: Mock 后的 ``Settings.objects`` 管理器。
            mock_config: Mock 后的 ``read_config`` 函数。
        """
        mock_objects.filter.side_effect = RuntimeError('database unavailable')
        mock_config.return_value = InstallConfig(installed=True)
        resp = self.client.get('/api/install/status')
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(resp.json()['data']['installed'])

    @patch('src.apps.install.api.install_state.read_config')
    @patch('src.apps.install.api.install_state.Settings.objects')
    def test_check_env_blocked_by_config_file_when_database_check_fails(self, mock_objects, mock_config):
        """验证数据库查询失败但配置文件已标记安装时检测接口返回 403。

        Args:
            mock_objects: Mock 后的 ``Settings.objects`` 管理器。
            mock_config: Mock 后的 ``read_config`` 函数。
        """
        mock_objects.filter.side_effect = RuntimeError('database unavailable')
        mock_config.return_value = InstallConfig(installed=True)
        resp = self.client.post('/api/install/check-env', {}, format='json')
        self.assertEqual(resp.status_code, 403)

    def test_xss_in_username(self):
        """验证用户名包含 XSS 脚本时返回 400。"""
        resp = self.client.post('/api/install/validate/admin', {
            'username': '<script>alert(1)</script>', 'password': 'Admin@123',
            'confirm_password': 'Admin@123', 'email': 'a@b.com', 'real_name': 'Admin',
        }, format='json')
        self.assertEqual(resp.status_code, 400)

    def test_xss_in_website_name(self):
        """验证站点名称包含 XSS 标签时返回业务失败。"""
        resp = self.client.post('/api/install/validate/basic-config', {
            'website_name': '<img onerror=alert(1) src=x>', 'website_url': '',
        }, format='json')
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()['status'], 0)

    def test_extremely_long_username(self):
        """验证超长用户名被拦截并返回 400。"""
        resp = self.client.post('/api/install/validate/admin', {
            'username': 'a' * 1000, 'password': 'Admin@123',
            'confirm_password': 'Admin@123', 'email': 'a@b.com', 'real_name': 'Admin',
        }, format='json')
        self.assertEqual(resp.status_code, 400)

    def test_malformed_json(self):
        """验证格式错误的 JSON 请求返回 400。"""
        resp = self.client.post('/api/install/validate/admin',
                                data='not json', content_type='application/json')
        self.assertEqual(resp.status_code, 400)

    def test_empty_body(self):
        """验证空请求体返回 400。"""
        resp = self.client.post('/api/install/validate/admin',
                                data='', content_type='application/json')
        self.assertEqual(resp.status_code, 400)


class InstallProgressStreamSSETests(InstallConfigFileIsolationMixin, TestCase):
    """安装进度 SSE 端点：未安装匿名可达，已安装拒绝。"""

    def setUp(self):
        """创建匿名客户端用于验证安装前 SSE 端点访问控制。"""
        super().setUp()
        self.anonymous_client = Client()

    def test_stream_accessible_anonymously_when_not_installed(self):
        """验证系统未安装时匿名请求可建立 SSE 流响应。"""
        response = self.anonymous_client.get('/api/install/stream/sse')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response['Content-Type'], 'text/event-stream')
        # 不消费流式 body，避免在测试中阻塞在心跳迭代器上。
        self.assertTrue(response.streaming)

    def test_stream_rejected_when_installed(self):
        """验证系统已安装后 SSE 端点拒绝访问并返回 403。"""
        Settings.objects.create(key='system.installed', value='true')
        response = self.anonymous_client.get('/api/install/stream/sse')
        self.assertEqual(response.status_code, 403)

    def test_stream_requires_whitelisted_path_exact_match(self):
        """白名单为精确匹配，路径变体不得放行到视图之外。"""
        response = self.anonymous_client.get('/api/install/stream/sse/extra')
        # 匿名请求可能先被认证层拦下（401），也可能直接判为不存在（404）；
        # 关键是不放行到视图，具体状态码不影响安全结论。
        self.assertIn(response.status_code, (401, 403, 404))


class InstallE2ETests(InstallConfigFileIsolationMixin, BaseTestCase):
    """安装向导端到端 HTTP 流程测试。"""

    def setUp(self):
        """清理安装标记与用户数据以模拟全新安装。"""
        super().setUp()
        Settings.objects.filter(key='system.installed').delete()
        User.objects.all().delete()

    def test_full_install_flow(self):
        """验证从状态查询到完成安装的完整向导接口链路。"""
        resp = self.client.get('/api/install/status')
        self.assertFalse(resp.json()['data']['installed'])

        resp = self.client.post('/api/install/check-env', {
            'database': {'type': 'sqlite'},
            'redis': {},
            's3': {},
            'tdengine': {},
        }, format='json', **self.install_token_header())
        self.assertEqual(resp.status_code, 200)

        resp = self.client.post('/api/install/validate/admin', {
            'username': 'admin', 'password': 'Admin@123',
            'confirm_password': 'Admin@123', 'email': 'admin@test.com', 'real_name': '管理员',
        }, format='json')
        self.assertEqual(resp.status_code, 200)

        resp = self.client.post('/api/install/validate/basic-config', {
            'website_name': '测试站点', 'website_url': 'https://example.com',
        }, format='json')
        self.assertEqual(resp.status_code, 200)

        resp = self.client.post('/api/install/validate/security', {
            'password_level': 2, 'force_otp_bind': False,
            'login_error_count': 5, 'login_expiry': 1,
            'auth_code_length': 8, 'auth_code_timeout': 5,
            'auth_code_resend_interval': 60,
        }, format='json')
        self.assertEqual(resp.status_code, 200)

        resp = self.client.post('/api/install/validate/external-services', {}, format='json')
        self.assertEqual(resp.status_code, 200)

        resp = self.client.post('/api/install/complete', {
            'redis': self.install_redis_fixture(),
            'admin': {
                'username': 'admin', 'password': 'Admin@123',
                'email': 'admin@test.com', 'real_name': '管理员',
            },
            'basic': {'website_name': '测试站点', 'website_url': 'https://example.com'},
            'security': {
                'password_level': 2, 'force_otp_bind': False,
                'login_error_count': 5, 'login_expiry': 1,
                'auth_code_length': 8, 'auth_code_timeout': 5,
                'auth_code_resend_interval': 60,
            },
            'external': {},
        }, format='json')
        self.assertEqual(resp.status_code, 200, resp.json().get('msg', ''))

        self.assertTrue(Settings.objects.filter(key='system.installed').exists())
        admin = User.objects.get(userName='admin')
        self.assertEqual(admin.email, 'admin@test.com')
        expected_permissions = ModuleManifestRegistry().permission_codes()
        actual_permissions = set(PermissionCode.objects.values_list('code', flat=True))
        self.assertTrue(expected_permissions.issubset(actual_permissions))
        self.assertEqual(PermissionGroup.objects.filter(builtin=True).count(), len(DEFAULT_GROUPS))
        self.assertTrue(
            UserGroupMembership.objects.filter(user=admin, group__key='super_admin').exists()
        )

        resp = self.client.get('/api/install/status')
        self.assertTrue(resp.json()['data']['installed'])

    def test_cannot_install_twice(self):
        """验证首次安装完成后第二次提交会返回 403 且不会创建新管理员。"""
        resp = self.client.post('/api/install/complete', {
            'redis': self.install_redis_fixture(),
            'admin': {
                'username': 'admin', 'password': 'Admin@123',
                'email': 'admin@test.com', 'real_name': '管理员',
            },
            'basic': {'website_name': '测试站点', 'website_url': ''},
            'security': {}, 'external': {},
        }, format='json')
        self.assertEqual(resp.status_code, 200, resp.json().get('msg', ''))

        resp = self.client.post('/api/install/complete', {
            'redis': self.install_redis_fixture(),
            'admin': {
                'username': 'admin2', 'password': 'Admin@123',
                'email': 'admin2@test.com', 'real_name': '管理员2',
            },
            'basic': {'website_name': '测试站点2', 'website_url': ''},
            'security': {}, 'external': {},
        }, format='json')
        self.assertEqual(resp.status_code, 403)
        self.assertEqual(User.objects.filter(userName='admin2').count(), 0)

    @patch('smtplib.SMTP_SSL')
    def test_install_with_email_test(self, mock_smtp_class):
        """验证包含邮件连通性测试的端到端安装流程。

        Args:
            mock_smtp_class: Mock 后的 ``smtplib.SMTP_SSL`` 类。
        """
        mock_smtp = MagicMock()
        mock_smtp_class.return_value = mock_smtp

        resp = self.client.post('/api/install/test-email', {
            'email_host': 'smtp.test.com', 'email_port': 465,
            'email_username': 'user', 'email_password': 'pass',
            'email_ssl': True, 'email_from_address': 'a@b.com',
            'email_from_name': 'Test', 'test_recipient': 'test@test.com',
        }, format='json', **self.install_token_header())
        self.assertEqual(resp.status_code, 200)

        resp = self.client.post('/api/install/complete', {
            'redis': self.install_redis_fixture(),
            'admin': {
                'username': 'admin', 'password': 'Admin@123',
                'email': 'admin@test.com', 'real_name': '管理员',
            },
            'basic': {'website_name': '测试站点', 'website_url': ''},
            'security': {},
            'external': {
                'email_host': 'smtp.test.com', 'email_port': 465,
                'email_username': 'user', 'email_password': 'pass',
                'email_ssl': True, 'email_from_address': 'a@b.com',
                'email_from_name': 'Test',
            },
        }, format='json')
        self.assertEqual(resp.status_code, 200, resp.json().get('msg', ''))


class SystemSyncStateTests(TransactionTestCase):
    """启动同步服务：增量补码、适配器自举、默认数据补种与首装语义隔离。"""

    def _sync(self):
        """调用系统状态启动同步服务并返回同步统计结果。

        Returns:
            ``SystemSyncResult`` 同步统计对象。
        """
        from src.apps.install.services.system_sync import sync_system_state
        return sync_system_state()

    def test_sync_seeds_defaults_and_is_idempotent(self):
        """验证启动同步会播种默认数据且重复执行保持幂等。"""
        from src.apps.plugin.models import Plugin

        created_first = self._sync()
        self.assertGreaterEqual(created_first.playbook_templates_created, 1)
        self.assertTrue(created_first.docker_hub_account_ensured)

        created_second = self._sync()
        # 模板与默认账户按 get_or_create 幂等，重复同步不再新建
        self.assertEqual(created_second.playbook_templates_created, 0)
        # 内置认证适配器终态始终为启用（清单同步存在未审批复位路径，
        # 由自举步骤在同一次同步内恢复，与既有生产行为一致）
        for plugin in Plugin.objects.filter(name__in={'2fa-totp', 'captcha-traditional'}):
            self.assertEqual(plugin.status, 'enabled', plugin.name)

    def test_gateway_terminal_records_dir_is_chowned_for_gateway_uid(self):
        """共享卷上的终端记录目录必须归属网关 UID，否则非 root 网关无法写回放文件。"""
        import tempfile
        from src.apps.install.services import system_sync

        with tempfile.TemporaryDirectory() as tmp:
            records_dir = Path(tmp) / "terminal_session_record"
            records_dir.mkdir()
            calls = []
            with (
                patch.object(system_sync.os, "geteuid", return_value=0),
                patch.object(
                    system_sync.os,
                    "chown",
                    side_effect=lambda path, uid, gid: calls.append(("chown", path, uid, gid)),
                ),
                patch.object(
                    system_sync.os,
                    "chmod",
                    side_effect=lambda path, mode: calls.append(("chmod", path, mode)),
                ),
                override_settings(DATA_DIR=tmp),
            ):
                system_sync._align_gateway_terminal_records_dir()

        self.assertIn(("chown", records_dir, 65532, 65532), calls)
        self.assertIn(("chmod", records_dir, 0o750), calls)

    def test_sync_purges_retired_setting_rows(self):
        """启动同步必须清掉已退役配置项的存量行，且重复执行幂等。"""
        Settings.objects.update_or_create(
            key='base.server_token',
            defaults={'value': 'legacy_shared_secret'},
        )
        Settings.objects.update_or_create(
            key='base.website_name',
            defaults={'value': '同步保留站点'},
        )

        self._sync()

        self.assertFalse(Settings.objects.filter(key='base.server_token').exists())
        # 未声明为退役的键不受影响
        self.assertEqual(
            Settings.objects.get(key='base.website_name').value,
            '同步保留站点',
        )

        self._sync()
        self.assertFalse(Settings.objects.filter(key='base.server_token').exists())

    def test_sync_does_not_touch_first_install_semantics(self):
        """验证启动同步不会创建管理员或写入安装完成标记。"""
        from src.apps.group.playbook.models import CommandTemplate
        from src.apps.container_image.models import DockerRegistryAccount

        self._sync()

        # 启动同步不建管理员、不写安装标记
        self.assertFalse(User.objects.filter(userName='admin').exists())
        self.assertFalse(Settings.objects.filter(key='system.installed').exists())
        # 默认数据已就绪
        self.assertTrue(CommandTemplate.objects.exists())
        self.assertTrue(DockerRegistryAccount.objects.filter(is_default=True).exists())

    def test_sync_enables_builtin_auth_adapters_from_real_manifests(self):
        """真实插件清单下，信任清单内声明 bootstrap_auth_adapter 的插件被启用。"""
        from src.apps.plugin.models import Plugin

        self._sync()

        builtin_ids = {'2fa-totp', 'captcha-traditional'}
        plugins = Plugin.objects.filter(name__in=builtin_ids)
        if not plugins.exists():
            self.skipTest('本地插件目录未包含内置认证适配器清单')
        for plugin in plugins:
            self.assertEqual(plugin.status, 'enabled', plugin.name)
            self.assertTrue(plugin.sandbox_confirmed, plugin.name)


class InstallRuntimeConfigDataclassTests(InstallConfigFileIsolationMixin, SimpleTestCase):
    """安装配置 dataclass 读写与初始表单脱敏的单元测试。"""

    def test_read_config_returns_typed_dataclass(self):
        """验证读取配置文件返回类型化的 ``InstallConfig`` dataclass。"""
        CONFIG_FILE.write_text(json.dumps({
            'database': {
                'type': 'postgresql',
                'host': 'db.example.test',
                'port': 5432,
                'user': 'tenon',
                'password': 'secret',
                'name': 'tenon',
                'prefix': 'sm_',
            },
            'redis': {
                'host': 'redis.example.test',
                'port': 6380,
                'password': 'redis-secret',
                'db': 3,
            },
            'installed': True,
        }), encoding='utf-8')

        config = read_config()

        self.assertTrue(is_dataclass(config))
        self.assertIsInstance(config, InstallConfig)
        self.assertEqual(config.database.host, 'db.example.test')
        self.assertEqual(config.database.port, 5432)
        self.assertEqual(config.redis.db, 3)

    def test_write_config_serializes_typed_dataclass(self):
        """验证写入 dataclass 会加密敏感字段并在回读时正确解密。"""
        write_config(InstallConfig(
            database=DatabaseConfig(
                type='postgresql',
                host='db.example.test',
                port=5432,
                user='tenon',
                password='secret',
                name='tenon',
                prefix='sm_',
                url='postgres://tenon:secret@db.example.test:5432/tenon',
            ),
            redis=RedisConfig(host='redis.example.test', port=6380, db=2),
            installed=True,
        ))

        payload = json.loads(CONFIG_FILE.read_text(encoding='utf-8'))
        self.assertEqual(payload['database']['type'], 'postgresql')
        self.assertEqual(payload['database']['host'], 'db.example.test')
        self.assertIsInstance(payload['database']['password'], dict)
        self.assertEqual(payload['database']['password'][ENCRYPTED_VALUE_MARKER], ENCRYPTED_VALUE_VERSION)
        self.assertIsInstance(payload['database']['url'], dict)
        raw_database_payload = json.dumps(payload['database'], ensure_ascii=False)
        self.assertNotIn('"password": "secret"', raw_database_payload)
        self.assertNotIn('tenon:secret@', raw_database_payload)
        self.assertEqual(payload['redis']['port'], 6380)
        self.assertTrue(payload['installed'])

        config = read_config()
        self.assertEqual(config.database.password, 'secret')

    @patch.dict(os.environ, {
        'DATABASE_URL': 'postgres://env_user:env_secret@env-db.example.test:5432/env_db',
        'REDIS_URL': 'redis://:env-redis@env-redis.example.test:6380/4',
    }, clear=False)
    def test_initial_form_data_keeps_env_defaults_when_config_file_has_no_section(self):
        """验证配置文件缺少对应配置节时回退环境变量默认值且敏感字段已脱敏。"""
        from src.apps.install.api.config_manager import get_initial_form_data

        CONFIG_FILE.write_text(json.dumps({'installed': False}), encoding='utf-8')

        data = get_initial_form_data()

        self.assertEqual(data['database']['type'], 'postgresql')
        self.assertEqual(data['database']['host'], 'env-db.example.test')
        self.assertEqual(data['database']['name'], 'env_db')
        self.assertEqual(data['database']['password'], '')
        self.assertEqual(data['database']['url'], '')
        self.assertEqual(data['redis']['host'], 'env-redis.example.test')
        self.assertEqual(data['redis']['db'], 4)
        self.assertEqual(data['redis']['password'], '')
        self.assertEqual(data['redis']['url'], '')
        self.assertEqual(data['s3']['secret_key'], '')
        self.assertEqual(data['tdengine']['password'], '')
        self.assertEqual(data['container_registry']['password'], '')
