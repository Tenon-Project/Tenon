"""
命令行安装命令 — 与 Web 安装流程共用同一安装管线，支持 JSON 配置导入。

用法：
  python manage.py install                                # 交互式安装
  python manage.py install --config install.json          # 从 JSON 文件导入
  python manage.py install --config install.json --force  # 强制重新安装
"""
import json
import re
import sys
from pathlib import Path

from django.core.management.base import BaseCommand

from src.apps.install.api.config_manager import CONFIG_FILE
from src.apps.install.api.initializer import execute_installation
from src.apps.install.api.install_state import INSTALL_MARKER, is_system_installed
from src.apps.setting.models import Settings
from src.util.logger import Log


DEFAULT_CONFIG = {
    "database": {"type": "sqlite"},
    "redis": {"host": "localhost", "port": 6379, "db": 0},
    # 留空即降级模式：S3 未配置走本地文件系统，TDengine 未配置走主库。
    "s3": {"endpoint": "", "access_key": "rustfsadmin", "secret_key": "rustfsadmin", "bucket": "file-distribution"},
    "tdengine": {"url": "", "user": "root", "password": "taosdata", "database": "tenon"},
    "admin": {
        "username": "admin",
        "password": "123456",
        "email": "admin@localhost.com",
        "real_name": "admin",
    },
    "basic": {
        "website_name": "Tenon",
        "website_url": "",
    },
    "security": {
        "password_level": 2,
        "force_otp_bind": False,
        "login_error_count": 5,
        "login_expiry": 1,
    },
    "external": {},
}

DATABASE_TYPES = {"sqlite", "mysql", "postgresql"}
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class Command(BaseCommand):
    """通过 JSON 配置或交互式问答初始化安装 Tenon。"""

    help = '初始化安装 Tenon（与 Web 安装流程一致）'

    def add_arguments(self, parser):
        """注册 ``--config``、``--force`` 与 ``--export-example`` 选项。

        Args:
            parser: Django 管理命令参数解析器。
        """
        parser.add_argument(
            '--config',
            type=str,
            help='JSON 配置文件路径',
        )
        parser.add_argument(
            '--force',
            action='store_true',
            help='强制重新安装（清除已安装状态）',
        )
        parser.add_argument(
            '--export-example',
            type=str,
            help='导出示例配置到指定路径',
        )

    def handle(self, *args, **options):
        """执行示例导出、交互式安装或配置文件驱动的安装。

        Args:
            *args: 未使用的位置参数。
            **options: 包含 ``config``、``force`` 与 ``export_example`` 的已解析选项。

        Raises:
            SystemExit: 当安装失败时以退出码 1 退出。
        """
        if options.get('export_example'):
            self._export_example(options['export_example'])
            return

        if is_system_installed() and not options['force']:
            self.stdout.write(self.style.WARNING('系统已安装。使用 --force 强制重新安装。'))
            return

        cleared: dict[str, str] = {}
        if options['force']:
            cleared = self._clear_installed_state()
            Log.info("已清除安装状态")

        if options['config']:
            config = self._load_config_file(options['config'])
        else:
            config = self._interactive_config()

        # 执行安装：与 Web 向导共用 execute_installation 管线
        # （并发锁、InstallStep 进度、失败回滚、扩展种子行为完全一致）。
        success, msg = execute_installation(config)
        if success:
            self.stdout.write(self.style.SUCCESS(f'✓ {msg}'))
        else:
            # 强制重装失败必须把清除掉的安装痕迹写回：否则已安装系统会退化为
            # 未安装态（匿名用户可进 /install 向导）并丢失站点名。
            if options['force']:
                self._restore_installed_state(cleared)
            self.stdout.write(self.style.ERROR(f'✗ {msg}'))
            sys.exit(1)

    def _clear_installed_state(self) -> dict[str, str]:
        """清除全部会让兜底判定误认为「已安装」的痕迹，并返回被清除的备份。

        仅删 ``system.installed`` 不够：``installation_status()`` 在标记缺失
        时会回退读取 ``base.website_name``（非默认值即判已安装）与
        ``data/config.json`` 的 ``installed`` 标志。强制重装必须三处都清，
        否则 ``execute_installation`` 的第一步就会以「系统已安装」拒绝。
        站点名与配置由本次安装重新写入。

        Returns:
            ``{settings_key: value}`` 形式的被清除设置备份，供安装失败时恢复；
            ``data/config.json`` 的 installed 标志单独以
            ``_RESTORE_CONFIG_INSTALLED`` 哨兵键标记需要恢复。
        """
        backup: dict[str, str] = {}
        for key in (INSTALL_MARKER, 'base.website_name'):
            row = Settings.objects.filter(key=key).first()
            if row is not None:
                backup[key] = row.value
                Settings.objects.filter(key=key).delete()
        if CONFIG_FILE.exists():
            try:
                payload = json.loads(CONFIG_FILE.read_text(encoding='utf-8'))
            except (json.JSONDecodeError, IOError):
                payload = {}
            if payload.pop('installed', None) is not None:
                backup[self._RESTORE_CONFIG_INSTALLED] = 'true'
                CONFIG_FILE.write_text(
                    json.dumps(payload, ensure_ascii=False, indent=2),
                    encoding='utf-8',
                )
        return backup

    # 备份字典中标记 data/config.json installed 标志需要恢复的哨兵键。
    _RESTORE_CONFIG_INSTALLED = '__restore_config_installed__'

    def _restore_installed_state(self, backup: dict[str, str]) -> None:
        """把 ``_clear_installed_state`` 清除的安装痕迹写回。

        仅在强制重装失败时调用，保证系统不会停留在「未安装」中间态。

        Args:
            backup: ``_clear_installed_state`` 返回的备份映射。
        """
        try:
            for key, value in backup.items():
                if key == self._RESTORE_CONFIG_INSTALLED:
                    self._restore_config_installed_flag()
                    continue
                # 仅恢复 value：这两个 key 均由安装管线自身创建，不携带附加规则。
                Settings.objects.update_or_create(key=key, defaults={'value': value})
        except Exception as exc:
            # 恢复失败只告警：系统数据未损坏，管理员可重跑 --force 恢复。
            Log.error(f"恢复安装状态失败，请重跑 install --force: {exc}")

    def _restore_config_installed_flag(self) -> None:
        """在 ``data/config.json`` 存在时将其 ``installed`` 标志恢复为 true。"""
        if not CONFIG_FILE.exists():
            return
        try:
            payload = json.loads(CONFIG_FILE.read_text(encoding='utf-8'))
        except (json.JSONDecodeError, IOError):
            return
        payload['installed'] = True
        CONFIG_FILE.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2),
            encoding='utf-8',
        )

    def _export_example(self, path: str):
        """导出隐藏了默认密码的示例安装 JSON 配置。

        Args:
            path: 示例配置文件的目标路径。
        """
        example = DEFAULT_CONFIG.copy()
        example['admin']['password'] = 'CHANGE_ME'
        with open(path, 'w', encoding='utf-8') as f:
            json.dump(example, f, ensure_ascii=False, indent=2)
        self.stdout.write(self.style.SUCCESS(f'示例配置已导出到: {path}'))

    def _load_config_file(self, path: str) -> dict:
        """从 JSON 文件加载安装配置，并与默认配置按节浅合并。

        Args:
            path: JSON 配置文件路径。

        Returns:
            合并后的配置字典。

        Raises:
            SystemExit: 当文件不存在或 JSON 解析失败时以退出码 1 退出。
        """
        config_path = Path(path)
        if not config_path.exists():
            self.stdout.write(self.style.ERROR(f'配置文件不存在: {path}'))
            sys.exit(1)
        try:
            with open(config_path, 'r', encoding='utf-8') as f:
                config = json.load(f)
        except json.JSONDecodeError as e:
            self.stdout.write(self.style.ERROR(f'JSON 解析失败: {e}'))
            sys.exit(1)

        merged = DEFAULT_CONFIG.copy()
        for key in config:
            if key in merged and isinstance(merged[key], dict) and isinstance(config[key], dict):
                merged[key] = {**merged[key], **config[key]}
            else:
                merged[key] = config[key]

        self.stdout.write(f'已加载配置: {path}')
        return merged

    def _interactive_config(self) -> dict:
        """通过交互式问答收集安装配置。

        Returns:
            完整的安装配置字典。
        """
        self.stdout.write(self.style.MIGRATE_HEADING('\n=== Tenon 安装向导 ===\n'))

        config = DEFAULT_CONFIG.copy()

        self.stdout.write(self.style.MIGRATE_HEADING('[数据库配置]'))
        db_type = self._prompt_choice('数据库类型 (sqlite/mysql/postgresql) [sqlite]: ', 'sqlite', DATABASE_TYPES)
        config['database'] = {'type': db_type}
        if db_type != 'sqlite':
            default_port = 5432 if db_type == 'postgresql' else 3306
            config['database']['host'] = self._prompt_required('数据库主机: ', '数据库主机不能为空')
            config['database']['port'] = self._prompt_port(f'数据库端口 [{default_port}]: ', default_port)
            config['database']['user'] = self._prompt_required('数据库用户: ', '数据库用户不能为空')
            config['database']['password'] = input('数据库密码: ').strip()
            config['database']['name'] = self._prompt_required('数据库名: ', '数据库名不能为空')

        self.stdout.write(self.style.MIGRATE_HEADING('\n[Redis 配置]'))
        config['redis']['host'] = input('Redis 主机 [localhost]: ').strip() or 'localhost'
        config['redis']['port'] = self._prompt_port('Redis 端口 [6379]: ', 6379)
        redis_pwd = input('Redis 密码 (无则留空): ').strip()
        if redis_pwd:
            config['redis']['password'] = redis_pwd

        self.stdout.write(self.style.MIGRATE_HEADING('\n[管理员账户]'))
        config['admin']['username'] = self._prompt_required_with_default('用户名 [admin]: ', 'admin', '用户名不能为空')
        config['admin']['password'] = self._prompt_required('密码: ', '密码不能为空')
        config['admin']['email'] = self._prompt_email('邮箱: ')
        config['admin']['real_name'] = input('真实姓名 [admin]: ').strip() or 'admin'

        self.stdout.write(self.style.MIGRATE_HEADING('\n[站点配置]'))
        config['basic']['website_name'] = input('站点名称 [Tenon]: ').strip() or 'Tenon'

        self.stdout.write(self.style.MIGRATE_HEADING('\n[安全配置]'))
        force_otp = input('强制 OTP 绑定? (y/N): ').strip().lower()
        config['security']['force_otp_bind'] = force_otp == 'y'

        return config

    def _prompt_choice(self, prompt: str, default: str, choices: set[str]) -> str:
        """提示用户从允许的小写选项集合中进行选择。

        Args:
            prompt: 展示给用户的提示文本。
            default: 输入为空时使用的默认值。
            choices: 合法的小写选项字符串集合。

        Returns:
            校验通过的小写选项值。

        Raises:
            SystemExit: 当输入选项无效时以退出码 1 退出。
        """
        value = (input(prompt).strip() or default).lower()
        if value not in choices:
            self.stdout.write(self.style.ERROR(f"无效选项: {value}，可选值: {', '.join(sorted(choices))}"))
            sys.exit(1)
        return value

    def _prompt_port(self, prompt: str, default: int) -> int:
        """提示用户输入 1..65535 范围内的 TCP 端口号。

        Args:
            prompt: 展示给用户的提示文本。
            default: 输入为空时返回的默认端口。

        Returns:
            校验通过的整数端口号。

        Raises:
            SystemExit: 当输入不是整数或超出端口范围时以退出码 1 退出。
        """
        raw = input(prompt).strip()
        value = str(default) if raw == "" else raw
        try:
            port = int(value)
        except ValueError:
            self.stdout.write(self.style.ERROR(f"端口必须是整数: {value}"))
            sys.exit(1)
        if port < 1 or port > 65535:
            self.stdout.write(self.style.ERROR(f"端口超出范围: {port}"))
            sys.exit(1)
        return port

    def _prompt_required(self, prompt: str, message: str) -> str:
        """提示用户输入去除首尾空白后的非空字符串。

        Args:
            prompt: 展示给用户的提示文本。
            message: 输入为空时打印的错误提示。

        Returns:
            非空输入字符串。

        Raises:
            SystemExit: 当输入为空时以退出码 1 退出。
        """
        value = input(prompt).strip()
        if not value:
            self.stdout.write(self.style.ERROR(message))
            sys.exit(1)
        return value

    def _prompt_required_with_default(self, prompt: str, default: str, message: str) -> str:
        """提示用户输入非空字符串，输入为空时回退默认值。

        Args:
            prompt: 展示给用户的提示文本。
            default: 输入为空时使用的默认值。
            message: 输入与默认值均为空时打印的错误提示。

        Returns:
            非空输入字符串或默认值。

        Raises:
            SystemExit: 当解析结果为空时以退出码 1 退出。
        """
        value = input(prompt).strip() or default
        if not value:
            self.stdout.write(self.style.ERROR(message))
            sys.exit(1)
        return value

    def _prompt_email(self, prompt: str) -> str:
        """提示用户输入可选的邮箱地址并在非空时校验格式。

        Args:
            prompt: 展示给用户的提示文本。

        Returns:
            去除首尾空白的邮箱字符串或空字符串。

        Raises:
            SystemExit: 当非空输入未通过邮箱正则校验时以退出码 1 退出。
        """
        value = input(prompt).strip()
        if value and not EMAIL_RE.match(value):
            self.stdout.write(self.style.ERROR(f"邮箱格式不正确: {value}"))
            sys.exit(1)
        return value

