"""为本地代码部署播种面板管理员账户与系统状态。

初始化本地 SQLite 面板数据库，创建或校验 admin 凭据文件，并同步
系统状态，使本地 Gitea 代码部署具备可用的管理员入口。
"""
from __future__ import annotations

import json
import os
import secrets
from pathlib import Path

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'gitea_local_panel_settings')
os.environ.setdefault('SKIP_READY_DB_ACCESS', '1')
os.environ.setdefault('TENON_WORKER_MODE', 'disabled')


def seed_local_admin(session_path, *, existing_user, seed_user):
    """创建或校验本地 admin 凭据文件并播种管理员用户。

    Args:
        session_path: 凭据文件路径，不得为符号链接。
        existing_user: 已存在的 admin 用户对象，不存在时为 None。
        seed_user: 播种管理员用户的回调函数。

    Raises:
        RuntimeError: 凭据文件为符号链接、内容非法、与现有用户不一致，
            或管理员已存在但凭据缺失时抛出。
    """
    from src.util.passwordUtils import verify_password

    if session_path.is_symlink():
        raise RuntimeError('Refusing a symlink credential file')
    if session_path.exists():
        credentials = json.loads(session_path.read_text())
        if (type(credentials) is not dict or set(credentials) != {'name', 'password'}
                or credentials['name'] != 'admin' or type(credentials['password']) is not str
                or len(credentials['password']) < 32):
            raise RuntimeError('Invalid local credential file')
    else:
        if existing_user is not None:
            raise RuntimeError('Local administrator exists but credentials are missing; recover explicitly before seeding')
        credentials = {'name': 'admin', 'password': secrets.token_urlsafe(32)}
        descriptor = os.open(session_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, 'w') as stream:
            json.dump(credentials, stream)
            stream.flush()
            os.fsync(stream.fileno())
    if existing_user is not None and not verify_password(existing_user.password, credentials['password'], existing_user.passwordSalt):
        raise RuntimeError('Local administrator and credential file differ; refusing to replace either')
    seed_user(username='admin', raw_password=credentials['password'], real_name='代码管理员',
              email='code-admin@users.invalid', is_new_user=False, sync_permissions=True)


def main() -> None:
    """迁移本地数据库、播种管理员并同步系统状态。

    Raises:
        RuntimeError: 当前数据库并非本地面板数据库时拒绝播种并抛出。
    """
    import django
    django.setup()
    from django.core.management import call_command
    from django.conf import settings
    from src.apps.install.services.seed import seed_admin_user
    from src.apps.install.services.system_sync import sync_system_state
    from src.apps.user_manager.models import User

    root = next(p for p in Path(__file__).resolve().parents if (p / "manage.py").is_file())
    local = root / 'data' / 'gitea-code-local'
    expected_database = local / 'panel.sqlite3'
    if Path(settings.DATABASES['default']['NAME']).resolve() != expected_database.resolve():
        raise RuntimeError('Refusing to seed a non-local database')
    call_command('migrate', interactive=False, verbosity=0)
    seed_local_admin(local / 'session.json.local', existing_user=User.objects.filter(userName='admin').first(),
                     seed_user=seed_admin_user)
    sync_system_state()
    print('Local code Panel initialized; credentials remain in data/gitea-code-local/session.json.local')


if __name__ == '__main__':
    main()
