#!/usr/bin/env python
"""Django's command-line utility for administrative tasks."""
import argparse
import os
import subprocess
import sys
import types
from src.apps.plugin.core.python_paths import register_plugin_python_paths
from src.util.logger import Log


def _install_cgi_compat() -> None:
    if 'cgi' in sys.modules:
        return

    def parse_header(line: str):
        parts = []
        buf = []
        in_quotes = False
        escape = False
        for char in line:
            if escape:
                buf.append(char)
                escape = False
                continue
            if char == '\\' and in_quotes:
                escape = True
                continue
            if char == '"':
                in_quotes = not in_quotes
                buf.append(char)
                continue
            if char == ';' and not in_quotes:
                parts.append(''.join(buf).strip())
                buf = []
                continue
            buf.append(char)
        parts.append(''.join(buf).strip())

        key = parts[0] if parts else ''
        params = {}
        for item in parts[1:]:
            if '=' not in item:
                continue
            name, value = item.split('=', 1)
            name = name.strip().lower()
            value = value.strip()
            if len(value) >= 2 and value[0] == value[-1] == '"':
                value = value[1:-1].replace(r'\"', '"').replace(r'\\', '\\')
            params[name] = value
        return key, params

    module = types.ModuleType('cgi')
    module.parse_header = parse_header
    sys.modules['cgi'] = module


def _prepare_runserver_environment() -> None:
    os.environ.setdefault('DEBUG', 'True')


def main():
    """Run administrative tasks."""
    os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'Tenon.settings')
    _install_cgi_compat()
    register_plugin_python_paths()
    
    # Skip ready() DB access during migrations
    if len(sys.argv) > 1 and sys.argv[1] in ('migrate', 'makemigrations', 'showmigrations'):
        os.environ['SKIP_READY_DB_ACCESS'] = '1'
    
    try:
        from django.core.management import execute_from_command_line
    except ImportError as exc:
        raise ImportError(
            "Couldn't import Django. Are you sure it's installed and "
            "available on your PYTHONPATH environment variable? Did you "
            "forget to activate a virtual environment?"
        ) from exc
    execute_from_command_line(sys.argv)


def _run_manage_command(*args):
    env = os.environ.copy()
    env['DJANGO_AUTO_MIGRATING'] = '1'
    cmd = [sys.executable, os.path.abspath(__file__), *args]
    Log.debug(f"Running management command: {' '.join(args)}")
    try:
        subprocess.run(cmd, env=env, check=True)
    except subprocess.CalledProcessError as exc:
        Log.error(f"管理命令执行失败: {' '.join(args)} (exit={exc.returncode})")
        raise


def _run_startup_migrations(first_run: bool = False):
    try:
        if first_run:
            _run_manage_command('makemigrations', '--skip-checks')
            _run_manage_command('migrate', '--skip-checks')
        else:
            _run_manage_command('makemigrations', '--noinput', '--skip-checks')
            _run_manage_command('migrate', '--noinput', '--skip-checks')
    except subprocess.CalledProcessError as exc:
        sys.exit(exc.returncode or 1)


def _light_admin_command_args(argv):
    try:
        admin_index = argv.index('admin')
    except ValueError:
        return None
    tokens = []
    json_output = False
    for token in argv[admin_index + 1:]:
        if token == '--json':
            json_output = True
            continue
        tokens.append(token)
    if len(tokens) <= 1:
        return None
    resource = tokens[0]
    action = tokens[1]
    if (resource, action) not in {
        ('users', 'list'),
        ('users', 'get'),
        ('roles', 'list'),
        ('roles', 'get'),
        ('permissions', 'list'),
    }:
        return None
    return tokens, json_output


def _run_light_admin_command(argv, *, json_output: bool = False):
    from src.apps.command_tool.light_admin_cli import (
        LightAdminCLIError,
        execute_light_admin_command,
        format_light_admin_command_result,
    )

    try:
        result = execute_light_admin_command(argv)
    except LightAdminCLIError as exc:
        print(str(exc), file=sys.stderr)
        return 1

    result = dict(result or {})
    ordered_result = {
        'ok': True,
        'resource': argv[0] if argv else '',
        'action': argv[1] if len(argv) > 1 else '',
    }
    ordered_result.update(result)
    print(format_light_admin_command_result(ordered_result, json_output=json_output))
    return 0


def _admin_help_requested(argv):
    try:
        admin_index = argv.index('admin')
    except ValueError:
        return False
    return any(token in ('-h', '--help') for token in argv[admin_index + 1:])


def _run_admin_help(argv):
    from src.apps.command_tool.admin_parser import build_admin_parser

    parser = argparse.ArgumentParser(
        prog=f"{os.path.basename(argv[0])} admin",
        description="Server Manager Admin CLI",
    )
    build_admin_parser(parser)
    try:
        parser.parse_args(argv[argv.index('admin') + 1:])
    except SystemExit as exc:
        return exc.code or 0
    return 0


if __name__ == '__main__':
    if 'admin' in sys.argv[1:]:
        if _admin_help_requested(sys.argv):
            sys.exit(_run_admin_help(sys.argv))
        os.environ.setdefault('SKIP_READY_DB_ACCESS', '1')
        light_args = _light_admin_command_args(sys.argv)
        if light_args is not None:
            light_argv, light_json_output = light_args
            sys.exit(_run_light_admin_command(light_argv, json_output=light_json_output))
    if 'runserver' in sys.argv and not os.environ.get('DJANGO_AUTO_MIGRATING'):
        _prepare_runserver_environment()
        os.environ['DJANGO_AUTO_MIGRATING'] = '1'
        # 启动前环境检查须在迁移子进程重入链外执行：本进程 argv 含 runserver，
        # 子进程的 migrate argv 不含，SKIP 开关与预检互不干扰；失败即 sys.exit。
        _run_manage_command('check_environment')
        Log.info('Applying database migrations...')
        _run_startup_migrations()
        # 迁移后续执行一次与生产 entrypoint 同款的系统状态同步（幂等增量）。
        # daphne 在 INSTALLED_APPS 中先于 apps.workers 注册，管理命令解析
        # ("get_commands()") 中先注册者最终胜出，故 apps.workers 曾提供的
        # runserver 覆盖类永远不会接管；dev 启动链路实际经由
        # Tenon/asgi.py 模块级引导完成。这里 fail-fast（对齐生产
        # docker-entrypoint.sh 的语义），asgi 模块级同步则继续作为
        # daphne 直连启动（不经 manage.py 包装）时的进程内双保险。
        Log.info('Syncing system state...')
        try:
            _run_manage_command(
                'shell', '-c',
                'from src.apps.install.services.system_sync import sync_system_state; sync_system_state()',
            )
        except subprocess.CalledProcessError as exc:
            sys.exit(exc.returncode or 1)
    if not os.path.exists("data"):
        os.mkdir("data")
    if 'admin' not in sys.argv[1:]:
        print("""
前端：https://github.com/skyfsj/Tenon-UI
后端：https://github.com/skyfsj/Tenon
节点：https://github.com/skyfsj/Tenon-Node""")
    main()
