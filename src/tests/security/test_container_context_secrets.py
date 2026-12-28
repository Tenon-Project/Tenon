"""实际构建上下文不得携带本机数据库与私有验收材料。"""
import os
from pathlib import Path
import shutil
import subprocess

import pytest


def test_container_context_excludes_private_runtime_material(tmp_path):
    """真实 Docker 构建上下文排除私有运行时材料，仅保留公开样例。"""
    if os.environ.get('ENABLE_DOCKER_CONTEXT_E2E') != '1':
        pytest.skip('需要显式启用真实 Docker 上下文验收')
    source = tmp_path / 'context'
    source.mkdir()
    shutil.copyfile(Path(__file__).resolve().parents[3] / '.dockerignore', source / '.dockerignore')
    private = ('.codex-artifacts/accounts.json', '.scan-findings/report.json',
        'db.sqlite3', 'plugins/fixture_plugin/db.sqlite3', '.env', '.env.production',
        'apps/install/.env', 'plugins/fixture_plugin/.env.production', 'test-results/trace.zip',
        'plugins/fixture_plugin/tests/browser_fixtures/tokens.json.local', 'artifacts/session.json.local')
    public = ('application.py', '.env.example', 'plugins/fixture_plugin/.env.example',
        'tests/security/fixtures/prior.sqlite3')
    for name in (*private, *public):
        path = source / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('fixture')
    dockerfile = source / 'Dockerfile.context'
    dockerfile.write_text('FROM scratch\nCOPY . /snapshot\n')
    target = tmp_path / 'export'
    subprocess.run(['docker', 'build', '--network=none', '--progress=plain', '-f', str(dockerfile),
        '--output', f'type=local,dest={target}', str(source)], check=True, capture_output=True,
        text=True, timeout=60)
    snapshot = target / 'snapshot'
    assert all((snapshot / name).is_file() for name in public)
    assert not [name for name in private if (snapshot / name).exists()]
