"""准备本地代码部署所需的凭据文件。

生成或补全本地 Gitea 代码部署的 secrets 与 panel-secrets，并安全地
创建 S3 root 密码文件，绝不覆盖已存在的文件。
"""
from __future__ import annotations

import os
import secrets
import subprocess
from pathlib import Path


def main() -> None:
    """定位仓库与插件目录，补全密钥并创建 S3 root 密码。

    Raises:
        RuntimeError: S3 root 密码文件为符号链接、非普通文件或内容为空时抛出。
        subprocess.CalledProcessError: 密钥生成脚本执行失败时抛出。
    """
    repository = next(p for p in Path(__file__).resolve().parents if (p / "manage.py").is_file())
    local = repository / 'data' / 'gitea-code-local'
    plugin = next(p for p in Path(__file__).resolve().parents if (p / "plugin.yaml").is_file())
    generator = plugin / 'scripts/generate_gitea_secrets.sh'
    for name in ('secrets', 'panel-secrets'):
        subprocess.run(('sh', str(generator), '--add-missing', str(local / name)), check=True)
    root_password = local / 'secrets' / 's3_root_password'
    try:
        descriptor = os.open(root_password, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        if root_password.is_symlink() or not root_password.is_file() or not root_password.read_text().strip():
            raise RuntimeError('Invalid local S3 root secret')
    else:
        with os.fdopen(descriptor, 'w') as stream:
            stream.write(secrets.token_hex(32) + '\n')
    print('Local code credentials prepared without replacing existing files')


if __name__ == '__main__':
    main()
