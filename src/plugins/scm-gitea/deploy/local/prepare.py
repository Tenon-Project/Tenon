from __future__ import annotations

import os
import secrets
import subprocess
from pathlib import Path


def main() -> None:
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
