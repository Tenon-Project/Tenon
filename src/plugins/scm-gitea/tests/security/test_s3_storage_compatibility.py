"""scm-gitea S3 存储兼容性测试：清单规范化、RustFS 初始化策略与凭证注入安全。"""
from src.tests.plugin_modules import plugin_paths_for
import importlib.util
import io
import json
import sys
from pathlib import Path


PLUGIN_ROOT = plugin_paths_for(__file__).root
DEPLOY_ROOT = PLUGIN_ROOT / "deploy" / "gitea"


def test_inventory_normalizer_converts_rustfs_response_to_inventory_lines(monkeypatch):
    """RustFS list 响应被规范化为清单行，字段映射正确。"""
    spec = importlib.util.spec_from_file_location(
        "rustfs_inventory",
        DEPLOY_ROOT / "rustfs_inventory.py",
    )
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    document = {
        "items": [
            {
                "key": "lfs/aa/bb/object",
                "version_id": "version-1",
                "is_latest": True,
                "is_delete_marker": False,
                "last_modified": "2026-11-03T00:00:00Z",
                "size_bytes": 32,
            }
        ],
        "truncated": False,
    }
    output = io.StringIO()
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(document)))
    monkeypatch.setattr(sys, "stdout", output)

    module.main()

    assert json.loads(output.getvalue()) == {
        "isDeleteMarker": False,
        "isLatest": True,
        "key": "lfs/aa/bb/object",
        "lastModified": "2026-11-03T00:00:00Z",
        "size": 32,
        "type": "file",
        "versionId": "version-1",
    }


def test_rustfs_initializers_use_rc_and_verify_cleanup_policy():
    """初始化脚本使用 rc 命令与生命周期策略，镜像按摘要锁定且不含 minio/mc。"""
    init_script = (DEPLOY_ROOT / "init-minio.sh").read_text(encoding="utf-8")
    dockerfile = (DEPLOY_ROOT / "backup.Dockerfile").read_text(encoding="utf-8")

    assert "rc bucket create --ignore-existing" in init_script
    assert "rustfs-lifecycle-policy.json" in init_script
    assert "RUSTFS_INIT_MAX_ATTEMPTS" in init_script
    assert "rustfs/rc:v0.1.37@sha256:" in dockerfile
    assert "minio/mc" not in dockerfile


def test_user_credentials_are_not_parsed_as_cli_options():
    """用户凭证经 -- 分隔符传入，不会被解析为 CLI 选项。"""
    init_script = (DEPLOY_ROOT / "init-minio.sh").read_text(encoding="utf-8")
    assert init_script.count("rc admin user add -- tenon") == 5
    assert init_script.count("rc admin user info -- tenon") == 5
    assert init_script.count('--user="$') == 5
