"""仅测试：通过真实宿主授权导入入口安装隔离夹具，不模拟允许结论。"""
import hashlib
import json
from uuid import uuid4

from src.apps.plugin.core.host_grant_policy import apply_policy

def install_test_policy(**groups):
    """按给定授权分组构造隔离策略字节并经真实导入入口安装；返回导入结果。"""
    release = "a"*64
    raw = json.dumps({
        "schema": 1, "installation_id": str(uuid4()), "release_sha256": release,
        "grants": {key: groups.get(key, []) for key in ("queue", "source", "route", "package")},
    }, sort_keys=True).encode()
    return apply_policy(raw, expected_policy_sha256=hashlib.sha256(raw).hexdigest(),
                        expected_release_sha256=release)
