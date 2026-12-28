#!/usr/bin/env python3
"""准备发布回归使用的隔离真实 RustFS 对象存储夹具。

不接受生产凭据或端点覆盖；仅允许在显式提供的空回环测试实例上执行初始化。
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import subprocess
import tempfile
import time
from urllib.request import urlopen

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

from src.apps.plugin.core.guarded_object_storage import (
    canonical_policy_digest,
    required_bucket_policy,
)

_ROOT = "fixture-root"
_ROOT_PASSWORD = "fixture-root-password"
_GUARDED = "fixture-guarded"
_GUARDED_PASSWORD = "fixture-guarded-password"
_BUCKET = "tenon-guarded-logs-fixture"


def validate_endpoint(endpoint: str) -> str:
    """校验回归对象存储端点必须是显式的回环 HTTP URL。

    Args:
        endpoint: 候选对象存储端点 URL。

    Returns:
        校验通过的端点字符串。

    Raises:
        ValueError: ``endpoint`` 不符合 ``http://127.0.0.1:<port>`` 或端口越界时抛出。
    """
    match = re.fullmatch(r"http://127\.0\.0\.1:([0-9]{1,5})", endpoint)
    if not match or not 1 <= int(match.group(1)) <= 65535:
        raise ValueError("Real storage fixtures require an explicit loopback HTTP endpoint")
    return endpoint


def wait_ready(endpoint: str, timeout: float = 180) -> None:
    """轮询 RustFS 夹具的 ``/health`` 端点直至就绪或超时。

    Args:
        endpoint: RustFS 实例的回环 HTTP 端点。
        timeout: 最长等待时间（秒）。

    Raises:
        RuntimeError: 在 ``timeout`` 内未返回 HTTP 200 时抛出。
    """
    endpoint = validate_endpoint(endpoint)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with urlopen(endpoint + "/health", timeout=2) as response:
                if response.status == 200:
                    return
        except OSError:
            pass
        time.sleep(0.5)
    raise RuntimeError("RustFS regression service did not become ready")


def _client(endpoint: str, access: str, secret: str):
    """创建绑定到回环回归端点的 path-style boto3 S3 客户端。

    Args:
        endpoint: 回环 HTTP 端点 URL。
        access: S3 access key ID。
        secret: S3 secret access key。

    Returns:
        配置完成的 boto3 S3 客户端对象。
    """
    return boto3.client("s3", endpoint_url=validate_endpoint(endpoint),
        aws_access_key_id=access, aws_secret_access_key=secret,
        region_name="us-east-1",
        config=Config(s3={"addressing_style": "path"}, retries={"max_attempts": 0},
                      connect_timeout=3, read_timeout=5))


def bootstrap_guarded(endpoint: str, mc: Path) -> None:
    """在空的 RustFS 夹具上初始化 bucket、bucket 策略及受限 IAM 用户。

    Args:
        endpoint: 受保护 RustFS 实例的回环 HTTP 端点 URL。
        mc: ``mc`` 管理命令行工具路径。

    Raises:
        RuntimeError: 夹具非空、策略校验失败或受限凭据意外可访问通用 bucket 时抛出。
    """
    wait_ready(endpoint)
    root = _client(endpoint, _ROOT, _ROOT_PASSWORD)
    if root.list_buckets().get("Buckets"):
        raise RuntimeError("Refusing to bootstrap a nonempty storage fixture")
    root.create_bucket(Bucket=_BUCKET)
    root.create_bucket(Bucket="fixture-generic")
    policy = json.dumps(required_bucket_policy(_BUCKET))
    root.put_bucket_policy(Bucket=_BUCKET, Policy=policy)
    expected = canonical_policy_digest(policy)
    if canonical_policy_digest(root.get_bucket_policy(Bucket=_BUCKET)["Policy"]) != expected:
        raise RuntimeError("Guarded bucket policy did not round-trip exactly")
    access_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetBucketPolicy", "s3:GetBucketVersioning",
                "s3:GetBucketLifecycle", "s3:ListBucketMultipartUploads", "s3:ListBucketVersions",
                "s3:ListBucket", "s3:GetBucketLocation"], "Resource": ["arn:aws:s3:::" + _BUCKET]},
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"],
                "Resource": ["arn:aws:s3:::" + _BUCKET + "/*"]},
        ],
    }
    with tempfile.TemporaryDirectory(prefix="tenon-regression-mc-") as tmp:
        path = Path(tmp) / "guarded-iam.json"
        path.write_text(json.dumps(access_policy), encoding="utf-8")
        def run(*args: str) -> None:
            """使用临时夹具配置目录执行 ``mc`` 命令。

            Args:
                *args: 传递给 ``mc`` 的位置参数。
            """
            subprocess.run([str(mc), "--config-dir", tmp, *args], check=True,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        run("alias", "set", "fixture", endpoint, _ROOT, _ROOT_PASSWORD)
        run("admin", "user", "add", "fixture", _GUARDED, _GUARDED_PASSWORD)
        run("admin", "policy", "create", "fixture", "regression-guarded", str(path))
        run("admin", "policy", "attach", "fixture", "regression-guarded", "--user", _GUARDED)
    guarded = _client(endpoint, _GUARDED, _GUARDED_PASSWORD)
    if canonical_policy_digest(guarded.get_bucket_policy(Bucket=_BUCKET)["Policy"]) != expected:
        raise RuntimeError("Dedicated credential cannot verify the exact policy")
    try:
        guarded.list_objects_v2(Bucket="fixture-generic")
    except ClientError as error:
        if str(error.response.get("Error", {}).get("Code")) not in ("AccessDenied", "403"):
            raise
    else:
        raise RuntimeError("Dedicated credential unexpectedly has generic bucket access")


def main() -> int:
    """解析命令行参数并初始化回归对象存储夹具。

    Returns:
        成功时返回退出码 ``0``。

    Raises:
        ValueError: range 端点与 guarded 端点相同时抛出。
        RuntimeError: range 夹具非空时抛出。
    """
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--guarded-endpoint", required=True)
    parser.add_argument("--range-endpoint")
    parser.add_argument("--mc", required=True, type=Path)
    args = parser.parse_args()
    bootstrap_guarded(validate_endpoint(args.guarded_endpoint), args.mc.resolve(strict=True))
    if args.range_endpoint is not None:
        wait_ready(args.range_endpoint)
        if args.range_endpoint == args.guarded_endpoint:
            raise ValueError("Range and guarded fixtures must be different")
        if _client(args.range_endpoint, "fixture-access", "fixture-password").list_buckets().get("Buckets"):
            raise RuntimeError("Refusing to use a nonempty range fixture")
    print("Real object storage regression fixtures ready; guarded credentials verified")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
