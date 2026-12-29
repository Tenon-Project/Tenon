"""固定服务端专用的受控对象存储配置；绝不暴露凭据。"""

from __future__ import annotations
import json
from urllib.parse import urlsplit
from django.conf import settings
import boto3
from botocore.config import Config
from .guarded_object_storage import GuardedObjectStorage, GuardedStorageUnavailable
from .guarded_object_admission import DurableGuardedAdmission


def _guarded_storage_config():
    """读取受控对象存储配置；未配置时返回空字典。"""
    try:
        return settings.GUARDED_OBJECT_STORAGE
    except AttributeError:
        return {}


def guarded_storage_for_owner(owner):
    """为指定属主构建受控对象存储实例：校验专属凭据与配额后装配 S3 客户端。

    Args:
        owner: 受控存储属主标识，须在 OWNER_QUOTAS_JSON 中有显式配额。

    Returns:
        装配完成的 GuardedObjectStorage 实例。

    Raises:
        GuardedStorageUnavailable: 受控存储未启用、缺少专属身份或属主配额非法。
    """
    config = _guarded_storage_config()
    try:
        generic = settings.S3
    except AttributeError:
        generic = {}
    if type(config) is not dict or config.get("ENABLED") is not True:
        raise GuardedStorageUnavailable("host guarded storage disabled")
    endpoint = config.get("ENDPOINT", "")
    parsed = urlsplit(endpoint)
    access = config.get("ACCESS_KEY")
    secret = config.get("SECRET_KEY")
    if (
        parsed.scheme not in ("http", "https")
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
        or parsed.path not in ("", "/")
        or type(access) is not str
        or not access
        or access == generic.get("ACCESS_KEY")
        or type(secret) is not str
        or not secret
        or secret == generic.get("SECRET_KEY")
        or not generic.get("BUCKET")
    ):
        raise GuardedStorageUnavailable("dedicated guarded storage identity required")
    try:
        quotas = json.loads(config.get("OWNER_QUOTAS_JSON") or "{}")
        quota = quotas[owner]
        if type(quota) is not dict or set(quota) != {
            "max_bytes",
            "max_keys",
            "max_object_bytes",
        }:
            raise ValueError("invalid guarded quota keys")
    except (ValueError, TypeError, KeyError) as exc:
        raise GuardedStorageUnavailable(
            "explicit guarded owner quota required"
        ) from exc
    client = boto3.client(
        "s3",
        endpoint_url=endpoint,
        region_name="us-east-1",
        aws_access_key_id=access,
        aws_secret_access_key=secret,
        config=Config(
            s3={"addressing_style": "path"},
            connect_timeout=3,
            read_timeout=15,
            retries={"max_attempts": 0},
        ),
    )
    admission = DurableGuardedAdmission(
        owner=owner, max_bytes=quota["max_bytes"], max_keys=quota["max_keys"]
    )
    return GuardedObjectStorage(
        owner=owner,
        client=client,
        bucket=config.get("BUCKET"),
        generic_bucket=generic["BUCKET"],
        policy_sha256=config.get("POLICY_SHA256"),
        admission=admission.admit,
        audit=admission.observed,
        enabled=True,
        max_object_bytes=quota["max_object_bytes"],
    )


def validate_guarded_storage_startup():
    """启动期校验受控存储配置：启用时每个属主配额都必须可构建并通过自检。

    Raises:
        GuardedStorageUnavailable: 已启用但缺少属主配额，或某属主存储自检失败。
    """
    config = _guarded_storage_config()
    if config.get("ENABLED") is not True:
        return
    quotas = json.loads(config.get("OWNER_QUOTAS_JSON") or "{}")
    if type(quotas) is not dict or not quotas:
        raise GuardedStorageUnavailable("guarded storage enabled without owner quotas")
    for owner in quotas:
        guarded_storage_for_owner(owner).verify_startup()
