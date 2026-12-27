"""按 owner 隔离的受管构建产物准入。

信任仅由运维在主机本地策略文件中预先配置。插件只能凭构建任务身份申请准入，
不能自行提供凭据、网络目标、构建回执、仓库或资源池授权。
旧式手动加白的镜像不依赖此可选设施。
"""
from __future__ import annotations

import hashlib
import json
import re
import ssl
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone as utc_timezone
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPSHandler, HTTPRedirectHandler, ProxyHandler, Request, build_opener

from django.conf import settings
from django.db import connection, transaction
from django.utils import timezone

from .models import RuntimeLease, RuntimeLeaseState, RuntimeManagedImageAdmission, RuntimePlacement

_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_HASH = re.compile(r"[0-9a-f]{64}")
_OWNER = re.compile(r"[a-z0-9][a-z0-9._-]{0,99}")
_ARCH = {"x86_64", "arm64", "loongarch64"}
_JOB = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}:(?:x86_64|arm64|loongarch64):[1-9][0-9]{0,2}")
_REPOSITORY = re.compile(r"[a-z0-9][a-z0-9.-]*(?::[0-9]{1,5})?/(?:[a-z0-9]+(?:[._-][a-z0-9]+)*/)*[a-z0-9]+(?:[._-][a-z0-9]+)*")
_OCI_MANIFEST = {"application/vnd.oci.image.manifest.v1+json", "application/vnd.docker.distribution.manifest.v2+json"}


class ManagedImageUnavailable(RuntimeError):
    """配置的策略源缺失、非法或暂时不可达。"""


@dataclass(frozen=True, slots=True)
class ManagedImagePolicy:
    """单个 owner 的受管镜像信任策略：构建源、仓库、令牌与 CA 文件及允许的池。"""

    builder_origin: str
    repository: str
    token_file: str
    ca_file: str | None
    pool_ids: frozenset[str]


def _bounded_read(path: str, limit: int) -> bytes:
    """读取文件内容并限制最大字节数，超限即报错。

    Args:
        path: 文件路径。
        limit: 允许的最大字节数。

    Returns:
        文件原始字节内容。

    Raises:
        ValueError: 文件内容超过限制。
    """
    with Path(path).open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("managed image configuration exceeds limit")
    return data


def _policy(owner: str) -> ManagedImagePolicy | None:
    """从主机本地策略文件加载并校验指定 owner 的受管镜像策略。

    Args:
        owner: 插件 owner 标识符。

    Returns:
        该 owner 的策略对象；未配置或策略文件未设置时返回 None。

    Raises:
        ManagedImageUnavailable: 策略文件缺失、非法或校验失败。
    """
    path = settings.RUNTIME_MANAGED_IMAGE_POLICIES_FILE
    if not path:
        return None
    try:
        config = json.loads(_bounded_read(path, 65536))
        if type(config) is not dict:
            raise ValueError("invalid policy mapping")
        # 构建任务身份不带租户信息；拒绝存在歧义的信任源。
        origins: set[tuple[str, int]] = set()
        repositories: set[str] = set()
        for policy_owner, entry in config.items():
            if not _OWNER.fullmatch(policy_owner) or type(entry) is not dict:
                raise ValueError("invalid policy owner")
            origin, repository = entry.get("builder_origin"), entry.get("repository")
            if type(origin) is not str or type(repository) is not str:
                raise ValueError("invalid policy source")
            source = urlsplit(origin)
            if source.scheme != "https" or not source.hostname or source.hostname.endswith(".") or source.username is not None or source.password is not None or source.path or source.query or source.fragment:
                raise ValueError("invalid policy source")
            canonical_origin = (source.hostname, source.port or 443)
            if canonical_origin in origins or repository in repositories:
                raise ValueError("managed image trust source is not owner-exclusive")
            origins.add(canonical_origin)
            repositories.add(repository)
        value = config.get(owner)
        if value is None:
            return None
        if type(value) is not dict or set(value) != {"builder_origin", "repository", "token_file", "ca_file", "pool_ids"}:
            raise ValueError("invalid policy fields")
        origin = value["builder_origin"]
        repository = value["repository"]
        token_file = value["token_file"]
        ca_file = value["ca_file"]
        pools = value["pool_ids"]
        if not isinstance(origin, str) or len(origin) > 255 or origin != origin.strip() or any(c.isspace() for c in origin):
            raise ValueError("invalid origin")
        parsed = urlsplit(origin)
        if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
                or parsed.password is not None or parsed.path or parsed.query or parsed.fragment):
            raise ValueError("invalid origin")
        _ = parsed.port
        if not isinstance(repository, str) or len(repository) > 255 or not _REPOSITORY.fullmatch(repository):
            raise ValueError("invalid repository")
        registry = repository.split("/", 1)[0]
        registry_host, sep, port = registry.partition(":")
        if (not sep and "." not in registry_host and registry_host != "localhost") or (sep and not 1 <= int(port) <= 65535):
            raise ValueError("registry must be explicitly qualified")
        if not isinstance(token_file, str) or not Path(token_file).is_absolute():
            raise ValueError("invalid token file")
        if ca_file is not None and (not isinstance(ca_file, str) or not Path(ca_file).is_absolute()):
            raise ValueError("invalid ca file")
        if type(pools) is not list or not pools or len(pools) > 256 or any(type(p) is not str or str(uuid.UUID(p)) != p for p in pools):
            raise ValueError("invalid allowed pool IDs")
        if len(set(pools)) != len(pools):
            raise ValueError("duplicate allowed pool IDs")
        return ManagedImagePolicy(origin, repository, token_file, ca_file, frozenset(pools))
    except (OSError, ValueError, TypeError, UnicodeError) as exc:
        raise ManagedImageUnavailable("managed image owner policy invalid") from exc


def managed_builder_tls_policy(*, owner: str, url: str) -> ManagedImagePolicy | None:
    """仅为已配置 owner 的精确 HTTPS 构建源选择私有 TLS 信任。

    供既有的主机认证 HTTP 适配器使用。插件不能提供 CA 路径或校验器标志。
    其余出站流量一律使用默认信任。

    Args:
        owner: 插件 owner 标识符。
        url: 即将发起请求的目标 URL。

    Returns:
        URL 与策略中 builder_origin 完全一致时返回该策略，否则返回 None。
    """
    try:
        policy = _policy(owner)
        if policy is None:
            return None
        parsed = urlsplit(url)
        if f"{parsed.scheme}://{parsed.netloc}" == policy.builder_origin:
            return policy
    except (ManagedImageUnavailable, TypeError, ValueError):
        pass
    return None


class _RejectRedirect(HTTPRedirectHandler):
    """拒绝所有重定向的 HTTP 处理器，防止构建源被劫持到任意地址。"""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        """对任何重定向响应直接抛出 HTTPError。"""
        raise HTTPError(req.full_url, code, "managed image builder redirect rejected", headers, fp)


def _fetch_builder_result(policy: ManagedImagePolicy, job_id: str, live: bool = False, timeout_seconds: float = 10.0) -> object:
    """读取受信任构建服务自己的任务记录，绝不采信插件提交的回执。

    Args:
        policy: 该 owner 的受管镜像策略。
        job_id: 构建任务标识符。
        live: 是否请求实时校验端点（/verify）。
        timeout_seconds: 请求超时秒数。

    Returns:
        构建服务返回的 JSON 记录。

    Raises:
        ManagedImageUnavailable: 凭据非法、请求失败或响应超限（不泄漏 URL、请求头或凭据）。
    """
    try:
        token = _bounded_read(policy.token_file, 4096).decode("ascii").rstrip("\n")
        if len(token) < 32 or any(not 32 < ord(c) < 127 for c in token):
            raise ValueError("invalid builder credential")
        opener = build_opener(ProxyHandler({}), _RejectRedirect(), HTTPSHandler(context=ssl.create_default_context(cafile=policy.ca_file)))
        request = Request(policy.builder_origin + "/v1/jobs/" + job_id + ("/verify" if live else ""),
                          headers={"Authorization": "Bearer " + token, "Accept": "application/json"}, method="GET")
        with opener.open(request, timeout=timeout_seconds) as response:
            if response.status != 200:
                raise ValueError("builder result not available")
            raw = response.read(1048577)
        if len(raw) > 1048576:
            raise ValueError("builder response exceeds limit")
        return json.loads(raw)
    except (OSError, ValueError, TypeError, URLError) as exc:
        # SDK 边界不暴露 URL、请求头或凭据材料。
        raise ManagedImageUnavailable("managed image builder verification unavailable") from None


def _validated_record(result: object, *, job_id: str, arch: str, digest: str, recipe_hash: str, policy: ManagedImagePolicy) -> datetime:
    """校验构建服务返回的记录与期望的任务身份完全一致。

    Args:
        result: 构建服务返回的 JSON 记录。
        job_id: 期望的构建任务标识符。
        arch: 期望的架构。
        digest: 期望的镜像摘要（sha256:...）。
        recipe_hash: 期望的配方哈希。
        policy: 该 owner 的受管镜像策略。

    Returns:
        记录中的构建完成时间。

    Raises:
        ManagedImageUnavailable: 记录字段不匹配、时间非法、manifest 摘要不符或证据缺失。
    """
    if type(result) is not dict or any(result.get(field) != value for field, value in {
        "job_id": job_id, "arch": arch, "recipe_hash": recipe_hash,
        "digest": digest, "state": "succeeded", "scan": "clean",
        "registry_repository": policy.repository, "image_ref": policy.repository + "@" + digest,
    }.items()):
        raise ManagedImageUnavailable("managed image receipt does not match the trusted result")
    try:
        finished_at = datetime.fromisoformat(result["finished_at"])
        if finished_at.tzinfo is None or finished_at.utcoffset() != timedelta(0) or finished_at > datetime.now(utc_timezone.utc) + timedelta(seconds=5):
            raise ValueError("invalid builder time")
    except (KeyError, TypeError, ValueError):
        raise ManagedImageUnavailable("managed image completion time unavailable") from None
    # 构建服务已独立做 TLS 认证并按摘要拉取单镜像配置核对平台；
    # 主机侧再对精确字节做一次绑定校验。
    manifest = result.get("manifest")
    if type(manifest) is not str or len(manifest) > 512000:
        raise ManagedImageUnavailable("managed image manifest unavailable")
    raw = manifest.encode("utf-8")
    if hashlib.sha256(raw).hexdigest() != digest[7:]:
        raise ManagedImageUnavailable("managed image manifest digest mismatch")
    try:
        doc = json.loads(raw)
        if (type(doc) is not dict or doc.get("schemaVersion") != 2 or doc.get("mediaType") not in _OCI_MANIFEST
                or type(doc.get("config")) is not dict or not _DIGEST.fullmatch(str(doc["config"].get("digest", "")))
                or type(doc.get("layers")) is not list or not doc["layers"]
                or any(type(layer) is not dict or not _DIGEST.fullmatch(str(layer.get("digest", ""))) for layer in doc["layers"])):
            raise ValueError("not a single image")
    except (TypeError, ValueError):
        raise ManagedImageUnavailable("managed image manifest is not a single verified image") from None
    for name in ("scan_ref", "sbom_ref", "lock_ref"):
        if not isinstance(result.get(name), str) or not result[name].startswith("minio-object://") or len(result[name]) > 512:
            raise ManagedImageUnavailable("managed image evidence missing")
    return finished_at


def admit_managed_image(*, owner: str, value: object) -> dict[str, object]:
    """为指定 owner 准入一个已验证的受管构建镜像。

    Args:
        owner: 插件 owner 标识符。
        value: 准入请求字段（job_id、arch、image_digest、recipe_hash）。

    Returns:
        准入结果字典（admitted、repository、image_digest、architecture）。

    Raises:
        PermissionError: owner 非法、未启用、准入已被吊销或需重新构建。
        ValueError: 准入字段或任务身份非法。
        ManagedImageUnavailable: 构建结果不可用、校验失败或校验期间策略变更。
    """
    if not isinstance(owner, str) or not _OWNER.fullmatch(owner):
        raise PermissionError("invalid managed image owner")
    if type(value) is not dict or set(value) != {"job_id", "arch", "image_digest", "recipe_hash"}:
        raise ValueError("managed image admission fields invalid")
    job_id = value["job_id"]
    arch = value["arch"]
    digest = value["image_digest"]
    recipe_hash = value["recipe_hash"]
    if (not isinstance(job_id, str) or not _JOB.fullmatch(job_id) or type(arch) is not str or arch not in _ARCH
            or job_id.split(":")[1] != arch or not isinstance(digest, str) or not _DIGEST.fullmatch(digest)
            or not isinstance(recipe_hash, str) or not _HASH.fullmatch(recipe_hash)):
        raise ValueError("managed image admission identity invalid")
    policy = _policy(owner)
    if policy is None:
        raise PermissionError("managed image owner is not enabled")
    result = _fetch_builder_result(policy, job_id, True)
    finished_at = _validated_record(result, job_id=job_id, arch=arch, digest=digest, recipe_hash=recipe_hash, policy=policy)
    if _policy(owner) != policy:
        raise ManagedImageUnavailable("managed image owner policy changed during verification")
    with transaction.atomic():
        admission, _ = RuntimeManagedImageAdmission.objects.get_or_create(
            owner_plugin_id=owner, architecture=arch, image_digest=digest,
            repository=policy.repository, builder_origin=policy.builder_origin,
            defaults={"builder_job_id": job_id, "recipe_hash": recipe_hash, "builder_finished_at": finished_at},
        )
        admission = RuntimeManagedImageAdmission.objects.select_for_update().get(pk=admission.pk)
        # 不同的已验证构建可独立授权相同字节；
        # 恢复一个曾被吊销的镜像需要另一个全新的构建任务。
        if admission.revoked_at is not None:
            if admission.builder_job_id == job_id or finished_at <= admission.revoked_at + timedelta(seconds=5):
                raise PermissionError("managed image admission has been revoked; rebuild required")
            admission.builder_job_id = job_id
            admission.recipe_hash = recipe_hash
            admission.builder_finished_at = finished_at
            admission.revoked_at = None
            admission.save(update_fields=["builder_job_id", "recipe_hash", "builder_finished_at", "revoked_at"])
        elif admission.builder_job_id != job_id and finished_at > admission.builder_finished_at:
            # 相同字节可能来自更新一次的合法构建。保留最新已验证的
            # 溯源信息，供后续实时仓库检查使用。
            admission.builder_job_id = job_id
            admission.recipe_hash = recipe_hash
            admission.builder_finished_at = finished_at
            admission.save(update_fields=["builder_job_id", "recipe_hash", "builder_finished_at"])
    return {"admitted": True, "repository": policy.repository, "image_digest": digest, "architecture": arch}


def _allowed_admissions(owner: str | None, pool_id: object):
    """返回指定 owner 与资源池下当前有效的受管镜像准入记录集。

    Args:
        owner: 插件 owner 标识符，为空时返回空集。
        pool_id: 资源池 UUID。

    Returns:
        未吊销且与策略匹配的准入记录 queryset；owner 未启用或池不在
        授权列表时返回空 queryset。
    """
    if not owner:
        return RuntimeManagedImageAdmission.objects.none()
    try:
        policy = _policy(owner)
    except ManagedImageUnavailable:
        return RuntimeManagedImageAdmission.objects.none()
    if policy is None or str(pool_id) not in policy.pool_ids:
        return RuntimeManagedImageAdmission.objects.none()
    return RuntimeManagedImageAdmission.objects.filter(
        owner_plugin_id=owner, repository=policy.repository,
        builder_origin=policy.builder_origin, revoked_at__isnull=True,
    )


def managed_image_allowed(*, owner: str | None, pool_id: object, architecture: str, image_digest: str) -> bool:
    """判断指定架构与摘要的镜像是否在 owner 与池的准入白名单内。

    Args:
        owner: 插件 owner 标识符。
        pool_id: 资源池 UUID。
        architecture: 目标架构。
        image_digest: 镜像摘要（sha256:...）。

    Returns:
        允许使用返回 True，否则 False。
    """
    rows = _allowed_admissions(owner, pool_id).filter(architecture=architecture, image_digest=image_digest)
    # 放置创建与轮换在持有事务时重复此检查；先锁准入行，
    # 防止镜像退役与启动发生竞态。
    if connection.in_atomic_block:
        rows = rows.select_for_update()
    return rows.exists()


def managed_image_candidates(*, owner: str, pool_id: object) -> tuple[tuple[str, str], ...]:
    """列出指定 owner 与池下可用的受管镜像候选（架构与摘要对，最多 256 条）。

    Args:
        owner: 插件 owner 标识符。
        pool_id: 资源池 UUID。

    Returns:
        按架构与摘要排序的 (architecture, image_digest) 元组序列。
    """
    return tuple(_allowed_admissions(owner, pool_id).order_by("architecture", "image_digest").values_list("architecture", "image_digest")[:256])


def _validate_image_identity(owner: str, value: object) -> tuple[str, str]:
    """校验镜像身份输入（owner 与架构、摘要字段）。

    Args:
        owner: 插件 owner 标识符。
        value: 包含 architecture 与 image_digest 的字典。

    Returns:
        (架构, 镜像摘要) 二元组。

    Raises:
        PermissionError: owner 非法。
        ValueError: 字段集合或取值非法。
    """
    if not isinstance(owner, str) or not _OWNER.fullmatch(owner):
        raise PermissionError("invalid managed image owner")
    if type(value) is not dict or set(value) != {"architecture", "image_digest"}:
        raise ValueError("managed image fields invalid")
    arch, digest = value["architecture"], value["image_digest"]
    if type(arch) is not str or arch not in _ARCH or not isinstance(digest, str) or not _DIGEST.fullmatch(digest):
        raise ValueError("managed image identity invalid")
    return arch, digest


def _find_current_admission(owner: str, arch: str, digest: str):
    """查找当前有效且未吊销的准入记录及其策略。

    Args:
        owner: 插件 owner 标识符。
        arch: 目标架构。
        digest: 镜像摘要。

    Returns:
        (准入记录, 策略) 二元组；任一不可用时均为 None。
    """
    try:
        policy = _policy(owner)
    except ManagedImageUnavailable:
        return None, None
    if policy is None:
        return None, None
    row = RuntimeManagedImageAdmission.objects.filter(
        owner_plugin_id=owner, architecture=arch, image_digest=digest,
        builder_origin=policy.builder_origin, repository=policy.repository, revoked_at__isnull=True,
    ).first()
    return row, policy


def check_managed_image(*, owner: str, value: object) -> dict[str, object]:
    """只读检查：当前 owner 的持久化准入记录与主机生效策略。

    Args:
        owner: 插件 owner 标识符。
        value: 包含 architecture 与 image_digest 的字典。

    Returns:
        检查结果字典（admitted、architecture、image_digest）。
    """
    arch, digest = _validate_image_identity(owner, value)
    row, _ = _find_current_admission(owner, arch, digest)
    return {"admitted": row is not None, "architecture": arch, "image_digest": digest}


def verify_managed_image(*, owner: str, value: object, timeout_seconds: float = 10.0) -> dict[str, object]:
    """向固定的受信任构建服务实时复查已锁定镜像的存在性。

    Args:
        owner: 插件 owner 标识符。
        value: 包含 architecture 与 image_digest 的字典。
        timeout_seconds: 请求超时秒数。

    Returns:
        验证结果字典（verified、architecture、image_digest）。
    """
    arch, digest = _validate_image_identity(owner, value)
    row, policy = _find_current_admission(owner, arch, digest)
    if row is None or policy is None:
        return {"verified": False, "architecture": arch, "image_digest": digest}
    # 只有主机持久化的任务绑定才能决定构建服务路由。
    result = _fetch_builder_result(policy, row.builder_job_id, True, timeout_seconds)
    _validated_record(result, job_id=row.builder_job_id, arch=arch, digest=digest, recipe_hash=row.recipe_hash, policy=policy)
    # I/O 之后复查记录：退役或配置替换可能已抢先发生。
    current, current_policy = _find_current_admission(owner, arch, digest)
    verified = current is not None and current.pk == row.pk and current.builder_job_id == row.builder_job_id and current_policy == policy
    return {"verified": verified, "architecture": arch, "image_digest": digest}


def revoke_managed_image(*, owner: str, value: object) -> dict[str, object]:
    """在领域侧移除全部引用后退役某个 owner 的受管镜像。

    主机仍检查当前放置与未释放的租约；历史已释放的放置记录保留，
    手动 legacy 加白名单不受影响。

    Args:
        owner: 插件 owner 标识符。
        value: 包含 architecture 与 image_digest 的字典。

    Returns:
        吊销结果字典（revoked）；无匹配记录时同样返回 revoked=True。

    Raises:
        PermissionError: 仍有当前放置或未释放租约引用该镜像。
    """
    arch, digest = _validate_image_identity(owner, value)
    with transaction.atomic():
        rows = RuntimeManagedImageAdmission.objects.select_for_update().filter(
            owner_plugin_id=owner, architecture=arch, image_digest=digest, revoked_at__isnull=True,
        )
        if not list(rows):
            return {"revoked": True}
        placements = RuntimePlacement.objects.filter(owner_plugin_id=owner, architecture=arch, image_digest=digest)
        if placements.filter(is_current=True).exists() or RuntimeLease.objects.filter(placement__in=placements).exclude(state=RuntimeLeaseState.RELEASED).exists():
            raise PermissionError("managed image retained by a placement or lease")
        rows.update(revoked_at=timezone.now())
    return {"revoked": True}
