"""仅宿主可用的不可变 S3 存储。不允许降级、预签名 URL、STS、分段上传或 DELETE。

本模块只提供一个狭窄的原语。部署必须使用专用、永不启用版本化的桶、专用服务
身份、经评审以阻止其他所有写入方的桶策略，以及写入前持久化的宿主配额准入。
调用方的作业回执/意图必须保持持久化，直至 tombstone 经过验证。
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, TimeoutError as ReadTimeout
from hashlib import sha256
from threading import BoundedSemaphore
from time import monotonic
import hmac
import json
import re
from botocore.exceptions import ClientError


_READ_BATCH_ITEMS = 64
_READ_BATCH_BYTES = 16 * 1024 * 1024
_READ_BATCH_SECONDS = 15
_READ_WORKERS = 8
_READ_POOL = ThreadPoolExecutor(max_workers=_READ_WORKERS, thread_name_prefix="guarded-read")
_READ_CAPACITY = BoundedSemaphore(2 * _READ_WORKERS)


class GuardedStorageUnavailable(RuntimeError):
    """受保护存储不可用：被禁用、未配置或校验失败。"""

    pass


class GuardedStorageMissing(GuardedStorageUnavailable):
    """The exact guarded key returned authoritative storage 404, not a timeout."""


class GuardedStorageConflict(RuntimeError):
    """受保护存储发生冲突：内容、大小、身份或策略不匹配。"""

    pass


class GuardedStorageTombstoned(GuardedStorageConflict):
    """受保护对象已被 tombstone 销毁。"""

    pass


def _status(exc):
    """从 ClientError 中提取 HTTP 状态码。"""
    return exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")


def _code(exc):
    """从 ClientError 中提取 S3 错误码。"""
    return exc.response.get("Error", {}).get("Code")


def _digest(value):
    """校验值为合法的 64 位十六进制 SHA256 摘要。

    Args:
        value: 待校验的摘要字符串。

    Returns:
        合法的摘要字符串。

    Raises:
        GuardedStorageConflict: 格式非法时抛出。
    """
    if type(value) is not str or re.fullmatch(r"[a-f0-9]{64}", value) is None:
        raise GuardedStorageConflict("invalid immutable SHA256")
    return value


def _size(value, maximum):
    """校验对象大小为处于 [1, maximum] 区间内的整数。

    Args:
        value: 待校验的大小。
        maximum: 允许的最大字节数。

    Returns:
        合法的大小整数。

    Raises:
        GuardedStorageConflict: 大小非法时抛出。
    """
    if type(value) is not int or not 1 <= value <= maximum:
        raise GuardedStorageConflict("invalid immutable object size")
    return value


def _owner_key(owner, key):
    """校验 owner/key 合法性并拼接为规范的受保护对象键。

    Args:
        owner: 所有者标识。
        key: 对象键。

    Returns:
        形如 ``plugin/<owner>/<key>`` 的规范键。

    Raises:
        GuardedStorageConflict: owner/key 非法或含路径穿越时抛出。
    """
    if (
        type(owner) is not str
        or re.fullmatch(r"[A-Za-z0-9_-]{1,100}", owner) is None
        or type(key) is not str
        or len(key) > 500
        or not key.startswith("guarded/")
        or any(
            re.fullmatch(r"[A-Za-z0-9_.-]{1,160}", p) is None or p in (".", "..")
            for p in key.split("/")
        )
    ):
        raise GuardedStorageConflict("invalid immutable owner/key")
    return f"plugin/{owner}/{key}"


def canonical_policy_digest(policy):
    """对桶策略做规范化（排序键、紧凑分隔、ASCII）后计算 SHA256 摘要。

    Args:
        policy: 桶策略 JSON 字符串。

    Returns:
        规范化策略的十六进制 SHA256 摘要。
    """
    return sha256(
        json.dumps(
            json.loads(policy), sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode()
    ).hexdigest()


def required_bucket_policy(bucket):
    """返回受保护桶所必需的围栏策略：拒绝删除与无条件写入。

    Args:
        bucket: 桶名称。

    Returns:
        必需的桶策略字典。
    """
    resource = f"arn:aws:s3:::{bucket}/*"
    # RustFS 精确 1.0.5 支持这些 S3 条件键，已在隔离的 IAM 夹具中针对导出的生产镜像验证。
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "KeepFence",
                "Effect": "Deny",
                "Principal": "*",
                "Action": ["s3:DeleteObject", "s3:DeleteObjectVersion"],
                "Resource": resource,
            },
            {
                "Sid": "DenyUnconditionalWrite",
                "Effect": "Deny",
                "Principal": "*",
                "Action": ["s3:PutObject"],
                "Resource": resource,
                "Condition": {
                    "Null": {"s3:if-match": "true", "s3:if-none-match": "true"}
                },
            },
        ],
    }


class GuardedObjectStorage:
    """独立的固定桶存储；每一次变更都是条件化的，且只返回精确回执。"""

    def __init__(
        self,
        *,
        owner,
        client,
        bucket,
        generic_bucket,
        policy_sha256,
        admission,
        audit,
        max_object_bytes=1024 * 1024,
        enabled=False,
    ):
        """构造受保护存储客户端并校验桶配置与围栏策略。

        Args:
            owner: 所有者标识。
            client: S3 客户端。
            bucket: 专用受保护桶名。
            generic_bucket: 通用桶名（必须与专用桶不同）。
            policy_sha256: 期望的桶策略摘要。
            admission: 配额准入回调。
            audit: 审计回调。
            max_object_bytes: 单对象最大字节数。
            enabled: 是否启用。

        Raises:
            GuardedStorageUnavailable: 未启用、未配置或策略不匹配时抛出。
        """
        if (
            enabled is not True
            or not callable(admission)
            or not callable(audit)
            or type(bucket) is not str
            or bucket == generic_bucket
            or re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]", bucket) is None
        ):
            raise GuardedStorageUnavailable("guarded storage disabled or unconfigured")
        self.owner = owner
        self.client = client
        self.bucket = bucket
        self.policy_sha256 = _digest(policy_sha256)
        self.admission = admission
        self.audit = audit
        required_digest = canonical_policy_digest(
            json.dumps(required_bucket_policy(bucket))
        )
        if not hmac.compare_digest(self.policy_sha256, required_digest):
            raise GuardedStorageUnavailable(
                "guarded bucket policy does not match required fence policy"
            )
        self.maximum = _size(max_object_bytes, 16 * 1024 * 1024)
        _owner_key(owner, "guarded/test")

    def _verify_bucket(self):
        """校验桶未启用版本化、生命周期为空且策略未变更。

        被暂停版本化或曾启用版本化的桶都无法断言无留存内容，二者均拒绝。
        读取出错时不做任何降级。

        Raises:
            GuardedStorageUnavailable: 桶配置不满足受保护要求时抛出。
        """
        # 被暂停版本化或曾启用版本化的桶都无法断言无留存内容，二者均拒绝。读取出错时不做降级。
        state = self.client.get_bucket_versioning(Bucket=self.bucket)
        if state.get("Status") is not None or state.get("MFADelete") is not None:
            raise GuardedStorageUnavailable("guarded bucket must never be versioned")
        try:
            lifecycle = self.client.get_bucket_lifecycle_configuration(
                Bucket=self.bucket
            )
        except ClientError as exc:
            if not (
                _status(exc) == 404 and _code(exc) == "NoSuchLifecycleConfiguration"
            ):
                raise GuardedStorageUnavailable(
                    "guarded bucket lifecycle unverifiable"
                ) from exc
        else:
            if lifecycle.get("Rules") is None or lifecycle["Rules"]:
                raise GuardedStorageUnavailable("guarded bucket lifecycle not empty")
        policy = self.client.get_bucket_policy(Bucket=self.bucket).get("Policy")
        if type(policy) is not str or not hmac.compare_digest(
            canonical_policy_digest(policy), self.policy_sha256
        ):
            raise GuardedStorageUnavailable("guarded bucket policy has changed")

    def verify_startup(self):
        """启动时校验桶配置并确认无未完成的多段上传。

        专用桶绝不允许存在未完成的多段上传。任何受保护 SDK 方法都不得
        发起或完成多段上传请求。

        Raises:
            GuardedStorageUnavailable: 桶配置或上传状态异常时抛出。
        """
        self._verify_bucket()
        # 专用桶绝不允许存在未完成的多段上传。任何受保护 SDK 方法都不得发起或完成多段上传请求。
        pending = self.client.list_multipart_uploads(Bucket=self.bucket, MaxUploads=1)
        if pending.get("Uploads") or pending.get("IsTruncated") is not False:
            raise GuardedStorageUnavailable(
                "guarded bucket has unknown multipart state"
            )

    def _verify_versions(self, key):
        """校验键不存在任何历史版本或删除标记。

        即便桶配置已损坏，只要存在任何真实旧版本或删除标记，就不得报告为已销毁。

        Args:
            key: 对象键。

        Raises:
            GuardedStorageUnavailable: 版本历史不完整或存在历史版本时抛出。
        """
        # 即便桶配置已损坏，只要存在任何真实旧版本或删除标记，就不得报告为已销毁。
        result = self.client.list_object_versions(
            Bucket=self.bucket, Prefix=key, MaxKeys=100
        )
        if result.get("IsTruncated") is not False:
            raise GuardedStorageUnavailable("guarded key version history incomplete")
        if any(
            x.get("Key") == key
            and (
                x.get("VersionId") not in ("null", None)
                or x.get("IsLatest") is not True
            )
            for x in result.get("Versions", ())
        ) or any(x.get("Key") == key for x in result.get("DeleteMarkers", ())):
            raise GuardedStorageUnavailable("guarded key retains historical versions")

    def _read_state(self, key, digest, size):
        """读取对象并核验其身份、元数据与内容，返回状态及数据。

        Args:
            key: 对象键。
            digest: 期望的 SHA256 摘要。
            size: 期望的字节大小。

        Returns:
            (状态, ETag, 数据) 三元组；状态为 missing/tombstoned/exists_same。

        Raises:
            GuardedStorageUnavailable: 对象身份不可验证时抛出。
            GuardedStorageConflict: 元数据或内容与期望不符时抛出。
        """
        try:
            response = self.client.get_object(Bucket=self.bucket, Key=key)
        except ClientError as exc:
            if _status(exc) == 404 and _code(exc) in ("NoSuchKey", "NotFound", "404"):
                return "missing", None, None
            raise
        metadata = response.get("Metadata", {})
        etag = response.get("ETag")
        body = response["Body"]
        try:
            length = response.get("ContentLength")
            if (
                type(etag) is not str
                or not etag
                or response.get("VersionId") not in ("null", None)
            ):
                raise GuardedStorageUnavailable("guarded object identity unverifiable")
            if metadata.get("tenon-state") == "tombstone-v1":
                if (
                    length != 0
                    or body.read(1) != b""
                    or metadata.get("tenon-sha256") != digest
                    or metadata.get("tenon-size") != str(size)
                ):
                    raise GuardedStorageConflict("immutable tombstone mismatch")
                return "tombstoned", etag, None
            if (
                metadata.get("tenon-state") != "content-v1"
                or metadata.get("tenon-sha256") != digest
                or metadata.get("tenon-size") != str(size)
                or length != size
            ):
                raise GuardedStorageConflict("immutable object metadata mismatch")
            data = body.read(size + 1)
            if len(data) != size or not hmac.compare_digest(
                sha256(data).hexdigest(), digest
            ):
                raise GuardedStorageConflict("immutable object content mismatch")
            return "exists_same", etag, data
        finally:
            body.close()

    def _metadata(self, digest, size, state):
        """构造受保护对象的用户元数据字典。"""
        return {"tenon-state": state, "tenon-sha256": digest, "tenon-size": str(size)}

    def _prepare(self, key, digest, size, *, verify=True):
        """归一化并校验 key/digest/size，按需执行桶与版本校验。

        Args:
            key: 对象键。
            digest: 期望的 SHA256 摘要。
            size: 期望的字节大小。
            verify: 是否执行桶与版本校验。

        Returns:
            (规范键, 摘要, 大小) 三元组。
        """
        key = _owner_key(self.owner, key)
        digest = _digest(digest)
        size = _size(size, self.maximum)
        if verify:
            self._verify_bucket()
            self._verify_versions(key)
        return key, digest, size

    def write_immutable(
        self, key, data, *, expected_sha256, content_type="application/octet-stream"
    ):
        """以条件化写入持久化一个不可变对象，并返回精确回执。

        Args:
            key: 对象键。
            data: 待写入的字节内容。
            expected_sha256: 期望的 SHA256 摘要。
            content_type: 内容类型（仅允许 application/octet-stream）。

        Returns:
            含 status、size_bytes、sha256 的回执字典。

        Raises:
            GuardedStorageConflict: 内容、大小或摘要不匹配时抛出。
            GuardedStorageUnavailable: 条件化写入结果尚不可观测时抛出。
        """
        if (
            type(data) is not bytes
            or type(content_type) is not str
            or content_type != "application/octet-stream"
        ):
            raise GuardedStorageConflict("invalid immutable content")
        key, digest, size = self._prepare(key, expected_sha256, len(data), verify=False)
        if not hmac.compare_digest(sha256(data).hexdigest(), digest):
            raise GuardedStorageConflict("immutable content SHA256 mismatch")
        # 以精确宿主 owner/key 为键的外部持久配额预留，必须在条件化副作用开始前提交。
        self.admission(self.owner, key, digest, size, "write")
        # 持久 tombstone 拒绝先于所有存储调用执行，即便管理员回滚丢失了物理围栏。
        self._verify_bucket()
        self._verify_versions(key)
        created = False
        try:
            self.client.put_object(
                Bucket=self.bucket,
                Key=key,
                Body=data,
                ContentType=content_type,
                Metadata=self._metadata(digest, size, "content-v1"),
                IfNoneMatch="*",
            )
            created = True
        except ClientError as exc:
            if _status(exc) not in (409, 412):
                raise
        state, _, _ = self._read_state(key, digest, size)
        if state == "missing":
            raise GuardedStorageUnavailable(
                "conditional write outcome not yet observable"
            )
        self._verify_versions(key)
        self._verify_bucket()
        status = "committed" if state == "exists_same" and created else state
        self.audit(self.owner, key, digest, size, "write", status)
        return {"status": status, "size_bytes": size, "sha256": digest}

    def read_immutable(self, key, *, expected_sha256, expected_size):
        """读取并核验一个不可变对象，返回其字节内容。

        Args:
            key: 对象键。
            expected_sha256: 期望的 SHA256 摘要。
            expected_size: 期望的字节大小。

        Returns:
            经核验的对象字节内容。

        Raises:
            GuardedStorageTombstoned: 对象已被 tombstone 销毁时抛出。
            GuardedStorageUnavailable: 对象不存在时抛出。
        """
        key, digest, size = self._prepare(key, expected_sha256, expected_size)
        state, _, data = self._read_state(key, digest, size)
        if state == "tombstoned":
            raise GuardedStorageTombstoned("immutable data destroyed")
        if state == "missing":
            raise GuardedStorageMissing("immutable object absent")
        if state != "exists_same":
            raise GuardedStorageUnavailable("immutable object state unavailable")
        self.audit(self.owner, key, digest, size, "read", "verified")
        return data

    def _read_batch_item(self, key, digest, size, deadline):
        """在工作线程中读取单个对象，执行与单次读取相同的物理校验。

        不会向工作线程传递任何能力调用、Django 访问或调用方上下文。固定的
        owner/桶端口执行与单次读取相同的物理校验，包括实时策略与版本检查。

        Args:
            key: 对象键。
            digest: 期望的 SHA256 摘要。
            size: 期望的字节大小。
            deadline: 单调时钟截止时间。

        Returns:
            经核验的对象字节内容。

        Raises:
            GuardedStorageUnavailable: 超出截止时间或对象不存在时抛出。
            GuardedStorageTombstoned: 对象已被销毁时抛出。
        """
        # 不会向工作线程传递任何能力调用、Django 访问或调用方上下文。固定的 owner/桶端口执行与单次读取相同的物理校验，包括实时策略与版本检查。
        if monotonic() >= deadline:
            raise GuardedStorageUnavailable("guarded read batch deadline exceeded")
        self._verify_bucket()
        if monotonic() >= deadline:
            raise GuardedStorageUnavailable("guarded read batch deadline exceeded")
        self._verify_versions(key)
        if monotonic() >= deadline:
            raise GuardedStorageUnavailable("guarded read batch deadline exceeded")
        state, _, data = self._read_state(key, digest, size)
        if state == "tombstoned":
            raise GuardedStorageTombstoned("immutable data destroyed")
        if state != "exists_same":
            raise GuardedStorageUnavailable("immutable object absent")
        return data

    def read_immutable_many(self, specifications, *, timeout_seconds):
        """仅使用本 owner 进行有界、有序、全有或全无的批量读取。

        Args:
            specifications: (key, digest, size) 三元组列表。
            timeout_seconds: 批量读取的超时秒数。

        Returns:
            按输入顺序排列的对象字节内容元组。

        Raises:
            GuardedStorageConflict: 批量规格、条目或字节上限非法时抛出。
            GuardedStorageUnavailable: 超出截止时间或容量不可用时抛出。
        """
        if (
            type(specifications) not in (list, tuple)
            or not 1 <= len(specifications) <= _READ_BATCH_ITEMS
            or type(timeout_seconds) not in (int, float)
            or not 0 < timeout_seconds <= _READ_BATCH_SECONDS
        ):
            raise GuardedStorageConflict("invalid guarded read batch")
        deadline = monotonic() + timeout_seconds
        items = []
        total = 0
        for specification in specifications:
            if type(specification) not in (list, tuple) or len(specification) != 3:
                raise GuardedStorageConflict("invalid guarded read item")
            item = self._prepare(*specification, verify=False)
            total += item[2]
            if total > _READ_BATCH_BYTES:
                raise GuardedStorageConflict("guarded read batch exceeds byte cap")
            items.append(item)

        def remaining():
            """计算剩余可用时间，已耗尽时抛出不可用错误。"""
            value = deadline - monotonic()
            if value <= 0:
                raise GuardedStorageUnavailable("guarded read batch deadline exceeded")
            return value

        output = []
        for start in range(0, len(items), _READ_WORKERS):
            wave = items[start:start + _READ_WORKERS]
            futures = []
            try:
                for item in wave:
                    if not _READ_CAPACITY.acquire(timeout=remaining()):
                        raise GuardedStorageUnavailable("guarded read batch capacity unavailable")
                    try:
                        future = _READ_POOL.submit(self._read_batch_item, *item, deadline)
                    except Exception:
                        _READ_CAPACITY.release()
                        raise
                    futures.append(future)
                    future.add_done_callback(lambda _done: _READ_CAPACITY.release())
                for item, future in zip(wave, futures):
                    data = future.result(timeout=remaining())
                    remaining()
                    # 精确的持久预留与实时 tombstone 状态在原始宿主调用线程上检查。
                    self.audit(self.owner, *item, "read", "verified")
                    remaining()
                    output.append(data)
            except ReadTimeout as exc:
                raise GuardedStorageUnavailable("guarded read batch deadline exceeded") from exc
            finally:
                for future in futures:
                    future.cancel()
        remaining()
        return tuple(output)

    def tombstone_immutable(self, key, *, expected_sha256, expected_size):
        """以条件化写入将不可变对象标记为 tombstone 并返回回执。

        Args:
            key: 对象键。
            expected_sha256: 期望的 SHA256 摘要。
            expected_size: 期望的字节大小。

        Returns:
            含 status 的回执字典。

        Raises:
            GuardedStorageUnavailable: 条件化 tombstone 尚无法验证时抛出。
        """
        key, digest, size = self._prepare(
            key, expected_sha256, expected_size, verify=False
        )
        self.admission(self.owner, key, digest, size, "tombstone")
        self._verify_bucket()
        self._verify_versions(key)
        # 延迟的创建要么输给 absent-key 围栏，要么先行获胜并在 SHA 校验后按精确 ETag 被条件化脱敏。
        for _ in range(8):
            state, etag, _ = self._read_state(key, digest, size)
            if state == "tombstoned":
                self._verify_versions(key)
                self._verify_bucket()
                self.audit(self.owner, key, digest, size, "tombstone", "verified")
                return {"status": "tombstoned"}
            kwargs = {"IfNoneMatch": "*"} if state == "missing" else {"IfMatch": etag}
            try:
                self.client.put_object(
                    Bucket=self.bucket,
                    Key=key,
                    Body=b"",
                    ContentType="application/octet-stream",
                    Metadata=self._metadata(digest, size, "tombstone-v1"),
                    **kwargs,
                )
            except ClientError as exc:
                if _status(exc) not in (409, 412):
                    raise
        raise GuardedStorageUnavailable("conditional tombstone not yet verified")
