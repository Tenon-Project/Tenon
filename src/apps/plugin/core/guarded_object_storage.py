"""Host-only immutable S3 storage. No fallback, presigned URL, STS, multipart or DELETE.

This module provides a narrow primitive. Deployment must use a dedicated,
never-versioned bucket, dedicated service identity, bucket policy reviewed to
prevent all other writers, and a durable host quota admission before writes.
The caller's job receipt/intent must remain durable until tombstone verified.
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
    pass


class GuardedStorageConflict(RuntimeError):
    pass


class GuardedStorageTombstoned(GuardedStorageConflict):
    pass


def _status(exc):
    return exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")


def _code(exc):
    return exc.response.get("Error", {}).get("Code")


def _digest(value):
    if type(value) is not str or re.fullmatch(r"[a-f0-9]{64}", value) is None:
        raise GuardedStorageConflict("invalid immutable SHA256")
    return value


def _size(value, maximum):
    if type(value) is not int or not 1 <= value <= maximum:
        raise GuardedStorageConflict("invalid immutable object size")
    return value


def _owner_key(owner, key):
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
    return sha256(
        json.dumps(
            json.loads(policy), sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode()
    ).hexdigest()


def required_bucket_policy(bucket):
    resource = f"arn:aws:s3:::{bucket}/*"
    # RustFS exact 1.0.5 supports these S3 condition keys, verified against
    # the exported production image in an isolated IAM fixture.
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
    """Separate fixed bucket; every mutation is conditional; exact receipts only."""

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
        # Neither a suspended bucket nor previously versioned bucket can
        # assert no retained content; reject both. No fallback on read error.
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
        self._verify_bucket()
        # A dedicated bucket must never contain unfinished multipart uploads.
        # No guarded SDK method can issue or complete multipart requests.
        pending = self.client.list_multipart_uploads(Bucket=self.bucket, MaxUploads=1)
        if pending.get("Uploads") or pending.get("IsTruncated") is not False:
            raise GuardedStorageUnavailable(
                "guarded bucket has unknown multipart state"
            )

    def _verify_versions(self, key):
        # Even if bucket configuration has become corrupted, do not report
        # destruction with any actual old version or delete marker present.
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
        return {"tenon-state": state, "tenon-sha256": digest, "tenon-size": str(size)}

    def _prepare(self, key, digest, size, *, verify=True):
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
        if (
            type(data) is not bytes
            or type(content_type) is not str
            or content_type != "application/octet-stream"
        ):
            raise GuardedStorageConflict("invalid immutable content")
        key, digest, size = self._prepare(key, expected_sha256, len(data), verify=False)
        if not hmac.compare_digest(sha256(data).hexdigest(), digest):
            raise GuardedStorageConflict("immutable content SHA256 mismatch")
        # External durable quota reservation keyed by exact host owner/key
        # MUST commit before conditional side effect can start.
        self.admission(self.owner, key, digest, size, "write")
        # Durable tombstone rejection precedes *all* storage calls, even if
        # an administrative rollback lost the physical fence.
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
        key, digest, size = self._prepare(key, expected_sha256, expected_size)
        state, _, data = self._read_state(key, digest, size)
        if state == "tombstoned":
            raise GuardedStorageTombstoned("immutable data destroyed")
        if state != "exists_same":
            raise GuardedStorageUnavailable("immutable object absent")
        self.audit(self.owner, key, digest, size, "read", "verified")
        return data

    def _read_batch_item(self, key, digest, size, deadline):
        # No capability invocation, Django access or caller context is passed
        # to workers. The fixed owner/bucket port performs the same physical
        # verification as a single read, including live policy and version checks.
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
        """Bounded, ordered, all-or-error reads using this owner only."""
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
                    # Exact durable reservation and live tombstone state are
                    # checked on the original host invocation thread.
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
        key, digest, size = self._prepare(
            key, expected_sha256, expected_size, verify=False
        )
        self.admission(self.owner, key, digest, size, "tombstone")
        self._verify_bucket()
        self._verify_versions(key)
        # A delayed create either loses to the absent-key fence or wins first
        # and is conditionally redacted by exact ETag, after SHA verification.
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
