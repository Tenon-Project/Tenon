"""宿主 Git 推送数据面的单元与 ASGI 协议测试。"""
from __future__ import annotations

import asyncio
import base64
import gzip
import hashlib

import pytest
from asgiref.testing import ApplicationCommunicator

from src.apps.plugin.core.git_push_gateway import grants
from src.apps.plugin.core.git_push_gateway.app import GitPushApplication
from src.apps.plugin.core.git_push_gateway.bundle import BundleResult, bundle_header
from src.apps.plugin.core.git_push_gateway.config import GIT_PATH_RE, GatewaySettings
from src.apps.plugin.core.git_push_gateway.grants import (
    GitPushGrant,
    IssueGrantRequest,
    acquire_lock,
    clear_receipt,
    get_receipt,
    get_status,
    issue_grant,
    lock_cache_key,
    record_receipt,
    release_lock,
    resolve_token,
    session_cache_key,
)
from src.apps.plugin.core.git_push_gateway.pack import PackError, PackVerifier
from src.apps.plugin.core.git_push_gateway.pktline import (
    advertisement_body,
    parse_receive_commands,
    pkt_line,
)
from src.apps.plugin.core.git_push_gateway.s3_multipart import S3MultipartBundleSink


@pytest.fixture
def locmem(settings):
    """用 LocMem 隔离 Grant/回执缓存。"""
    settings.CACHES = {
        "default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"},
    }
    from django.core.cache import cache

    cache.clear()
    yield cache
    cache.clear()


@pytest.mark.parametrize("remaining,expected", [(None, 2048), (1024, 1024), (0, None)])
def test_sdk_git_push_preserves_requested_limit_without_bucket_cap(locmem, monkeypatch, tmp_path, remaining, expected):
    from types import SimpleNamespace
    from src.apps.plugin.core.invocation import InvocationContextManager, PluginInvocationContext
    from src.apps.s3_storage import state
    from src.plugin_sdk.git_push import GitPushIssueRequest
    from src.plugin_sdk.errors import PluginQuotaError
    from src.tests.security.test_host_process_security import _make_gateway

    monkeypatch.setattr(state, "is_s3_configured", lambda: True)
    gateway = _make_gateway(
        plugin_id="training-core", plugin_dir=tmp_path / "plugin",
        data_dir=tmp_path / "data", permissions=("host.git.push",),
    )
    gateway._object_storage_port = lambda: SimpleNamespace(
        remaining_bucket_bytes=lambda _plugin_id: remaining,
    )
    gateway._audit_git_push_credential = lambda **kwargs: None
    req = GitPushIssueRequest(
        namespace="uploads", resource_id="res1", repo="v1",
        object_key="datasets/p/d/v1/v1.bundle", scope={"project_id": "p"},
        max_bytes=2048,
    )
    with InvocationContextManager(PluginInvocationContext(
        "training-core", "training-core", "plugin.route", "route", actor_user_id=7,
    )):
        if expected is None:
            with pytest.raises(PluginQuotaError, match="配额"):
                gateway.call("host.git.push.issue", req)
        else:
            result = gateway.call("host.git.push.issue", req)
            assert result["max_bytes"] == expected
            grant = resolve_token(result["token"])
            assert grant.plugin_id == "training-core"
            assert grant.actor_user_id == 7
            assert grant.storage_object_key == "plugin/training-core/datasets/p/d/v1/v1.bundle"


def _grant(*, repo: str = "v1", plugin_id: str = "demo", max_bytes: int = 1024 * 1024) -> GitPushGrant:
    """构造测试用的 Git 推送授权对象。"""
    return GitPushGrant(
        grant_id="grant-1",
        token_hash="hash",
        plugin_id=plugin_id,
        actor_user_id=1,
        namespace="uploads",
        resource_id="res1",
        repo=repo,
        relative_object_key=f"datasets/p/d/{repo}/{repo}.bundle",
        storage_object_key=f"plugin/{plugin_id}/datasets/p/d/{repo}/{repo}.bundle",
        max_bytes=max_bytes,
        scope=(("project_id", "p"),),
        expires_at=9999999999,
        created_at=1,
    )


def _basic(token: str = "tok") -> bytes:
    """构造 Basic 认证的 Authorization 头值。"""
    return b"Basic " + base64.b64encode(f"oauth2:{token}".encode())


def _scope(path: str, *, method: str = "GET", headers=None, query_string: bytes = b"") -> dict:
    """构造 ASGI HTTP scope。"""
    return {
        "type": "http",
        "method": method,
        "path": path,
        "query_string": query_string,
        "headers": [(b"host", b"panel.example.com"), *_headers(headers)],
    }


def _headers(extra) -> list[tuple[bytes, bytes]]:
    """将可选的额外头列表归一化为字节对列表。"""
    return list(extra or [])


async def _asgi(app, scope, chunks: list[bytes]):
    """以分块请求体驱动 ASGI 应用并返回起始与响应消息。"""
    comm = ApplicationCommunicator(app, scope)
    for index, chunk in enumerate(chunks):
        await comm.send_input({
            "type": "http.request",
            "body": chunk,
            "more_body": index < len(chunks) - 1,
        })
    start = await comm.receive_output(timeout=2)
    body = await comm.receive_output(timeout=2)
    await comm.wait(timeout=2)
    return start, body


def _pack(payload: bytes = b"payload") -> bytes:
    """构造带合法 SHA-1 trailer 的最小 PACK 数据。"""
    data = b"PACK" + (2).to_bytes(4, "big") + (1).to_bytes(4, "big") + payload
    return data + hashlib.sha1(data, usedforsecurity=False).digest()  # nosemgrep: python.lang.security.insecure-hash-algorithms.insecure-hash-algorithm-sha1


def _request_body(*, ref: str = "refs/heads/main") -> bytes:
    """构造单 ref 新建分支的 receive-pack 请求体。"""
    command = b"0" * 40 + b" " + b"a" * 40 + b" " + ref.encode() + b"\x00 report-status\n"
    return pkt_line(command) + b"0000" + _pack()


class FakeSink:
    """记录 bundle 字节的假 S3 写入器。"""

    instances: list["FakeSink"] = []

    def __init__(self, **kwargs):
        """记录构造参数并注册到全局实例列表。"""
        self.kwargs = kwargs
        self.data = bytearray()
        self.started = False
        self.aborted = False
        self.finished = False
        FakeSink.instances.append(self)

    @property
    def bytes_written(self) -> int:
        """已写入字节数。"""
        return len(self.data)

    async def start(self, *, ref: str, commit: str) -> None:
        """记录开始。"""
        self.started = True
        self.ref = ref
        self.commit = commit

    async def write(self, data: bytes) -> None:
        """追加数据。"""
        self.data.extend(data)

    async def finish(self) -> BundleResult:
        """完成并返回摘要。"""
        self.finished = True
        return BundleResult(size_bytes=len(self.data), sha256=hashlib.sha256(self.data).hexdigest())

    async def abort(self) -> None:
        """记录中止。"""
        self.aborted = True


def test_advertisement_and_command_validation():
    """能力声明包含 report-status，命令解析只接受单 ref 新建。"""
    body = advertisement_body()
    expected = (
        b"001f# service=git-receive-pack\n0000"
        + pkt_line(
            b"0" * 40
            + b" capabilities^{}\x00report-status object-format=sha1 agent=tenon-git-gateway/1\n"
        )
        + b"0000"
    )
    assert body == expected
    assert body.startswith(b"001f# service=git-receive-pack\n0000")
    assert body.endswith(b"0000")
    ref_line = body[len(b"001f# service=git-receive-pack\n0000") + 4:]
    assert b"capabilities^{}" in ref_line
    assert b"report-status" in ref_line
    assert b"object-format=sha1" in ref_line

    command = pkt_line(b"0" * 40 + b" " + b"a" * 40 + b" refs/heads/main\x00 report-status\n")
    parsed = parse_receive_commands([command[4:]])
    assert parsed[0].ref == "refs/heads/main"
    assert GIT_PATH_RE.match("/git/uploads/res1/v1.git/info/refs") is not None
    with pytest.raises(Exception):
        parse_receive_commands([command[4:], command[4:]])


def test_pack_verifier_rejects_corrupt_trailer():
    """PACK trailer 不匹配必须拒绝。"""
    pack = bytearray(_pack())
    pack[-1] ^= 0xFF
    verifier = PackVerifier()
    verifier.feed(bytes(pack))
    with pytest.raises(PackError, match="trailer"):
        verifier.finish()


def test_grant_issue_refresh_and_expiry(locmem, monkeypatch):
    """刷新吊销旧 Token，过期 Token 解析失败。"""
    req = IssueGrantRequest(
        plugin_id="demo",
        actor_user_id=1,
        namespace="uploads",
        resource_id="res1",
        repo="v1",
        relative_object_key="datasets/p/d/v1/v1.bundle",
        storage_object_key="plugin/demo/datasets/p/d/v1/v1.bundle",
        max_bytes=1024,
        scope={"project_id": "p"},
    )
    first = issue_grant(req)
    assert resolve_token(first.token) is not None
    second = issue_grant(req)
    assert resolve_token(first.token) is None
    assert resolve_token(second.token) is not None
    with monkeypatch.context() as patch:
        patch.setattr(grants.time, "time", lambda: second.grant.expires_at + 1)
        assert resolve_token(second.token) is None


def test_receipt_status_and_lock(locmem):
    """回执驱动 uploaded 状态，同 scope 锁互斥。"""
    grant = _grant()
    lock = acquire_lock(grant)
    assert lock is not None
    assert acquire_lock(grant) is None
    release_lock(grant, lock)
    assert acquire_lock(grant) is not None

    receipt = record_receipt(grant, ref="refs/heads/main", commit="b" * 40, size_bytes=12, bundle_sha256="c" * 64)
    assert receipt.ref == "refs/heads/main"
    stored = get_receipt("demo", "uploads", "res1", "v1")
    assert stored is not None and stored.bundle_sha256 == "c" * 64
    status = get_status("demo", 1, "uploads", "res1", "v1")
    assert status["state"] == "uploaded"
    assert status["receipt"]["commit"] == "b" * 40

    clear_receipt("demo", "uploads", "res1", "v1")
    assert get_receipt("demo", "uploads", "res1", "v1") is None


def test_stale_lock_without_session_is_taken_over(locmem):
    """进程崩溃后心跳消失，新 push 可以接管陈旧锁而不是等待锁 TTL。"""
    grant = _grant()
    key = lock_cache_key("demo", "uploads", "res1", "v1")
    assert locmem.add(key, "dead-grant", timeout=60)
    lock = acquire_lock(grant)
    assert lock == grant.grant_id
    assert locmem.get(session_cache_key(grant.grant_id)) == grant.grant_id
    release_lock(grant, lock)
    assert locmem.get(key) is None
    assert locmem.get(session_cache_key(grant.grant_id)) is None


def test_status_reports_expired_grant(locmem):
    """Grant 过期后状态明确返回 expired，而不是静默降级为 none。"""
    import types

    req = IssueGrantRequest(
        plugin_id="demo",
        actor_user_id=1,
        namespace="uploads",
        resource_id="res1",
        repo="v1",
        relative_object_key="datasets/p/d/v1/v1.bundle",
        storage_object_key="plugin/demo/datasets/p/d/v1/v1.bundle",
        max_bytes=1024,
        scope={"project_id": "p"},
    )
    issued = issue_grant(req)
    original_time = grants.time
    grants.time = types.SimpleNamespace(time=lambda: issued.grant.expires_at + 1)
    try:
        status = get_status("demo", 1, "uploads", "res1", "v1")
    finally:
        grants.time = original_time
    assert status["state"] == "expired"
    assert status["expires_at"] == issued.grant.expires_at


def test_multipart_sink_uploads_parts_and_aborts(settings):
    """boto3 multipart 调用顺序、分块与 abort 清理。"""
    settings.S3 = {
        "ENDPOINT": "localhost:9000",
        "ACCESS_KEY": "ak",
        "SECRET_KEY": "sk",
        "BUCKET": "bucket",
        "SECURE": False,
    }

    class FakeClient:
        """记录 multipart 上传调用的 boto3 客户端替身。"""

        def __init__(self):
            """初始化调用计数与记录容器。"""
            self.created = 0
            self.parts = []
            self.completed = None
            self.aborted = []

        def create_multipart_upload(self, **kwargs):
            """记录创建 multipart 上传的调用。"""
            self.created += 1
            self.create_kwargs = kwargs
            return {"UploadId": "upload-1"}

        def upload_part(self, **kwargs):
            """记录分块上传调用并返回 ETag。"""
            self.parts.append(kwargs)
            return {"ETag": f'"etag-{kwargs["PartNumber"]}"'}

        def complete_multipart_upload(self, **kwargs):
            """记录完成 multipart 上传的调用。"""
            self.completed = kwargs
            return {}

        def abort_multipart_upload(self, **kwargs):
            """记录中止 multipart 上传的调用。"""
            self.aborted.append(kwargs)
            return {}

    client = FakeClient()
    sink = S3MultipartBundleSink(
        storage_key="plugin/demo/datasets/p/d/v1/v1.bundle",
        part_size_bytes=4,
        client_factory=lambda config: client,
    )
    asyncio.run(_exercise_sink(sink, client))

    class AbortSink(S3MultipartBundleSink):
        """用于验证 abort 流程的写入器子类。"""

        pass

    abort_client = FakeClient()
    abort_sink = AbortSink(
        storage_key="plugin/demo/datasets/p/d/v1/v1.bundle",
        part_size_bytes=4,
        client_factory=lambda config: abort_client,
    )

    async def abort_flow():
        """执行开始、写入、中止的完整流程。"""
        await abort_sink.start(ref="refs/heads/main", commit="a" * 40)
        await abort_sink.write(b"abc")
        await abort_sink.abort()

    asyncio.run(abort_flow())
    assert abort_client.aborted and abort_client.aborted[0]["UploadId"] == "upload-1"


def test_app_rejects_bad_path_method_and_content_type(locmem):
    """非法路径、方法或请求编码必须明确拒绝，而不是进入流式写入。"""
    FakeSink.instances.clear()
    app = GitPushApplication(
        settings_obj=GatewaySettings("127.0.0.1", 8011, 4, 1024 * 1024, 2),
        grant_resolver=lambda token: _grant() if token == "tok" else None,
        writer_factory=FakeSink,
    )
    auth = [(b"authorization", _basic())]

    bad_path = asyncio.run(_asgi(
        app, _scope("/git/uploads/res1/v1.git/unknown", headers=auth), [b""],
    ))
    assert bad_path[0]["status"] == 404

    bad_method = asyncio.run(_asgi(
        app,
        _scope("/git/uploads/res1/v1.git/info/refs", method="POST",
               headers=auth, query_string=b"service=git-receive-pack"),
        [b""],
    ))
    assert bad_method[0]["status"] == 405

    bad_content_type = asyncio.run(_asgi(
        app,
        _scope("/git/uploads/res1/v1.git/git-receive-pack", method="POST", headers=auth),
        [_request_body()],
    ))
    assert bad_content_type[0]["status"] == 415
    assert FakeSink.instances == []


def test_app_corrupt_pack_aborts_and_releases_lock(locmem):
    """PACK trailer 损坏时回 report-status、abort multipart 且不写回执。"""
    FakeSink.instances.clear()
    grant = _grant()
    app = GitPushApplication(
        settings_obj=GatewaySettings("127.0.0.1", 8011, 4, 1024 * 1024, 2),
        grant_resolver=lambda token: grant if token == "tok" else None,
        writer_factory=FakeSink,
    )
    body = bytearray(_request_body())
    body[-1] ^= 0xFF
    headers = [
        (b"authorization", _basic()),
        (b"content-type", b"application/x-git-receive-pack-request"),
    ]
    start, response = asyncio.run(_asgi(
        app,
        _scope("/git/uploads/res1/v1.git/git-receive-pack", method="POST", headers=headers),
        [bytes(body)],
    ))
    assert start["status"] == 200
    assert b"unpack " in response["body"]
    assert FakeSink.instances[0].aborted
    assert get_receipt("demo", "uploads", "res1", "v1") is None
    lock = acquire_lock(grant)
    assert lock is not None
    release_lock(grant, lock)


def test_app_rejects_oversize_bundle_and_aborts(locmem):
    """超过 Grant 上限时返回 413、abort multipart 且释放锁。"""
    FakeSink.instances.clear()
    grant = _grant(max_bytes=10)
    app = GitPushApplication(
        settings_obj=GatewaySettings("127.0.0.1", 8011, 4, 1024 * 1024, 2),
        grant_resolver=lambda token: grant if token == "tok" else None,
        writer_factory=FakeSink,
    )
    headers = [
        (b"authorization", _basic()),
        (b"content-type", b"application/x-git-receive-pack-request"),
    ]
    start, _response = asyncio.run(_asgi(
        app,
        _scope("/git/uploads/res1/v1.git/git-receive-pack", method="POST", headers=headers),
        [_request_body()],
    ))
    assert start["status"] == 413
    assert FakeSink.instances[0].aborted
    lock = acquire_lock(grant)
    assert lock is not None
    release_lock(grant, lock)


async def _exercise_sink(sink: S3MultipartBundleSink, client) -> None:
    """驱动一次成功 multipart 写入。"""
    await sink.start(ref="refs/heads/main", commit="a" * 40)
    await sink.write(b"0123456789")
    result = await sink.finish()
    assert result.size_bytes == 10
    assert result.sha256 == hashlib.sha256(b"0123456789").hexdigest()
    assert client.created == 1
    assert [part["PartNumber"] for part in client.parts] == [1, 2, 3]
    assert client.completed["UploadId"] == "upload-1"


def test_app_get_auth_and_advertisement(locmem):
    """GET 需要 Basic Token；成功返回 receive-pack 广告。"""
    app = GitPushApplication(
        settings_obj=GatewaySettings("127.0.0.1", 8011, 1024, 1024 * 1024, 2),
        grant_resolver=lambda token: _grant() if token == "tok" else None,
        writer_factory=FakeSink,
    )
    path = "/git/uploads/res1/v1.git/info/refs"
    unauth = asyncio.run(_asgi(app, _scope(path, query_string=b"service=git-receive-pack"), [b""]))
    assert unauth[0]["status"] == 401
    assert (b"www-authenticate", b'Basic realm="Dataset Git Upload"') in unauth[0]["headers"]
    assert b"tok" not in unauth[1]["body"]

    invalid = asyncio.run(_asgi(
        app,
        _scope(path, query_string=b"service=git-receive-pack",
               headers=[(b"authorization", _basic("wrong-token"))]),
        [b""],
    ))
    assert invalid[0]["status"] == 401
    assert b"wrong-token" not in invalid[1]["body"]

    missing_service = asyncio.run(_asgi(
        app,
        _scope(path, headers=[(b"authorization", _basic())]),
        [b""],
    ))
    assert missing_service[0]["status"] == 403

    headers = [(b"authorization", _basic())]
    ok = asyncio.run(_asgi(
        app,
        _scope(path, query_string=b"service=git-receive-pack", headers=headers),
        [b""],
    ))
    assert ok[0]["status"] == 200
    assert ok[1]["body"].startswith(b"001f# service=git-receive-pack\n")


def test_app_post_streams_bundle_and_writes_receipt(locmem):
    """POST 流式写 bundle、校验 PACK 并写回执。"""
    FakeSink.instances.clear()
    app = GitPushApplication(
        settings_obj=GatewaySettings("127.0.0.1", 8011, 4, 1024 * 1024, 2),
        grant_resolver=lambda token: _grant() if token == "tok" else None,
        writer_factory=FakeSink,
    )
    body = _request_body()
    headers = [
        (b"authorization", _basic()),
        (b"content-type", b"application/x-git-receive-pack-request"),
        (b"content-length", str(len(body)).encode()),
    ]
    start, response = asyncio.run(_asgi(
        app,
        _scope("/git/uploads/res1/v1.git/git-receive-pack", method="POST", headers=headers),
        [body[:5], body[5:]],
    ))
    assert start["status"] == 200
    assert response["body"] == b"000eunpack ok\n0017ok refs/heads/main\n0000"
    sink = FakeSink.instances[0]
    assert sink.started and sink.finished and not sink.aborted
    assert bytes(sink.data).startswith(bundle_header("refs/heads/main", "a" * 40))
    receipt = get_receipt("demo", "uploads", "res1", "v1")
    assert receipt is not None
    assert receipt.size_bytes == len(sink.data)


def test_app_accepts_gzip_and_rejects_bad_scope(locmem):
    """gzip 请求体流式解压；Token scope 不匹配 403。"""
    FakeSink.instances.clear()
    app = GitPushApplication(
        settings_obj=GatewaySettings("127.0.0.1", 8011, 4, 1024 * 1024, 2),
        grant_resolver=lambda token: _grant() if token == "tok" else None,
        writer_factory=FakeSink,
    )
    body = gzip.compress(_request_body())
    headers = [
        (b"authorization", _basic()),
        (b"content-type", b"application/x-git-receive-pack-request"),
        (b"content-encoding", b"gzip"),
        (b"transfer-encoding", b"chunked"),
    ]
    start, response = asyncio.run(_asgi(
        app,
        _scope("/git/uploads/res1/v1.git/git-receive-pack", method="POST", headers=headers),
        [body],
    ))
    assert start["status"] == 200
    assert response["body"].startswith(b"000eunpack ok\n")

    bad = asyncio.run(_asgi(
        app,
        _scope(
            "/git/uploads/other/v1.git/info/refs",
            query_string=b"service=git-receive-pack",
            headers=[(b"authorization", _basic())],
        ),
        [b""],
    ))
    assert bad[0]["status"] == 403


def test_app_disconnect_aborts_multipart(locmem):
    """客户端在 pack 中途断开时 abort，且不写回执。"""
    FakeSink.instances.clear()
    app = GitPushApplication(
        settings_obj=GatewaySettings("127.0.0.1", 8011, 4, 1024 * 1024, 2),
        grant_resolver=lambda token: _grant() if token == "tok" else None,
        writer_factory=FakeSink,
    )
    body = _request_body()
    pack = _pack()
    header_len = len(body) - len(pack)
    headers = [
        (b"authorization", _basic()),
        (b"content-type", b"application/x-git-receive-pack-request"),
    ]
    scope = _scope("/git/uploads/res1/v1.git/git-receive-pack", method="POST", headers=headers)

    async def flow():
        """模拟客户端在 pack 中途断开的交互序列。"""
        comm = ApplicationCommunicator(app, scope)
        await comm.send_input({
            "type": "http.request",
            "body": body[:header_len + 5],
            "more_body": True,
        })
        await asyncio.sleep(0.05)
        await comm.send_input({"type": "http.disconnect"})
        await asyncio.sleep(0.1)

    asyncio.run(flow())
    assert FakeSink.instances and FakeSink.instances[0].aborted
    assert get_receipt("demo", "uploads", "res1", "v1") is None
