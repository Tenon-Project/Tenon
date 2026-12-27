"""受管镜像准入测试：构建结果核验、所有者/架构/资源池绑定与撤销语义。"""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone, timedelta
from types import SimpleNamespace

import pytest

from src.apps.core.runtime_control import managed_images
from src.apps.core.runtime_control.tests.test_runtime_contracts import (
    IMAGE_DIGEST, RESOURCE_ID, _create_inventory_host, _create_pool, _placement_requirement,
)

OWNER = "sample-plugin"
ORIGIN = "https://workspace-builder.example.test"
REPOSITORY = "registry.example.test/runtime/workspace"
ARCH = "x86_64"
JOB = "00000000-0000-4000-8000-000000000001:x86_64:1"
RECIPE = "1" * 64
MANIFEST = json.dumps({
    "schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
    "config": {"digest": "sha256:" + "c" * 64},
    "layers": [{"digest": "sha256:" + "d" * 64}],
}, separators=(",", ":"))
DIGEST = "sha256:" + hashlib.sha256(MANIFEST.encode()).hexdigest()


def _request(**overrides):
    """构造镜像准入请求字典，可用 overrides 覆盖字段。"""
    return {"job_id": JOB, "arch": ARCH, "image_digest": DIGEST, "recipe_hash": RECIPE, **overrides}


def _receipt(**overrides):
    """构造构建器成功回执字典，可用 overrides 覆盖字段以模拟异常结果。"""
    return {"job_id": JOB, "arch": ARCH, "recipe_hash": RECIPE, "digest": DIGEST,
            "state": "succeeded", "scan": "clean", "finished_at": datetime.now(timezone.utc).isoformat(), "registry_repository": REPOSITORY,
            "image_ref": REPOSITORY + "@" + DIGEST, "manifest": MANIFEST,
            "scan_ref": "minio-object://reports/scan", "sbom_ref": "minio-object://reports/sbom",
            "lock_ref": "minio-object://reports/lock", **overrides}


def _configure(settings, tmp_path, pool_id, *, owner=OWNER, **overrides):
    """写入受管镜像策略文件并指向 settings，返回路径与策略内容。"""
    path = tmp_path / "policies.json"
    value = {"builder_origin": ORIGIN, "repository": REPOSITORY,
             "token_file": str(tmp_path / "token"), "ca_file": None,
             "pool_ids": [str(pool_id)], **overrides}
    path.write_text(json.dumps({owner: value}))
    settings.RUNTIME_MANAGED_IMAGE_POLICIES_FILE = str(path)
    return path, value


@pytest.mark.django_db
@pytest.mark.parametrize("changed", [
    {"state": "failed"}, {"scan": "dirty"}, {"job_id": JOB.replace(":1", ":2")},
    {"arch": "arm64"}, {"recipe_hash": "2" * 64},
    {"registry_repository": "registry.example.test/foreign/runtime"}, {"image_ref": "other/repo@" + DIGEST},
    {"manifest": MANIFEST + " "}, {"scan_ref": ""}, {"lock_ref": ""},
])
def test_admission_rejects_unverified_source_result(settings, tmp_path, monkeypatch, changed):
    """构建回执状态、扫描、作业、架构、仓库或清单不匹配时准入被拒绝。"""
    from src.apps.core.runtime_control.models import RuntimeManagedImageAdmission
    _configure(settings, tmp_path, uuid.uuid4())
    monkeypatch.setattr(managed_images, "_fetch_builder_result", lambda *_: _receipt(**changed))
    with pytest.raises(managed_images.ManagedImageUnavailable):
        managed_images.admit_managed_image(owner=OWNER, value=_request())
    assert RuntimeManagedImageAdmission.objects.count() == 0


@pytest.mark.django_db
@pytest.mark.parametrize("invalid", [
    {"owner_plugin_id": "foreign"}, {"builder_url": "https://evil.test"}, {"repository": REPOSITORY},
    {"arch": "arm64"}, {"job_id": "../../outside"}, {"recipe_hash": "wrong"},
])
def test_admission_rejects_untyped_authority_injection(settings, tmp_path, monkeypatch, invalid):
    """请求中注入非法所有者、URL、仓库等字段时在触达构建器前被拒绝。"""
    _configure(settings, tmp_path, uuid.uuid4())
    def fail(*args):
        """占位回调：非法请求不应触达构建器，触达即判定失败。"""
        pytest.fail("invalid request must not reach builder")
    monkeypatch.setattr(managed_images, "_fetch_builder_result", fail)
    with pytest.raises(ValueError):
        managed_images.admit_managed_image(owner=OWNER, value=_request(**invalid))


@pytest.mark.django_db
def test_admitted_digest_is_bound_to_owner_arch_pool_and_retirement(settings, tmp_path, monkeypatch):
    """准入摘要绑定所有者/架构/资源池，策略移除与撤销后均 fail-closed。"""
    from src.apps.core.runtime_control.models import RuntimeManagedImageAdmission, RuntimePoolHostMembership
    from src.apps.core.runtime_control.registry import NoEligibleRuntimeHost, RuntimePlacementService, RuntimePoolUnavailable

    pool = _create_pool(architectures=[ARCH, "arm64"], allowed_image_digests=[IMAGE_DIGEST])
    foreign_pool = _create_pool(architectures=[ARCH], allowed_image_digests=[IMAGE_DIGEST])
    for target in (pool, foreign_pool):
        RuntimePoolHostMembership.objects.create(pool=target, host=_create_inventory_host(architecture=ARCH, labels={"resource": "enabled"}))
    RuntimePoolHostMembership.objects.create(pool=pool, host=_create_inventory_host(architecture="arm64", labels={"resource": "enabled"}))
    path, policy = _configure(settings, tmp_path, pool.id)
    monkeypatch.setattr(managed_images, "_fetch_builder_result", lambda *_: _receipt())
    with pytest.raises(PermissionError):
        managed_images.admit_managed_image(owner="other-plugin", value=_request())
    with pytest.raises(managed_images.ManagedImageUnavailable):
        managed_images.admit_managed_image(owner=OWNER, value=_request(image_digest=IMAGE_DIGEST))
    assert managed_images.admit_managed_image(owner=OWNER, value=_request()) == {
        "admitted": True, "repository": REPOSITORY, "image_digest": DIGEST, "architecture": ARCH,
    }
    assert managed_images.admit_managed_image(owner=OWNER, value=_request())["admitted"]
    image_identity = {"architecture": ARCH, "image_digest": DIGEST}
    assert managed_images.check_managed_image(owner=OWNER, value=image_identity)["admitted"]
    assert not managed_images.check_managed_image(owner="other-plugin", value=image_identity)["admitted"]
    assert managed_images.verify_managed_image(owner=OWNER, value=image_identity)["verified"]
    monkeypatch.setattr(managed_images, "_fetch_builder_result", lambda *_: {"state": "failed"})
    with pytest.raises(managed_images.ManagedImageUnavailable):
        managed_images.verify_managed_image(owner=OWNER, value=image_identity)
    monkeypatch.setattr(managed_images, "_fetch_builder_result", lambda *_: _receipt())
    assert RuntimeManagedImageAdmission.objects.count() == 1
    service = RuntimePlacementService()
    requirements = _placement_requirement(image_digest=DIGEST, owner_plugin_id=OWNER)
    assert len(service.eligible_hosts(pool_id=pool.id, requirement=requirements)) == 1
    path.write_text(json.dumps({OWNER: {**policy, "repository": "registry.example.test/foreign/runtime"}}))
    assert not managed_images.check_managed_image(owner=OWNER, value=image_identity)["admitted"]
    assert not service.eligible_hosts(pool_id=pool.id, requirement=requirements)
    path.write_text(json.dumps({OWNER: policy}))
    assert not service.eligible_hosts(pool_id=foreign_pool.id, requirement=requirements)
    assert not service.eligible_hosts(pool_id=pool.id, requirement=_placement_requirement(image_digest=DIGEST, architecture="arm64", owner_plugin_id=OWNER))
    assert not service.eligible_hosts(pool_id=pool.id, requirement=_placement_requirement(image_digest=DIGEST, owner_plugin_id="other-plugin"))
    assert not service.eligible_hosts(pool_id=pool.id, requirement=_placement_requirement(image_digest=DIGEST))
    assert service.eligible_hosts(pool_id=pool.id, requirement=_placement_requirement())  # 旧策略保持不变
    from src.apps.plugin.tests.ports.test_runtime_control_port import _gateway
    choices = {"pool_id": str(pool.id), "storage_mode": "node_local", "cpu_millicores": 1000,
               "memory_bytes": 2 * 1024**3, "disk_bytes": 10 * 1024**3,
               "candidates": [{"architecture": "arm64", "image_digest": DIGEST},
                              {"architecture": "x86_64", "image_digest": DIGEST}]}
    gateway = _gateway({"runtime.control"})
    assert gateway.call("runtime.placement.choose", choices) == {"architecture": ARCH, "image_digest": DIGEST}
    managed_pool = _create_pool(architectures=["amd64", "x86_64"], allowed_image_digests=[])
    RuntimePoolHostMembership.objects.create(pool=managed_pool, host=_create_inventory_host(labels={"resource": "enabled"}))
    path.write_text(json.dumps({OWNER: {**policy, "pool_ids": [str(pool.id), str(managed_pool.id)]}}))
    pool_rows = _gateway({"runtime.read"}).call("runtime.pools.list", {"user_id": 1, "username": "test", "is_superuser": True})
    managed_row = next(row for row in pool_rows if row["id"] == str(managed_pool.id))
    assert managed_row["architectures"] == [ARCH] and managed_row["available"] is True
    path.write_text(json.dumps({OWNER: policy}))
    # 两种旧架构都在运维 allowlist 中，但首选的 ARM64 宿主已满；
    # 目标选择必须尝试符合条件的 x86_64 宿主。
    from src.apps.core.runtime_control.models import RuntimeHost
    RuntimeHost.objects.filter(pool_memberships__pool=pool, architecture="arm64").update(starting_count=2)
    legacy_choices = {**choices, "candidates": [{"architecture": "arm64", "image_digest": IMAGE_DIGEST},
                                                {"architecture": ARCH, "image_digest": IMAGE_DIGEST}]}
    assert gateway.call("runtime.placement.choose", legacy_choices) == {"architecture": ARCH, "image_digest": IMAGE_DIGEST}
    assert gateway.call("runtime.placement.choose", {**choices, "pool_id": str(foreign_pool.id)}) == {"architecture": None, "image_digest": None}
    with pytest.raises(PermissionError):
        _gateway({"runtime.lease.read"}).call("runtime.placement.choose", choices)
    with pytest.raises(ValueError):
        gateway.call("runtime.placement.choose", {**choices, "owner_plugin_id": "another"})
    with pytest.raises(ValueError):
        gateway.call("runtime.placement.choose", {**choices, "candidates": [choices["candidates"][0]] * 2})
    with pytest.raises(RuntimePoolUnavailable, match="owner differs"):
        service.ensure_placement(owner_plugin_id="other-plugin", pool_id=pool.id, requirement=requirements, storage_location_ref=f"resource-volume://{RESOURCE_ID}")
    with pytest.raises(NoEligibleRuntimeHost):
        service.ensure_placement(owner_plugin_id="other-plugin", pool_id=pool.id, requirement=_placement_requirement(image_digest=DIGEST), storage_location_ref=f"resource-volume://{RESOURCE_ID}")
    placement = service.ensure_placement(owner_plugin_id=OWNER, pool_id=pool.id,
                                         requirement=_placement_requirement(image_digest=DIGEST), storage_location_ref=f"resource-volume://{RESOURCE_ID}")
    assert placement.placement.architecture == ARCH
    assert placement.placement.owner_plugin_id == OWNER
    with pytest.raises(PermissionError, match="retained"):
        managed_images.revoke_managed_image(owner=OWNER, value={"architecture": ARCH, "image_digest": DIGEST})
    # 保留历史放置记录，但不再存在当前租约/放置。
    placement.placement.is_current = False
    placement.placement.save(update_fields=["is_current"])
    assert managed_images.revoke_managed_image(owner="other-plugin", value={"architecture": ARCH, "image_digest": DIGEST})["revoked"]
    assert service.eligible_hosts(pool_id=pool.id, requirement=requirements)
    assert managed_images.revoke_managed_image(owner=OWNER, value={"architecture": ARCH, "image_digest": DIGEST})["revoked"]
    assert not service.eligible_hosts(pool_id=pool.id, requirement=requirements)
    with pytest.raises(PermissionError, match="revoked"):
        managed_images.admit_managed_image(owner=OWNER, value=_request())
    # 另一个不同的旧成功构建不能绕过已撤销状态。
    monkeypatch.setattr(managed_images, "_fetch_builder_result", lambda *_: _receipt(
        job_id=JOB.replace(":1", ":2"), finished_at=(datetime.now(timezone.utc) - timedelta(minutes=10)).isoformat(),
    ))
    with pytest.raises(PermissionError, match="revoked"):
        managed_images.admit_managed_image(owner=OWNER, value=_request(job_id=JOB.replace(":1", ":2")))
    # 策略移除与来源映射歧义均保持 fail-closed。
    path.write_text(json.dumps({OWNER: policy, "other-plugin": policy}))
    assert not service.eligible_hosts(pool_id=pool.id, requirement=requirements)
    with pytest.raises(managed_images.ManagedImageUnavailable):
        managed_images.admit_managed_image(owner=OWNER, value=_request())
    settings.RUNTIME_MANAGED_IMAGE_POLICIES_FILE = ""
    assert not service.eligible_hosts(pool_id=pool.id, requirement=requirements)
    assert service.eligible_hosts(pool_id=pool.id, requirement=_placement_requirement())


@pytest.mark.django_db
def test_permission_and_owner_bound_placement_capability(settings, tmp_path, monkeypatch):
    """镜像准入与放置解析按调用方权限、所有者绑定与宿主状态严格过滤。"""
    from src.apps.core.runtime_control.models import RuntimePoolHostMembership
    from src.apps.core.runtime_control.registry import RuntimePlacementService
    from src.apps.plugin.tests.ports.test_runtime_control_port import _gateway
    pool = _create_pool()
    RuntimePoolHostMembership.objects.create(pool=pool, host=_create_inventory_host(labels={"resource": "enabled"}))
    _configure(settings, tmp_path, pool.id)
    monkeypatch.setattr(managed_images, "_fetch_builder_result", lambda *_: _receipt())
    with pytest.raises(PermissionError):
        _gateway({"runtime.control"}).call("runtime.image.admit", _request())
    worker = _gateway({"runtime.image.admit", "runtime.lease.read"})
    with pytest.raises(PermissionError, match="background Worker"):
        worker.call("runtime.image.admit", _request())
    monkeypatch.setattr(worker, "_trusted_invocation_identity", lambda: SimpleNamespace(source="worker"))
    assert worker.call("runtime.image.admit", _request())["admitted"]
    image_identity = {"architecture": ARCH, "image_digest": DIGEST}
    assert worker.call("runtime.image.check", image_identity)["admitted"]
    assert worker.call("runtime.image.verify", image_identity)["verified"]
    read_client = _gateway({"runtime.image.admit"})
    assert read_client.call("runtime.image.check", image_identity)["admitted"]
    with pytest.raises(PermissionError, match="background Worker"):
        read_client.call("runtime.image.verify", image_identity)
    from src.apps.plugin.core.invocation import InvocationContextManager, create_invocation_context
    from src.apps.user_manager.models import User
    from src.apps.auth import service as auth_service
    admin = User.objects.create(userName="managed-admission-admin", password="test", passwordSalt=uuid.uuid4().hex)
    regular = User.objects.create(userName="managed-admission-regular", password="test", passwordSalt=uuid.uuid4().hex)
    monkeypatch.setattr(auth_service, "is_super_admin_user", lambda user_id: user_id == admin.id)
    def invoke(caller, capability, name, user):
        """构造指定调用方、能力与用户的调用上下文管理器。"""
        return InvocationContextManager(create_invocation_context(caller_plugin_id=caller, target_plugin_id=OWNER,
            capability=capability, callable_name=name, actor_user_id=user))
    with invoke("guard", "plugin.guard", "execute", admin.id):
        assert read_client.call("runtime.image.verify", image_identity)["verified"]
        with pytest.raises(PermissionError, match="background Worker"):
            read_client.call("runtime.image.admit", _request())
    with invoke("system", "plugin.route", "apply", admin.id):
        assert read_client.call("runtime.image.verify", image_identity)["verified"]
    for caller, capability, name, user in (
        ("guard", "plugin.guard", "preview", admin.id), ("guard", "plugin.guard", "execute", regular.id),
        ("system", "plugin.route", "apply", regular.id), ("other-plugin", "plugin.api", "apply", admin.id),
        ("system", "plugin.websocket", "apply", admin.id),
    ):
        with invoke(caller, capability, name, user), pytest.raises(PermissionError):
            read_client.call("runtime.image.verify", image_identity)
    admin.disable = True
    admin.save(update_fields=["disable"])
    with invoke("guard", "plugin.guard", "execute", admin.id), pytest.raises(PermissionError):
        read_client.call("runtime.image.verify", image_identity)
    with pytest.raises(PermissionError):
        _gateway({"runtime.read"}).call("runtime.image.check", image_identity)
    assert worker.call("runtime.placement.resolve", RESOURCE_ID) == {"resource_id": RESOURCE_ID, "pool_id": None, "architecture": None, "disk_hard_quota": None}
    RuntimePlacementService().ensure_placement(owner_plugin_id=OWNER, pool_id=pool.id,
        requirement=_placement_requirement(image_digest=DIGEST), storage_location_ref=f"resource-volume://{RESOURCE_ID}")
    assert worker.call("runtime.placement.resolve", RESOURCE_ID) == {"resource_id": RESOURCE_ID, "pool_id": str(pool.id), "architecture": ARCH, "disk_hard_quota": True}
    from django.utils import timezone as dj_timezone
    from src.apps.core.runtime_control.models import RuntimeHost
    host = RuntimeHost.objects.get(pool_memberships__pool=pool)
    host.capabilities.update(storage_backend="zfs_dataset", disk_quota_metric="referenced_bytes", inode_quota=False)
    host.save(update_fields=["capabilities"])
    assert worker.call("runtime.placement.resolve", RESOURCE_ID) == {
        "resource_id": RESOURCE_ID, "pool_id": str(pool.id), "architecture": ARCH,
        "disk_hard_quota": True, "storage_backend": "zfs_dataset", "disk_quota_metric": "referenced_bytes",
        "storage_backend_verified_at": int(host.capability_verified_at.timestamp()),
    }
    RuntimeHost.objects.filter(pool_memberships__pool=pool).update(probe_expires_at=dj_timezone.now() - timedelta(seconds=1))
    stale = worker.call("runtime.placement.resolve", RESOURCE_ID)
    assert stale["disk_hard_quota"] is None and "storage_backend" not in stale
    with pytest.raises(PermissionError):
        _gateway({"runtime.read"}).call("runtime.placement.resolve", RESOURCE_ID)
    worker._plugin.plugin_id = "different-plugin"
    assert worker.call("runtime.placement.resolve", RESOURCE_ID) == {"resource_id": RESOURCE_ID, "pool_id": None, "architecture": None, "disk_hard_quota": None}


@pytest.mark.django_db
def test_tls_builder_roundtrip_and_redirect_rejected(settings, tmp_path):
    """真实 HTTPS 传输：证书、鉴权、精确路径、摘要校验与拒绝重定向。"""
    import ipaddress
    import ssl
    from datetime import datetime, timedelta, UTC
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from threading import Thread

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.now(UTC)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=1)).add_extension(x509.SubjectAlternativeName([
                x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    cert_file, key_file = tmp_path / "tls.pem", tmp_path / "tls.key"
    cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_file.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    token = "x" * 48
    token_file = tmp_path / "token"
    token_file.write_text(token)
    seen = []

    class Handler(BaseHTTPRequestHandler):
        """测试用 TLS HTTP 处理器：校验 Bearer 令牌与精确路径，其余返回错误。"""

        def log_message(self, *_args):
            """静默请求日志，避免测试输出噪音。"""
            pass

        def do_GET(self):
            """处理 GET 请求：按路径返回回执、401、404 或 302 重定向。"""
            seen.append((self.path, self.headers.get("Authorization")))
            if self.headers.get("Authorization") != "Bearer " + token:
                self.send_error(401)
                return
            if self.path.endswith((":2", ":2/verify")):
                self.send_response(302)
                self.send_header("Location", "/v1/jobs/" + JOB)
                self.end_headers()
                return
            if self.path not in ("/v1/jobs/" + JOB, "/v1/jobs/" + JOB + "/verify"):
                self.send_error(404)
                return
            raw = json.dumps(_receipt()).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(cert_file), str(key_file))
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        origin = f"https://127.0.0.1:{server.server_port}"
        _configure(settings, tmp_path, uuid.uuid4(), builder_origin=origin, token_file=str(token_file), ca_file=str(cert_file))
        assert managed_images.admit_managed_image(owner=OWNER, value=_request())["admitted"]
        from src.apps.plugin.core.port_adapters import NetworkPortAdapter
        policy = managed_images.managed_builder_tls_policy(owner=OWNER, url=origin + "/v1/jobs/" + JOB)
        assert policy is not None and policy.ca_file == str(cert_file)
        assert managed_images.managed_builder_tls_policy(owner="other-plugin", url=origin) is None
        assert managed_images.managed_builder_tls_policy(owner=OWNER, url="https://different.example") is None
        port = NetworkPortAdapter(egress_definition={"hosts": ["127.0.0.1"], "schemes": ["https"], "methods": ["GET"], "allow_private_network": True}, host_tls_policy=policy)
        assert port.request("GET", origin + "/v1/jobs/" + JOB, headers={"Authorization": "Bearer " + token}).status_code == 200
        with pytest.raises(PermissionError, match="origin mismatch"):
            port.request("GET", "https://different.example", headers={"Authorization": "Bearer " + token})
        with pytest.raises(PermissionError, match="禁止重定向"):
            port.request("GET", origin + "/v1/jobs/" + JOB.replace(":1", ":2"), headers={"Authorization": "Bearer " + token})
        with pytest.raises(managed_images.ManagedImageUnavailable):
            managed_images.admit_managed_image(owner=OWNER, value=_request(job_id=JOB.replace(":1", ":2")))
        assert [path for path, _ in seen] == ["/v1/jobs/" + JOB + "/verify", "/v1/jobs/" + JOB, "/v1/jobs/" + JOB.replace(":1", ":2"), "/v1/jobs/" + JOB.replace(":1", ":2") + "/verify"]
        assert all(auth == "Bearer " + token for _, auth in seen)
        # 构建器对缺失的固定镜像返回 not-found。
        with pytest.raises(managed_images.ManagedImageUnavailable):
            managed_images.admit_managed_image(owner=OWNER, value=_request(job_id=JOB.replace(":1", ":3")))
        assert seen[-1][0].endswith(":3/verify")
        # 缺失已配置的 TLS 信任必须失败，不得降级为不安全 HTTP。
        _configure(settings, tmp_path, uuid.uuid4(), builder_origin=origin, token_file=str(token_file), ca_file=None)
        with pytest.raises(managed_images.ManagedImageUnavailable):
            managed_images.admit_managed_image(owner=OWNER, value=_request())
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


@pytest.mark.django_db
def test_optional_real_isolated_builder_to_host_placement(settings, tmp_path, monkeypatch):
    """可选手动冒烟：真实隔离构建器/仓库、真实宿主 SDK 与数据库。

    常规测试套件使用自带的 TLS 测试服务器，从不依赖外部服务或密钥。
    本手动冒烟必须指向一次性的本地构建器，并使用 pytest 的隔离数据库，
    绝不使用部署数据库。
    """
    import os
    from urllib.parse import urlsplit
    from src.apps.core.runtime_control.models import RuntimePoolHostMembership
    from src.apps.core.runtime_control.registry import RuntimePlacementService
    from src.apps.plugin.tests.ports.test_runtime_control_port import _gateway

    keys = ("ORIGIN", "CA_FILE", "TOKEN_FILE", "REPOSITORY", "JOB_ID", "DIGEST", "RECIPE_HASH")
    values = {key: os.getenv("TENON_TEST_MANAGED_BUILDER_" + key) for key in keys}
    if not all(values.values()):
        pytest.skip("isolated real builder smoke not configured")
    if urlsplit(values["ORIGIN"]).hostname != "127.0.0.1":
        pytest.fail("real builder smoke must use disposable loopback HTTPS")
    arch = values["JOB_ID"].split(":")[1]
    pool = _create_pool(architectures=[arch], allowed_image_digests=[])
    RuntimePoolHostMembership.objects.create(pool=pool, host=_create_inventory_host(
        architecture=arch, labels={"resource": "enabled"},
    ))
    _configure(settings, tmp_path, pool.id, builder_origin=values["ORIGIN"],
               ca_file=values["CA_FILE"], token_file=values["TOKEN_FILE"], repository=values["REPOSITORY"])
    gateway = _gateway({"runtime.image.admit", "runtime.lease.read"})
    monkeypatch.setattr(gateway, "_trusted_invocation_identity", lambda: SimpleNamespace(source="worker"))
    value = {"job_id": values["JOB_ID"], "arch": arch, "image_digest": values["DIGEST"], "recipe_hash": values["RECIPE_HASH"]}
    if os.getenv("TENON_TEST_MANAGED_BUILDER_EXPECT_FAILURE") == "1":
        from src.apps.core.runtime_control.models import RuntimeManagedImageAdmission
        with pytest.raises(managed_images.ManagedImageUnavailable):
            gateway.call("runtime.image.admit", value)
        assert RuntimeManagedImageAdmission.objects.count() == 0
        assert not RuntimePlacementService().eligible_hosts(pool_id=pool.id,
            requirement=_placement_requirement(image_digest=values["DIGEST"], architecture=arch, owner_plugin_id=OWNER))
        return
    assert gateway.call("runtime.image.admit", value)["admitted"]
    assert gateway.call("runtime.image.verify", {"architecture": arch, "image_digest": values["DIGEST"]})["verified"]
    placement = RuntimePlacementService().ensure_placement(owner_plugin_id=OWNER, pool_id=pool.id,
        requirement=_placement_requirement(image_digest=values["DIGEST"], architecture=arch),
        storage_location_ref=f"resource-volume://{RESOURCE_ID}")
    assert placement.placement.architecture == arch
    assert placement.placement.image_digest == values["DIGEST"]
    assert gateway.call("runtime.placement.resolve", RESOURCE_ID)["architecture"] == arch
    with pytest.raises(managed_images.ManagedImageUnavailable):
        gateway.call("runtime.image.admit", {**value, "image_digest": "sha256:" + "0" * 64})
