"""个人扩展安装：来源校验、归档边界与任务生命周期。

覆盖策略拒绝（非 https/凭据/仓库根地址/坏声明）、归档安全（穿越、链接、
超限）、安装落库（个人作用域、同名冲突、幂等重放）与任务状态机
（推进、取消竞争、结束拒取消）。下载边界用本地桩服务验证，不访问外网。
来源与 MCP 端点不做 IP 归属限制（私网/回环地址放行），见 network_rules。
"""
from __future__ import annotations

import io
import json
import tarfile
import zipfile

import pytest

from src.apps.agent import repositories as repo
from src.apps.agent.models import AgentMcpCredential, AgentMcpServer, AgentSkill
from src.apps.agent.services import extension_install as install
from src.apps.agent.services import extension_install_runner as runner
from src.apps.agent.services import mcp_credentials as credentials
from src.apps.agent.services.extension_install import InstallValidationError
from src.apps.agent.services.mcp_credentials import McpCredentialError
from pathlib import Path
from src.apps.user_manager.models import User

SKILL_MANIFEST = {
    "key": "deploy-runbook",
    "display_name": "部署手册",
    "description": "标准化部署步骤",
    "instructions": "先确认版本，再滚动重启。",
    "allowed_tools": ["read_plan"],
}
MCP_MANIFEST = {
    "key": "docs-search",
    "display_name": "文档检索",
    "endpoint_url": "https://mcp.example.invalid/mcp",
    "tools": [{"name": "search", "description": "搜索", "input_schema": {"type": "object"}}],
}


@pytest.fixture
def actors(db) -> dict[str, User]:
    """两个可管理个人 MCP 的用户（凭据 API 测试用）。"""
    from src.tests.security.fixtures import grant_user_codes

    users: dict[str, User] = {}
    for name in ("owner", "other"):
        account = User.objects.create(userName=f"cred2-{name}", password="x", passwordSalt=name)
        grant_user_codes(account, "useAgent", group_key=f"cred2-role-{name}", group_name=name)
        users[name] = account
    return users


def _client(account: User):
    """带真实 JWT 的 API 客户端。"""
    from src.apps.core.authz.cache import invalidate_user_permissions
    from rest_framework.test import APIClient
    from src.util.jwtUtils import generate_access_token

    invalidate_user_permissions(account.id)
    api = APIClient()
    api.credentials(HTTP_AUTHORIZATION=f"Bearer {generate_access_token(account.id, account.userName)}")
    return api


@pytest.fixture
def user(db) -> User:
    """创建可安装个人扩展的普通用户。"""
    from src.tests.security.fixtures import grant_user_codes

    account = User.objects.create(userName="installer", password="x", passwordSalt="installer")
    grant_user_codes(account, "useAgent", group_key="installer-role", group_name="安装测试")
    return account


@pytest.fixture(autouse=True)
def _public_dns(monkeypatch) -> None:
    """把示例域名的 DNS 解析固定到公网 IP。

    本机 DNS 对 ``*.invalid`` 返回 Fake-IP 保留段（198.18.x），会干扰
    解析固定结果的断言。只替换 ``getaddrinfo``；IP 字面量不经 DNS，
    直接按固定目标返回（不再做 IP 归属拒绝）。
    """
    import socket as socket_module

    from src.apps.core.validation import network_rules

    def fake_getaddrinfo(host, port, *args, **kwargs):
        """示例域名固定返回公网地址。"""
        return [(socket_module.AF_INET, socket_module.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr(network_rules.socket, "getaddrinfo", fake_getaddrinfo)


def _zip_bytes(manifest: dict) -> bytes:
    """构造根级单层目录的安装包。"""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as bundle:
        bundle.writestr("extension/skill.json", json.dumps(manifest, ensure_ascii=False))
    return buffer.getvalue()


def _tar_bytes(manifest: dict) -> bytes:
    """构造 tar.gz 安装包。"""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as bundle:
        payload = json.dumps(manifest, ensure_ascii=False).encode()
        info = tarfile.TarInfo("extension/mcp.json")
        info.size = len(payload)
        bundle.addfile(info, io.BytesIO(payload))
    return buffer.getvalue()


@pytest.mark.parametrize("source_url", [
    "http://public.example.invalid/skill.json",
    "https://user:secret@public.example.invalid/skill.json",
    "ssh://git@public.example.invalid/repo.git",
    "https://public.example.invalid/repo",
])
def test_source_url_policy_rejections(source_url: str) -> None:
    """非 https、带凭据与仓库根地址在入口拒绝（私网/回环 IP 字面量不再拦截）。"""
    with pytest.raises(InstallValidationError):
        install.validate_install_request("skill", source_url, "deploy-runbook", "部署手册", "key-1")


@pytest.mark.parametrize("source_url", [
    "https://127.0.0.1/skill.json",
    "https://10.0.0.8/skill.json",
    "https://169.254.169.254/skill.json",
])
def test_source_url_private_ip_allowed(source_url: str) -> None:
    """私网/元数据 IP 字面量不再被 IP 归属拦截，按 https 来源正常放行。"""
    request = install.validate_install_request("skill", source_url, "deploy-runbook", "部署手册", "key-1")
    assert request.source_url == source_url


def test_valid_request_is_normalized(user: None) -> None:
    """合法来源返回规范化请求。"""
    request = install.validate_install_request(
        "skill", "https://public.example.invalid/skill.json", "deploy-runbook", "  部署手册 ", "key-1",
    )
    assert request.kind == "skill"
    assert request.key == "deploy-runbook"
    assert request.display_name == "部署手册"
    assert request.idempotency_key == "key-1"


@pytest.mark.parametrize("kind,manifest,missing", [
    ("skill", {k: v for k, v in SKILL_MANIFEST.items() if k != "instructions"}, "instructions"),
    ("mcp", {k: v for k, v in MCP_MANIFEST.items() if k != "endpoint_url"}, "endpoint_url"),
])
def test_manifest_missing_required_field(kind: str, manifest: dict, missing: str) -> None:
    """skill 缺指令、mcp 缺服务地址均拒绝。"""
    with pytest.raises(InstallValidationError):
        install.parse_manifest(kind, json.dumps(manifest).encode(), source_digest="d")


def test_manifest_rejects_bad_key_and_size() -> None:
    """标识格式非法与声明过大均拒绝。"""
    with pytest.raises(InstallValidationError):
        install.parse_manifest("skill", json.dumps({**SKILL_MANIFEST, "key": "Bad_Key"}).encode(), source_digest="d")
    oversized = {**SKILL_MANIFEST, "instructions": "x" * 33000}
    with pytest.raises(InstallValidationError):
        install.parse_manifest("skill", json.dumps(oversized).encode(), source_digest="d")


def test_mcp_manifest_rejects_non_https_endpoint() -> None:
    """MCP 声明里的服务地址只允许 https（IP 归属不做限制，私网 https 地址放行）。"""
    with pytest.raises(InstallValidationError):
        install.parse_manifest(
            "mcp", json.dumps({**MCP_MANIFEST, "endpoint_url": "http://127.0.0.1/mcp"}).encode(), source_digest="d",
        )
    parsed = install.parse_manifest(
        "mcp", json.dumps({**MCP_MANIFEST, "endpoint_url": "https://127.0.0.1/mcp"}).encode(), source_digest="d",
    )
    assert parsed.endpoint_url == "https://127.0.0.1/mcp"


def test_archive_rejects_path_traversal() -> None:
    """归档成员路径穿越在解压前拒绝。"""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as bundle:
        bundle.writestr("../evil.json", "{}")
        bundle.writestr("extension/skill.json", json.dumps(SKILL_MANIFEST, ensure_ascii=False))
    with pytest.raises(InstallValidationError, match="穿越"):
        install.extract_manifest_from_archive("skill", buffer.getvalue(), source_digest="d")


def test_archive_rejects_absolute_and_link_members() -> None:
    """绝对路径成员与符号链接成员均拒绝。"""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as bundle:
        bundle.writestr("/etc/evil.json", "{}")
    with pytest.raises(InstallValidationError):
        install.extract_manifest_from_archive("skill", buffer.getvalue(), source_digest="d")

    tar_buffer = io.BytesIO()
    with tarfile.open(fileobj=tar_buffer, mode="w:gz") as bundle:
        info = tarfile.TarInfo("extension/skill.json")
        info.type = tarfile.SYMTYPE
        info.linkname = "/etc/passwd"
        bundle.addfile(info)
    with pytest.raises(InstallValidationError):
        install.extract_manifest_from_archive("skill", tar_buffer.getvalue(), source_digest="d")


def test_archive_entry_and_total_limits() -> None:
    """单文件超限与解压总量超限均拒绝。"""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as bundle:
        bundle.writestr("extension/skill.json", "{}")
        bundle.writestr("extension/big.bin", "x" * (install.MAX_ENTRY_BYTES + 1))
    with pytest.raises(InstallValidationError, match="单个文件"):
        install.extract_manifest_from_archive("skill", buffer.getvalue(), source_digest="d")


def test_zip_and_tar_manifests_parse(user: None) -> None:
    """zip 与 tar.gz 中的合法声明均可解析。"""
    from_zip = install.extract_manifest_from_archive("skill", _zip_bytes(SKILL_MANIFEST), source_digest="zip")
    assert from_zip.key == "deploy-runbook" and from_zip.instructions
    from_tar = install.extract_manifest_from_archive("mcp", _tar_bytes(MCP_MANIFEST), source_digest="tar")
    assert from_tar.key == "docs-search" and from_tar.endpoint_url


def test_install_creates_user_scoped_skill(user: User) -> None:
    """安装落库为个人作用域技能，不写入全局。"""
    job = repo.create_job(user, scope="extension_install", payload={"kind": "skill", "source_url": "https://public.example.invalid/skill.json", "key": "deploy-runbook", "display_name": "部署手册", "idempotency_key": "install-1"})
    assert repo.advance_job(job.pk, "running")
    result = runner._persist(user, install.validate_install_request("skill", "https://public.example.invalid/skill.json", "deploy-runbook", "部署手册", "install-1"), install.parse_manifest("skill", json.dumps(SKILL_MANIFEST).encode(), source_digest="d"))
    assert result.scope == "user" and result.owner_id == user.pk
    assert repo.advance_job(job.pk, "succeeded", result={"id": str(result.pk)})
    stored = AgentSkill.objects.get(pk=result.pk)
    assert stored.skill_key == "deploy-runbook" and stored.prompt_template == SKILL_MANIFEST["instructions"]


def test_install_rejects_key_mismatch(user: User) -> None:
    """声明标识与请求标识不一致时拒绝，不留半安装态。"""
    request = install.validate_install_request("skill", "https://public.example.invalid/skill.json", "deploy-runbook", "部署手册", "install-2")
    manifest = install.parse_manifest("skill", json.dumps({**SKILL_MANIFEST, "key": "other-key"}).encode(), source_digest="d")
    with pytest.raises(runner.InstallExecutionError):
        runner._persist(user, request, manifest)
    assert not AgentSkill.objects.filter(owner=user).exists()


def test_duplicate_install_is_idempotent(user: User) -> None:
    """同键重复安装返回同一记录，不产生第二条。"""
    request = install.validate_install_request("skill", "https://public.example.invalid/skill.json", "deploy-runbook", "部署手册", "install-3")
    manifest = install.parse_manifest("skill", json.dumps(SKILL_MANIFEST).encode(), source_digest="d")
    first = runner._persist(user, request, manifest)
    second = runner._persist(user, request, manifest)
    assert first.pk == second.pk
    assert AgentSkill.objects.filter(owner=user, skill_key="deploy-runbook").count() == 1


def test_job_lifecycle_and_cancel_semantics(user: User) -> None:
    """推进、取消竞争与结束拒取消按状态机执行。"""
    job = repo.create_job(user, scope="extension_install", payload={"kind": "skill"}, idempotency_key="life-1")
    assert job.status == "queued"
    assert repo.advance_job(job.pk, "succeeded") is False  # queued 不能直接成功
    assert repo.advance_job(job.pk, "running")
    cancelled = repo.cancel_job(user, job.pk)
    assert cancelled.status == "cancelled"
    with pytest.raises(repo.VersionConflict):
        repo.cancel_job(user, job.pk)
    assert repo.advance_job(job.pk, "succeeded") is False  # 已取消不再推进


def test_job_reads_are_owner_scoped(user: User, db) -> None:
    """他人任务视作不存在，不泄露存在性。"""
    other = User.objects.create(userName="installer-other", password="x", passwordSalt="other")
    job = repo.create_job(user, scope="extension_install", payload={"kind": "skill"}, idempotency_key="scope-1")
    assert repo.get_job(other, job.pk) is None
    assert repo.get_job(user, job.pk) is not None


def _client(account: User):
    """带真实 JWT 的 API 客户端。"""
    from src.apps.core.authz.cache import invalidate_user_permissions
    from rest_framework.test import APIClient
    from src.util.jwtUtils import generate_access_token

    invalidate_user_permissions(account.id)
    api = APIClient()
    api.credentials(HTTP_AUTHORIZATION=f"Bearer {generate_access_token(account.id, account.userName)}")
    return api


def test_install_api_lifecycle_and_isolation(user: User, db) -> None:
    """提交、查询、取消与跨用户隔离按真实接口验证。"""
    other = User.objects.create(userName="installer-other", password="x", passwordSalt="other")
    payload = {
        "kind": "skill",
        "source_url": "https://public.example.invalid/skill.json",
        "key": "deploy-runbook",
        "display_name": "部署手册",
        "idempotency_key": "api-1",
    }
    created = _client(user).post("/api/agent/extension-installs", payload, format="json")
    assert created.status_code == 200
    job_id = created.data["data"]["id"]

    listed = _client(user).get("/api/agent/extension-installs")
    assert listed.status_code == 200 and any(item["id"] == job_id for item in listed.data["data"]["list"])

    foreign = _client(other).get(f"/api/agent/extension-installs/{job_id}")
    assert foreign.status_code == 404  # 他人任务不泄露存在性

    cancelled = _client(user).delete(f"/api/agent/extension-installs/{job_id}")
    assert cancelled.status_code == 200
    again = _client(user).delete(f"/api/agent/extension-installs/{job_id}")
    assert again.status_code == 409  # 已结束不可重复取消

    replay = _client(user).post("/api/agent/extension-installs", payload, format="json")
    assert replay.status_code == 200 and replay.data["data"]["id"] == job_id


@pytest.mark.parametrize("bad", [
    {"kind": "plugin", "source_url": "https://public.example.invalid/skill.json", "key": "k", "display_name": "n", "idempotency_key": "b"},
    {"kind": "skill", "source_url": "https://public.example.invalid/repo", "key": "k", "display_name": "n", "idempotency_key": "b"},
    {"kind": "skill", "source_url": "http://public.example.invalid/skill.json", "key": "k", "display_name": "n", "idempotency_key": "b"},
    {"kind": "skill", "source_url": "https://public.example.invalid/skill.json", "key": "Bad", "display_name": "n", "idempotency_key": "b"},
    {"kind": "skill", "source_url": "https://public.example.invalid/skill.json", "key": "k", "display_name": "n", "idempotency_key": ""},
])
def test_install_api_rejects_invalid_payload(user: User, bad: dict) -> None:
    """非法载荷在入口拒绝，不创建任务。"""
    response = _client(user).post("/api/agent/extension-installs", bad, format="json")
    assert response.status_code == 400
    assert not repo.list_jobs(user, scope="extension_install")


def test_worker_installs_from_local_archive_endpoint(user: User, monkeypatch) -> None:
    """worker 执行体完成「下载 → 解析 → 落库」（下载边界由专用用例覆盖）。"""
    archive = _zip_bytes(SKILL_MANIFEST)

    def fake_download(source_url: str, destination):
        """以本地归档替代网络下载；返回内容与摘要。"""
        import hashlib

        destination.write_bytes(archive)
        return archive, hashlib.sha256(archive).hexdigest()

    monkeypatch.setattr(runner, "_download", fake_download)
    result = runner.execute_install(user, {
        "kind": "skill",
        "source_url": "https://public.example.invalid/skill.json",
        "key": "deploy-runbook",
        "display_name": "部署手册",
        "idempotency_key": "worker-1",
    })
    assert result["key"] == "deploy-runbook"
    stored = AgentSkill.objects.get(owner=user, skill_key="deploy-runbook")
    assert stored.prompt_template == SKILL_MANIFEST["instructions"]
    assert stored.scope == "user"


def test_worker_download_is_bounded(monkeypatch) -> None:
    """超限响应体在读取循环内中止，不落盘。"""
    import httpx2

    from src.apps.core.validation import network_rules

    oversized = b"x" * (install.MAX_DOWNLOAD_BYTES + 1024)

    def handler(request: httpx2.Request) -> httpx2.Response:
        """声明超限 Content-Length 并返回超限内容。"""
        return httpx2.Response(200, headers={"Content-Length": str(len(oversized))}, content=oversized)

    original_client = httpx2.Client

    def stubbed_client(**options: object) -> object:
        """把请求统一交给桩传输。"""
        options.pop("transport", None)
        return original_client(transport=httpx2.MockTransport(handler), **options)

    monkeypatch.setattr(httpx2, "Client", stubbed_client)
    monkeypatch.setattr(network_rules, "resolve_outbound_url", lambda url, **kwargs: type("R", (), {"url": url})())
    destination = Path("/tmp/agent-install-bound-probe")
    with pytest.raises(runner.InstallExecutionError, match="大小限制"):
        runner._download("https://public.example.invalid/big.zip", destination)
    assert not destination.exists()


def test_download_pins_resolved_address(monkeypatch) -> None:
    """下载传输把 TCP 目标固定到校验时的公网 IP，TLS SNI 保留原域名。"""
    import httpx2

    from src.apps.agent.services import mcp_transport

    target = mcp_transport.ResolvedOutboundUrl(
        host="public.example.invalid", address="93.184.216.34", port=443,
        url="https://public.example.invalid/skill.json", scheme="https",
    )
    transport = mcp_transport.PinnedPublicTransport(target)
    captured: dict[str, object] = {}

    class _RecordingTransport:
        """记录最终交给内层传输的请求。"""

        def handle_request(self, request: httpx2.Request) -> httpx2.Response:
            """捕获 host、Host 头与 SNI。"""
            captured["host"] = request.url.host
            captured["host_header"] = request.headers.get("host")
            captured["sni"] = request.extensions.get("sni_hostname")
            return httpx2.Response(200, content=b"payload")

    transport.inner = _RecordingTransport()
    response = transport.handle_request(httpx2.Request("GET", "https://public.example.invalid/skill.json"))
    assert response.status_code == 200
    assert captured["host"] == "93.184.216.34"
    assert captured["host_header"] == "public.example.invalid"
    assert captured["sni"] == "public.example.invalid"

    # 请求试图改道到其他主机时被拒绝（同源限制）。
    with pytest.raises(mcp_transport.SSRFBlockedError):
        transport.handle_request(httpx2.Request("GET", "https://other.example.invalid/skill.json"))


def test_manifest_fetch_is_bounded(monkeypatch) -> None:
    """声明文件下载按 MAX_MANIFEST_BYTES 截断，不整份读入内存。"""
    import httpx2

    oversized = b"x" * (install.MAX_MANIFEST_BYTES + 1024)

    def handler(request: httpx2.Request) -> httpx2.Response:
        """返回超限声明内容。"""
        return httpx2.Response(200, headers={"Content-Length": str(len(oversized))}, content=oversized)

    original_client = httpx2.Client

    def stubbed_client(**options: object) -> object:
        """把请求统一交给桩传输。"""
        options.pop("transport", None)
        return original_client(transport=httpx2.MockTransport(handler), **options)

    monkeypatch.setattr(httpx2, "Client", stubbed_client)
    with pytest.raises(runner.InstallExecutionError, match="大小限制"):
        runner._fetch_repository_manifest("skill", "https://public.example.invalid/skill.json", "digest")


def test_archive_total_limit_uses_declared_sizes() -> None:
    """总量超限按声明大小在读前拒绝（高压缩比包，本体远小于声明总量）。"""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as bundle:
        bundle.writestr("extension/skill.json", json.dumps(SKILL_MANIFEST, ensure_ascii=False))
        # 72 个 512KB 零块：DEFLATE 后每个仅数百字节，声明总量 36MB 超限。
        for index in range(72):
            bundle.writestr(f"extension/filler-{index}.bin", b"\x00" * (512 * 1024))
    assert len(buffer.getvalue()) < install.MAX_DOWNLOAD_BYTES
    with pytest.raises(InstallValidationError, match="总大小"):
        install.extract_manifest_from_archive("skill", buffer.getvalue(), source_digest="d")


def test_archive_rejects_zip_symlink_members() -> None:
    """zip 符号链接成员显式拒绝。"""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as bundle:
        info = zipfile.ZipInfo("extension/skill.json")
        info.external_attr = (0o120777 << 16)
        bundle.writestr(info, json.dumps(SKILL_MANIFEST, ensure_ascii=False))
    with pytest.raises(InstallValidationError, match="符号链接"):
        install.extract_manifest_from_archive("skill", buffer.getvalue(), source_digest="d")


def test_stdio_connection_rejects_credential(actors: dict[str, User]) -> None:
    """stdio 连接不接受凭据：沙箱内没有 HTTP 头注入路径。"""
    response = _client(actors["owner"]).post("/api/agent/mcp/servers", {
        "scope": "user",
        "server_key": "stdio-cred",
        "display_name": "stdio 拒凭据",
        "transport_type": "stdio",
        "metadata": {"command": ["server-mcp"], "tools": []},
        "credential": {"value": "should-not-exist"},
    }, format="json")
    assert response.status_code == 400
    assert not AgentMcpCredential.objects.exists()


def test_credential_rejects_crlf_value(db) -> None:
    """凭据明文含 CR/LF/NUL 显式拒绝（头值注入）。"""
    server = AgentMcpServer.objects.create(
        server_key="crlf-probe", display_name="CRLF 探测", transport_type="http",
        endpoint_url="https://mcp.example.invalid/mcp",
    )
    for value in ("abc\r\nX-Evil: 1", "abc\n", "abc\x00def"):
        with pytest.raises(McpCredentialError):
            credentials.store_credential(server, value)
    assert not AgentMcpCredential.objects.exists()


def test_credential_failure_rolls_back_connection(actors: dict[str, User]) -> None:
    """凭据写入失败时连接创建整体回滚，不留下孤儿连接。"""
    from src.apps.agent.models import AgentMcpServer

    response = _client(actors["owner"]).post("/api/agent/mcp/servers", {
        "scope": "user",
        "server_key": "orphan-probe",
        "display_name": "孤儿探测",
        "transport_type": "http",
        "endpoint_url": "https://mcp.example.invalid/mcp",
        "credential": {"value": "x", "header_name": "Host"},
    }, format="json")
    assert response.status_code == 400
    assert not AgentMcpServer.objects.filter(server_key="orphan-probe").exists()
    assert not AgentMcpCredential.objects.exists()


def test_sandbox_rejects_beyond_concurrency_limit() -> None:
    """并发槽位占满时明确失败，不无限排队。"""
    from src.apps.agent.services import mcp_sandbox

    acquired = 0
    try:
        while mcp_sandbox._SESSION_SLOTS.acquire(blocking=False):
            acquired += 1
        with pytest.raises(mcp_sandbox.SandboxUnavailableError, match="并发"):
            mcp_sandbox.run_stdio_session(["true"], [])
    finally:
        for _ in range(acquired):
            mcp_sandbox._SESSION_SLOTS.release()


def test_cancelled_task_aborts_before_persist(user: User, monkeypatch) -> None:
    """下载期间任务被取消：落库前中止，不写入扩展。"""
    from src.apps.agent.models import AgentSkill

    archive = _zip_bytes(SKILL_MANIFEST)
    monkeypatch.setattr(runner, "_download", lambda url, destination: (archive, "digest"))
    with pytest.raises(runner.InstallExecutionError, match="已取消"):
        runner.execute_install(user, {
            "kind": "skill",
            "source_url": "https://public.example.invalid/bundle.zip",
            "key": "cancel-probe",
            "display_name": "取消探测",
            "idempotency_key": "cancel-1",
        }, should_abort=lambda: True)
    assert not AgentSkill.objects.filter(owner=user).exists()


def test_request_digest_includes_display_name() -> None:
    """显示名称参与幂等摘要：改名重提不命中旧任务。"""
    assert install.request_digest("skill", "https://public.example.invalid/skill.json", "k", "A") != install.request_digest("skill", "https://public.example.invalid/skill.json", "k", "B")
    assert install.request_digest("skill", "https://public.example.invalid/skill.json", "k", "A") == install.request_digest("skill", "https://public.example.invalid/skill.json", "k", "A")


def test_stdio_update_path_rejects_credential(actors: dict[str, User]) -> None:
    """http 连接改成 stdio 时不允许携带凭据（PATCH 结果态校验）。"""
    from src.apps.agent.models import AgentMcpServer

    created = _client(actors["owner"]).post("/api/agent/mcp/servers", {
        "scope": "user",
        "server_key": "stdio-update",
        "display_name": "转 stdio",
        "transport_type": "http",
        "endpoint_url": "https://mcp.example.invalid/mcp",
    }, format="json")
    server_id = created.data["data"]["id"]
    response = _client(actors["owner"]).put(f"/api/agent/mcp/servers/{server_id}", {
        "transport_type": "stdio",
        "metadata": {"command": ["server-mcp"], "tools": []},
        "credential": {"value": "should-not-exist"},
        "expected_version": created.data["data"]["version"],
    }, format="json")
    assert response.status_code == 400
    assert not AgentMcpCredential.objects.filter(server_id=server_id).exists()
    assert AgentMcpServer.objects.get(pk=server_id).transport_type == "http"


def test_sandbox_slots_released_on_prepare_failure(monkeypatch) -> None:
    """准备阶段（Popen）失败也释放槽位：不会把 docker 不可用误判成并发上限。"""
    from src.apps.agent.services import mcp_sandbox

    monkeypatch.setenv(mcp_sandbox.IMAGE_ENV, "sandbox-test:latest")

    def broken_popen(*args, **kwargs):
        """模拟 docker 二进制缺失。"""
        raise FileNotFoundError("docker")

    monkeypatch.setattr(mcp_sandbox.subprocess, "Popen", broken_popen)
    for _ in range(mcp_sandbox.MAX_CONCURRENT_SESSIONS + 2):
        with pytest.raises(FileNotFoundError):
            mcp_sandbox.run_stdio_session(["true"], [])
    assert mcp_sandbox._SESSION_SLOTS._value == mcp_sandbox.MAX_CONCURRENT_SESSIONS


def test_archive_rejects_entry_amplification_before_materializing() -> None:
    """高放大比 tar.gz 在条目上限处提前拒绝，不物化整个成员表。"""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as bundle:
        for index in range(600):
            payload = b""
            info = tarfile.TarInfo(f"extension/filler-{index}")
            info.size = 0
            bundle.addfile(info, io.BytesIO(payload))
        manifest = json.dumps(SKILL_MANIFEST, ensure_ascii=False).encode()
        info = tarfile.TarInfo("extension/skill.json")
        info.size = len(manifest)
        bundle.addfile(info, io.BytesIO(manifest))
    with pytest.raises(InstallValidationError, match="文件过多"):
        install.extract_manifest_from_archive("skill", buffer.getvalue(), source_digest="d")
