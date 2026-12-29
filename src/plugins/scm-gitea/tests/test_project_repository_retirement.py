"""scm-gitea 插件项目仓库退役流程的集成测试。"""
from __future__ import annotations

import os
from pathlib import Path
from uuid import uuid4

import pytest
import yaml

from src.apps.core.plugin_services.contracts import PluginInvocationIdentity
from src.apps.plugin.core.manifest_v2 import normalize_api_v2_data_contract
from src.apps.plugin.core.plugin_data import PluginDataGateway
from src.plugin_sdk.data import DataClient, RecordKey, UpdateRecord

pytestmark = [pytest.mark.integration, pytest.mark.django_db(transaction=True)]
ROOT = Path(__file__).resolve().parents[1]


class _Gateway:
    """测试用数据网关替身，包装 PluginDataGateway 并注入固定身份。"""

    def __init__(self, manifest):
        """初始化网关并绑定 scm-gitea 插件身份与授权模型。"""
        self.gateway = PluginDataGateway(
            plugin_id="scm-gitea",
            identity=PluginInvocationIdentity(caller_plugin_id="scm-gitea", final_user_id=42,
                project_ids=(), invocation_id=str(uuid4()), source="worker"),
            grants=normalize_api_v2_data_contract(manifest).plugin_models,
        )

    def call_data(self, repository, operation, request):
        """转发数据操作到底层 PluginDataGateway。"""
        return self.gateway.call(repository, operation, request)


@pytest.fixture(scope="session")
def scm_real_db(django_db_setup, django_db_blocker):
    """注册 scm-gitea 动态模型并返回插件清单（会话级夹具）。"""
    from src.apps.plugin.core.database import register_api_v2_models
    from backend.model_definitions import DATABASE_MODELS

    manifest = yaml.safe_load((ROOT / "plugin.yaml").read_text())
    with django_db_blocker.unblock():
        register_api_v2_models("scm-gitea", DATABASE_MODELS)
    return manifest


@pytest.fixture
def isolated_gitea():
    """连接一次性隔离 Gitea 容器的客户端夹具（未配置时跳过）。"""
    # Only an explicitly supplied disposable local Gitea container is allowed.
    evidence = os.getenv("TENON_SCM_ISOLATED_GITEA")
    if not evidence:
        pytest.skip("isolated Gitea fixture is not configured")
    connection = Path(evidence)
    assert connection.parent.name.startswith("tenon-scm-delete-real-")
    port, token = connection.read_text().splitlines()
    assert port.isdecimal() and 1 <= int(port) <= 65535 and token
    import requests
    from backend.client import GiteaClient
    from src.apps.plugin.core.sdk_adapter import PluginCapabilityGateway
    from types import SimpleNamespace

    def native_http(method, url, **kwargs):
        """将宿主网络请求重定向到一次性隔离 Gitea 容器的真实端口。"""
        assert url.startswith("http://127.0.0.1:33000/api/v1/")
        kwargs.pop("egress")
        return requests.request(method, url.replace("http://127.0.0.1:33000", f"http://127.0.0.1:{port}", 1), **kwargs)

    capability = SimpleNamespace(_handlers={"network.request": native_http})

    def request(method, url, **kwargs):
        """经真实宿主 SDK 派发入口与事务门控发起请求，仅替换传输端点。"""
        # Use the real host SDK dispatch entry point and its transaction gate;
        # only the transport endpoint is substituted with disposable Gitea.
        return PluginCapabilityGateway.call(capability, "network.request", method, url, **kwargs)

    client = GiteaClient(request=request, token_provider=lambda: token,
                        base_url="http://127.0.0.1:33000/api/v1")
    assert client.request("GET", "/user")["login"] == "tenon-test-service"
    return client


class _Core:
    """训练核心插件替身，模拟审批、审计与密钥删除等宿主能力。"""

    def __init__(self, store, client):
        """初始化数据仓库、Gitea 客户端与审批/审计/密钥状态。"""
        self.store, self.client = store, client
        self.approval = None
        self.role = "owner"
        self.audit = []
        self.secrets = []

    def _data_repository(self):
        """返回绑定的数据仓库替身。"""
        return self.store

    def build_client(self):
        """返回 Gitea 客户端实例。"""
        return self.client

    def call_plugin_api(self, target, api, *args):
        """模拟跨插拔 API 调用，校验事务门控并按 API 名分发。"""
        from src.apps.plugin.core.data_transactions import assert_external_side_effect_allowed
        assert_external_side_effect_allowed("plugins.call_api")
        assert target == "training-core"
        if api == "training.project.access":
            return {"project_id": args[1], "role": self.role}
        assert api == "training.project_delete.verify_repository_scope"
        request = args[0]
        if request != self.approval:
            return {"approved": False}
        return {"project_id": request["project_id"], "approval_id": request["approval_id"],
                "actor_user_id": request["actor_user_id"], "approved": True}

    def write_audit(self, *args):
        """记录审计条目并校验事务门控。"""
        from src.apps.plugin.core.data_transactions import assert_external_side_effect_allowed
        assert_external_side_effect_allowed("audit.write")
        self.audit.append(args)

    def host_delete_secret(self, *args):
        """记录密钥删除调用并校验事务门控。"""
        from src.apps.plugin.core.data_transactions import assert_external_side_effect_allowed
        assert_external_side_effect_allowed("secrets.delete")
        self.secrets.append(args)


def _fixture(monkeypatch, scm_real_db, client):
    """组装完整测试夹具：数据仓库、服务层、身份/团队/仓库服务与项目创建器。"""
    from backend.repositories import ScmDataRepository
    from backend.services import project_delete as module
    from backend.services.identity import IdentityService
    from backend.services.membership import TeamService
    from backend.services.repository import RepositoryService
    data = DataClient(_Gateway(scm_real_db))
    store = ScmDataRepository(data)
    plugin = _Core(store, client)
    identity = IdentityService(client=client, store=store)
    teams = TeamService(client=client, store=store)
    repos = RepositoryService(client=client, store=store, public_url="http://127.0.0.1:33000",
                              ssh_domain="localhost", ssh_port=2222)
    project = str(uuid4())
    monkeypatch.setattr(module, "get_caller_plugin_id", lambda: "training-core")
    monkeypatch.setattr(module, "get_actor_user_id", lambda default=None: 42)
    monkeypatch.setattr(module, "get_invocation_project_ids", lambda: (project,))
    service = module.ProjectRepositoryRetirement(plugin=plugin)
    def create(project_id, name):
        """为指定项目创建组织、项目团队与代码仓库绑定并返回绑定行。"""
        org = identity.ensure_organization(project_id=project_id, display_name="isolated test", owner_plugin_id="training-workspace")
        teams.ensure_project_teams(project_id=project_id, organization_name=org["gitea_owner"],
                                   organization_id=org["gitea_object_id"])
        row = repos.ensure_repository(owner_plugin_id="training-workspace", project_id=project_id,
            code_repository_id=str(uuid4()), organization_name=org["gitea_owner"], repository_name=name)
        return row
    return module, service, plugin, store, data, project, create


def _approve(service, plugin, project):
    """检查项目仓库范围并设置审批请求到插件替身。"""
    inspection = service.inspect({"project_id": project})
    assert set(inspection) == {"project_id", "repositories"}, inspection
    request = inspection | {"approval_id": str(uuid4()), "actor_user_id": 42}
    plugin.approval = request
    return request


def _remote(client, row):
    """查询远端仓库是否存在（返回 None 表示已删除）。"""
    return client.get_optional(f"/repositories/{row['gitea_repository_id']}")


def _finish(service, request, limit=20):
    """循环调用 reclaim 直到状态不再是 pending，超限则失败。"""
    for _ in range(limit):
        result = service.reclaim(request)
        if result["state"] != "pending":
            return result
    pytest.fail(f"repository retirement stayed pending: {result}")


def test_real_native_delete_exact_scope_and_idempotent_replay(monkeypatch, scm_real_db, isolated_gitea):
    """真实原生删除：精确范围、幂等重放且不影响外部仓库。"""
    client = isolated_gitea
    module, service, plugin, store, data, project, create = _fixture(monkeypatch, scm_real_db, client)
    row = create(project, "owned-repo")
    other = create(str(uuid4()), "retained-foreign")
    request = _approve(service, plugin, project)
    assert len(request["repositories"]) == 1
    scope = request["repositories"][0]
    assert scope["gitea_repository_id"] == row["gitea_repository_id"]
    result = _finish(service, request)
    assert result["state"] == "complete", result
    assert _remote(client, row) is None
    assert client.get_optional(f"/repos/{row['organization_name']}/{row['repository_name']}") is None
    assert _remote(client, other) is not None
    persisted = data.repository("GiteaRepositoryBinding").get(key=RecordKey(row["id"]))
    assert persisted.fields["state"] == "deleted"
    assert persisted.fields["project_deletion_json"]["approval_id"] == request["approval_id"]
    assert len(plugin.audit) == 1
    assert service.reclaim(request)["state"] == "complete"
    assert len(plugin.audit) == 1
    assert _remote(client, other) is not None


def test_real_stale_refs_and_unapproved_requests_do_not_delete(monkeypatch, scm_real_db, isolated_gitea):
    """过期引用与未审批请求不得删除仓库。"""
    from src.plugin_sdk.errors import PluginPermissionError
    client = isolated_gitea
    module, service, plugin, store, data, project, create = _fixture(monkeypatch, scm_real_db, client)
    row = create(project, "stale-refs")
    request = _approve(service, plugin, project)
    assert len(request["repositories"]) == 1
    plugin.approval = None
    with pytest.raises(PluginPermissionError):
        service.reclaim(request)
    plugin.approval = request
    path = f"/repos/{row['organization_name']}/{row['repository_name']}"
    # Gitea creates a new real branch/ref after approval.
    client.request("POST", path + "/branches", json={"new_branch_name": "new-branch", "old_branch_name": "main"})
    result = service.reclaim(request)
    assert result["state"] == "blocked", result
    assert _remote(client, row) is not None
    persisted = data.repository("GiteaRepositoryBinding").get(key=RecordKey(row["id"]))
    assert persisted.fields["state"] == "deleting"
    assert persisted.fields["project_deletion_json"]["phase"] == "reserved"
    monkeypatch.setattr(module, "get_caller_plugin_id", lambda: "other-plugin")
    with pytest.raises(PluginPermissionError):
        service.reclaim(request)


def test_real_shared_direct_collaborator_and_external_are_preserved(monkeypatch, scm_real_db, isolated_gitea):
    """共享协作者与外部密钥的仓库必须保留不删除。"""
    client = isolated_gitea
    module, service, plugin, store, data, project, create = _fixture(monkeypatch, scm_real_db, client)
    row = create(project, "shared-repo")
    actor = client.get_optional("/users/shared-test-collaborator")
    if actor is None:
        client.request("POST", "/admin/users", json={
            "username": "shared-test-collaborator", "email": "shared@local.invalid",
            "password": uuid4().hex, "must_change_password": False,
        })
    client.request("PUT", f"/repos/{row['organization_name']}/{row['repository_name']}/collaborators/shared-test-collaborator",
                   json={"permission": "read"})
    request = _approve(service, plugin, project)
    assert request["repositories"] == []
    assert service.reclaim(request)["state"] == "complete"
    assert _remote(client, row) is not None
    assert data.repository("GiteaRepositoryBinding").get(key=RecordKey(row["id"])).fields["state"] == "active"


def test_real_replaced_path_never_deleted(monkeypatch, scm_real_db, isolated_gitea):
    """被替换路径的仓库不得被删除。"""
    client = isolated_gitea
    module, service, plugin, store, data, project, create = _fixture(monkeypatch, scm_real_db, client)
    row = create(project, "original-id")
    request = _approve(service, plugin, project)
    original = _remote(client, row)
    path = f"/repos/{row['organization_name']}/{row['repository_name']}"
    client.request("PATCH", path, json={"name": "renamed-original"})
    replacement = client.request("POST", f"/orgs/{row['organization_name']}/repos",
        json={"name": row["repository_name"], "auto_init": True, "private": True})
    assert replacement["id"] != original["id"]
    result = service.reclaim(request)
    assert result["state"] == "blocked", result
    assert client.get_optional(path)["id"] == replacement["id"]
    assert _remote(client, row)["name"] == "renamed-original"


def test_real_unmanaged_deploy_key_preserves_repository(monkeypatch, scm_real_db, isolated_gitea):
    """存在未托管部署密钥的仓库必须保留。"""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    client = isolated_gitea
    _, service, plugin, _, _, project, create = _fixture(monkeypatch, scm_real_db, client)
    row = create(project, "externally-keyed")
    key = Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH).decode()
    client.request("POST", f"/repos/{row['organization_name']}/{row['repository_name']}/keys",
                   json={"title": "external-client", "key": key, "read_only": True})
    inspection = _approve(service, plugin, project)
    assert inspection["repositories"] == []
    assert _remote(client, row) is not None


def test_real_multi_repository_partial_receipt_and_native_crash_replay(monkeypatch, scm_real_db, isolated_gitea):
    """多仓库部分回执与原生崩溃后的重放恢复。"""
    client = isolated_gitea
    module, service, plugin, _, _, project, create = _fixture(monkeypatch, scm_real_db, client)
    create(project, "first")
    create(project, "second")
    request = _approve(service, plugin, project)
    first, second = request["repositories"]
    original = plugin.write_audit

    def fail_audit(*args):
        """模拟审计写入失败（合成回执丢失），抛出 503 错误。"""
        raise module.GiteaApiError("synthetic lost receipt", status_code=503)

    for _ in range(3):
        assert service.reclaim(request)["state"] == "pending"
    assert _remote(client, first)["archived"] is True
    assert _remote(client, second)["archived"] is False
    monkeypatch.setattr(plugin, "write_audit", fail_audit)
    interrupted = service.reclaim(request)
    assert interrupted["state"] == "pending"
    assert interrupted["completed_repository_ids"] == []
    assert _remote(client, first) is None
    assert _remote(client, second) is not None
    monkeypatch.setattr(plugin, "write_audit", original)
    recovered = service.reclaim(request)
    assert recovered["state"] == "pending"
    assert recovered["completed_repository_ids"] == [first["id"]]
    assert _remote(client, second) is not None
    complete = _finish(service, request)
    assert complete["state"] == "complete"
    assert complete["completed_repository_ids"] == sorted([first["id"], second["id"]])
    assert _remote(client, second) is None


def test_real_existing_deleting_scope_converges_with_host_rate_limit(monkeypatch, scm_real_db, isolated_gitea):
    """已有 deleting 范围在宿主速率限制下收敛完成。"""
    import threading
    import time
    from types import SimpleNamespace

    from src.apps.plugin.core.sdk_adapter import PluginCapabilityGateway

    raw = isolated_gitea
    module, service, plugin, _, data, project, create = _fixture(monkeypatch, scm_real_db, raw)
    create(project, "legacy-first")
    create(project, "legacy-second")
    request = _approve(service, plugin, project)
    for scope in request["repositories"]:
        repo = data.repository("GiteaRepositoryBinding")
        row = repo.get(key=RecordKey(scope["id"]))
        repo.update(row.key, UpdateRecord({"state": "deleting", "project_deletion_json": {
            "approval_id": request["approval_id"], "actor_user_id": request["actor_user_id"], "snapshot": scope,
        }}), expected_version=row.version)

    class LimitedClient:
        """带宿主速率限制检查的 Gitea 客户端替身，用于验证速率收敛行为。"""

        def __init__(self):
            """初始化速率锁、限流窗口与调用/拒绝计数器。"""
            self._rate_lock = threading.Lock()
            self._rate_windows = {}
            self.calls = 0
            self.denied = 0

        def _check(self):
            """执行宿主速率检查；被限流时累加拒绝计数并抛出异常。"""
            try:
                PluginCapabilityGateway._check_rate(self, "network.request", max_calls=30, window_seconds=10.0)
            except module.PluginRateLimitError:
                self.denied += 1
                raise
            self.calls += 1

        def request(self, *args, **kwargs):
            """先做速率检查，再向真实隔离 Gitea 转发请求。"""
            self._check()
            return raw.request(*args, **kwargs)

        def get_optional(self, *args, **kwargs):
            """先做速率检查，再向真实隔离 Gitea 转发可选查询。"""
            self._check()
            return raw.get_optional(*args, **kwargs)

        def advance_window(self):
            """将合成限流器的时钟拨快 11 秒以模拟窗口滚动。"""
            # Advance the synthetic limiter clock by 11s, not its rate or cap.
            for key in self._rate_windows:
                self._rate_windows[key] = [value - 11 for value in self._rate_windows[key]]

    limited = LimitedClient()
    service.client = limited
    # Competing real plugin network traffic consumes 29 slots of the actual
    # host limiter. The very next stage must return a durable pending receipt.
    for _ in range(29):
        limited.request("GET", "/user")
    result = service.reclaim(request)
    assert result["state"] == "pending" and limited.denied == 1
    first, second = request["repositories"]
    persisted = data.repository("GiteaRepositoryBinding").get(key=RecordKey(first["id"]))
    intent = persisted.fields["project_deletion_json"]
    assert intent["approval_id"] == request["approval_id"] and intent["snapshot"] == first
    assert intent["retry_not_before"] > int(time.time())
    calls = limited.calls
    assert service.reclaim(request)["state"] == "pending"
    assert limited.calls == calls and limited.denied == 1
    assert _remote(raw, first) is not None and _remote(raw, second) is not None

    clock = [intent["retry_not_before"] + 1]
    monkeypatch.setattr(module, "time", SimpleNamespace(time=lambda: clock[0]))
    epochs = []
    for _ in range(10):
        limited.advance_window()
        clock[0] += 11
        before = limited.calls
        result = service.reclaim(request)
        epochs.append(limited.calls - before)
        if result["state"] == "complete":
            break
    assert result["state"] == "complete", (result, epochs)
    assert len(epochs) == 6 and all(0 < count <= 24 for count in epochs), epochs
    assert limited.denied == 1
    assert result["completed_repository_ids"] == sorted([first["id"], second["id"]])
    assert _remote(raw, first) is None and _remote(raw, second) is None
    assert len(plugin.audit) == 2


def test_actual_sdk_network_dispatch_rejects_active_data_transaction(scm_real_db, isolated_gitea):
    """SDK 网络派发在活跃数据事务中必须被拒绝。"""
    from src.plugin_sdk.errors import PluginConflictError
    data = DataClient(_Gateway(scm_real_db))
    with data.transaction():
        with pytest.raises(PluginConflictError, match="数据事务中禁止调用外部能力: network.request"):
            isolated_gitea.request("GET", "/user")
    assert isolated_gitea.request("GET", "/user")["login"] == "tenon-test-service"


def test_real_lost_delete_response_checks_absence_without_repeating_delete(monkeypatch, scm_real_db, isolated_gitea):
    """删除响应丢失后检查缺失状态而不重复删除。"""
    client = isolated_gitea
    module, service, plugin, _, _, project, create = _fixture(monkeypatch, scm_real_db, client)
    row = create(project, "lost-delete-response")
    request = _approve(service, plugin, project)
    scope = request["repositories"][0]
    assert service.reclaim(request)["state"] == "pending"
    assert service.reclaim(request)["state"] == "pending"
    native_path = f"/repos/{scope['organization_name']}/{scope['repository_name']}"
    deletes = []

    class LostResponse:
        """模拟原生 DELETE 响应丢失的客户端替身。"""

        def request(self, method, path, **kwargs):
            """转发请求；对目标仓库的原生 DELETE 记录路径并抛出合成响应丢失错误。"""
            response = client.request(method, path, **kwargs)
            if method == "DELETE" and path == native_path:
                deletes.append(path)
                raise module.GiteaApiError("synthetic response lost after real native DELETE", status_code=503)
            return response

        def get_optional(self, *args, **kwargs):
            """直接转发可选查询到底层真实客户端。"""
            return client.get_optional(*args, **kwargs)

    service.client = LostResponse()
    assert service.reclaim(request)["state"] == "pending"
    assert _remote(client, row) is None and client.get_optional(native_path) is None
    assert deletes == [native_path] and plugin.audit == []
    result = service.reclaim(request)
    assert result["state"] == "complete" and result["completed_repository_ids"] == [scope["id"]]
    assert deletes == [native_path] and len(plugin.audit) == 1


def test_real_parallel_worker_claim_and_crash_after_native_delete(monkeypatch, scm_real_db, isolated_gitea):
    """并行工作进程认领与原生删除后崩溃的恢复。"""
    import threading
    import time
    from concurrent.futures import ThreadPoolExecutor
    from django.db import close_old_connections

    from backend.repositories import ScmDataRepository
    client = isolated_gitea
    module, service, plugin, store, data, project, create = _fixture(monkeypatch, scm_real_db, client)
    first_row = create(project, "claimed-native")
    unrelated = create(str(uuid4()), "unrelated-retained")
    request = _approve(service, plugin, project)
    scope = request["repositories"][0]
    assert service.reclaim(request)["state"] == "pending"  # checked
    assert service.reclaim(request)["state"] == "pending"  # archived
    assert _remote(client, first_row)["archived"] is True

    enters, proceed = threading.Event(), threading.Event()
    attempted_deletes = []

    class PausedClient:
        """在首次 GET /user 处暂停的客户端替身，用于并行认领竞争测试。"""

        def request(self, method, path, **kwargs):
            """转发请求；首次 GET /user 时阻塞等待放行信号，并记录原生 DELETE 路径。"""
            if method == "GET" and path == "/user" and not enters.is_set():
                enters.set()
                assert proceed.wait(timeout=10)
            if method == "DELETE" and path == f"/repos/{scope['organization_name']}/{scope['repository_name']}":
                attempted_deletes.append(path)
            return client.request(method, path, **kwargs)

        def get_optional(self, *args, **kwargs):
            """直接转发可选查询到底层真实客户端。"""
            return client.get_optional(*args, **kwargs)

    def worker():
        """在独立工作进程中认领并执行仓库退役回收。"""
        close_old_connections()
        try:
            worker_store = ScmDataRepository(DataClient(_Gateway(scm_real_db)))
            worker_plugin = _Core(worker_store, PausedClient())
            worker_plugin.approval = request
            return module.ProjectRepositoryRetirement(plugin=worker_plugin).reclaim(request)
        finally:
            close_old_connections()

    with ThreadPoolExecutor(max_workers=1) as executor:
        future = executor.submit(worker)
        try:
            assert enters.wait(timeout=10)
            row = data.repository("GiteaRepositoryBinding").get(key=RecordKey(scope["id"]))
            claim = row.fields["project_deletion_json"]["claim_id"]
            assert row.fields["project_deletion_json"]["claim_until"] > int(time.time())
            competing = service.reclaim(request)
            assert competing["state"] == "pending" and competing["completed_repository_ids"] == []
            assert _remote(client, first_row) is not None and attempted_deletes == []
        finally:
            proceed.set()
        completed = future.result(timeout=15)
    assert completed["state"] == "complete" and completed["completed_repository_ids"] == [scope["id"]]
    assert len(attempted_deletes) == 1 and _remote(client, first_row) is None and _remote(client, unrelated) is not None
    with pytest.raises(module.PluginConflictError):
        store.assert_repository_retirement_claim(request, scope, "archived", claim, int(time.time()))

    # A different synthetic project simulates the process dying after a real
    # native DELETE but before writing a receipt. Only an expired exact claim
    # can be replaced, and the next worker proves dual absence before commit.
    module, service, plugin, store, data, project, create = _fixture(monkeypatch, scm_real_db, client)
    crashed = create(project, "crash-native")
    request = _approve(service, plugin, project)
    scope = request["repositories"][0]
    assert service.reclaim(request)["state"] == "pending"
    assert service.reclaim(request)["state"] == "pending"
    expired_claim = str(uuid4())
    now = int(time.time())
    store.claim_repository_retirement(request, scope, "archived", expired_claim, now - 120, now - 30)
    client.request("DELETE", f"/repos/{scope['organization_name']}/{scope['repository_name']}")
    assert _remote(client, crashed) is None
    with pytest.raises(module.PluginConflictError):
        store.assert_repository_retirement_claim(request, scope, "archived", expired_claim, now, min_remaining=45)
    recovered = service.reclaim(request)
    assert recovered["state"] == "complete" and recovered["completed_repository_ids"] == [scope["id"]]
    final = data.repository("GiteaRepositoryBinding").get(key=RecordKey(scope["id"]))
    assert final.fields["project_deletion_json"]["phase"] == "deleted"
    assert "claim_id" not in final.fields["project_deletion_json"]
    assert service.reclaim(request)["state"] == "complete" and len(plugin.audit) == 1
    assert _remote(client, unrelated) is not None


def test_retirement_column_preserves_previous_image_insert_defaults(scm_real_db):
    """退役列迁移保留旧镜像插入默认值。"""
    from django.apps import apps
    from django.db import connection
    from src.apps.plugin.core.database import _create_dynamic_model, ensure_model_table
    from backend.model_definitions import DATABASE_MODELS_BY_NAME

    new_field = DATABASE_MODELS_BY_NAME["GiteaRepositoryBinding"]["fields"]["project_deletion_json"]
    assert new_field["retain_db_default"] is True
    plugin_id = f"scm-delete-rollback-{uuid4().hex[:8]}"
    fields = {"marker": {"type": "str", "max_length": 32}}
    old = _create_dynamic_model(plugin_id, {"name": "Probe", "table": "probe", "fields": fields})
    table = connection.ops.quote_name(old._meta.db_table)
    try:
        ensure_model_table(old)
        old.objects.create(marker="pre-upgrade")
        apps.all_models[old._meta.app_label].pop(old._meta.model_name, None)
        apps.clear_cache()
        new = _create_dynamic_model(plugin_id, {"name": "Probe", "table": "probe", "fields": {**fields, "project_deletion_json": new_field}})
        ensure_model_table(new)
        ensure_model_table(new)
        with connection.cursor() as cursor:
            cursor.execute(f"INSERT INTO {table} (marker) VALUES (%s)", ["old-image-after-upgrade"])
        assert {row.marker: row.project_deletion_json for row in new.objects.all()} == {
            "pre-upgrade": {}, "old-image-after-upgrade": {},
        }
    finally:
        with connection.cursor() as cursor:
            cursor.execute(f"DROP TABLE IF EXISTS {table}")
        apps.all_models[old._meta.app_label].pop(old._meta.model_name, None)
        apps.clear_cache()


def test_real_native_training_repo_membership_snapshot_without_workspace(monkeypatch, scm_real_db, isolated_gitea):
    """真实 Gitea 仓库/团队/密钥生命周期，仅使用 Training Core 提供者范围。"""
    from datetime import datetime, timezone
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    from src.apps.plugin.core.invocation import InvocationContextManager, create_invocation_context
    from backend.repositories import ScmDataRepository
    from backend.services.identity import IdentityService
    from backend.services.membership import TeamService, MembershipService
    from backend.services.repository import RepositoryService
    from backend.services.repository_control_plane import RepositoryControlPlane
    from backend.services.membership_control_plane import MembershipControlPlane, membership_progress
    from backend.services.membership_outbox import MembershipOutboxService, MembershipOutboxWorker
    from backend.services.webhook import RepositoryWebhookService
    from backend.services.deploy_key import DeployKeyService, DeployKeyOutboxWorker
    from backend.services.deploy_key_control_plane import DeployKeyControlPlane
    from backend.serializers import stable_user_name

    client = isolated_gitea
    store = ScmDataRepository(DataClient(_Gateway(scm_real_db)))
    identity = IdentityService(client=client, store=store)
    teams = TeamService(client=client, store=store)
    repos = RepositoryService(client=client, store=store, public_url="http://127.0.0.1:33000",
                              ssh_domain="localhost", ssh_port=2222)
    # Native webhook registration is real; the secret adapter retains only its
    # opaque reference because the later webhook delivery is outside this test.
    webhooks = RepositoryWebhookService(client=client, store=store,
        store_secret=lambda ns, key, value, **_: {"secret_ref": f"plugin-secret://scm-gitea/{ns}/{key}"},
        delete_secret=lambda *_: True, callback_url="http://127.0.0.1:33000/api/plugins/scm-gitea/webhooks/repository")
    control = RepositoryControlPlane(caller_plugin_id="training-core", training_managed=True,
        store=store, identity_service=identity, team_service=teams, repository_service=repos,
        webhook_service=webhooks, audit=lambda *_: None)
    project, repository = str(uuid4()), str(uuid4())
    actor = 42
    context = create_invocation_context(caller_plugin_id="training-core", target_plugin_id="scm-gitea",
        capability="plugin.api", callable_name="training.repository.create", actor_user_id=actor, project_ids=(project,))
    with InvocationContextManager(context):
        req={"actor":{"user_id":actor}, "project_id":project,"project_display_name":"native training",
             "code_repository_id":repository,"repository_name":"native-lifecycle"}
        binding=control.create(req)
        assert binding["owner_plugin_id"]=="training-workspace" and binding["webhook_ready"]
        assert control.create(req)==binding
        row=store.get_repository_binding(repository)
        repo_url=f"/repos/{row['organization_name']}/{row['repository_name']}"
        remote=client.request("GET",repo_url)
        assert remote["id"]==row["gitea_repository_id"] and remote["private"] is True
        assert client.request("GET",f"{repo_url}/hooks/{row['webhook_id']}")["id"]==row["webhook_id"]

        changes=MembershipControlPlane(caller_plugin_id="training-core", training_managed=True, store=store,
            changes=MembershipOutboxService(store=store),
            ensure_user=lambda uid: identity.ensure_user(user_id=uid,email="",display_name=f"user {uid}"),
            enqueue=lambda _:None,audit=lambda *_:None)
        worker=MembershipOutboxWorker(store=store,membership_service=MembershipService(client=client,store=store),
            revoke_credentials=lambda _:None)
        member={"project_id":project,"user_id":actor,"actor_user_id":actor,"desired_role":"write","membership_version":1}
        changes.change(member)
        progress=lambda:membership_progress(caller_plugin_id="training-core",store=store,
            payload={"project_id":project,"page":1},training_managed=True)["members"][0]
        assert progress()["state"]!="synced"
        assert worker.process_one()["status"]=="completed"
        assert progress()["state"]=="synced" and progress()["synced_version"]==1
        write_team=store.get_team_mapping(project,"write")
        assert stable_user_name(actor) in [u["login"] for u in client.request("GET",f"/teams/{write_team['team_id']}/members")]

        public=Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH).decode()
        host_pub=Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH).decode()
        key_service=DeployKeyService(client=client,store=store)
        from backend import ScmGiteaPlugin
        from types import SimpleNamespace
        # Exercise the real enqueue adapter (adds the immediate UTC schedule
        # and performs the exact durable write); only the worker wake is local.
        key_host=SimpleNamespace(_data_repository=lambda:store,host_enqueue_task=lambda *a,**k:None)
        keys=DeployKeyControlPlane(caller_plugin_id="training-core",training_snapshot=True,store=store,service=key_service,
            enqueue_revoke=lambda **r:ScmGiteaPlugin._enqueue_deploy_key_operation(key_host,**r),
            audit=lambda *_:None,ssh_known_hosts=f"[localhost]:2222 {host_pub}")
        consumer=str(uuid4())
        kr={"actor":{"user_id":actor},"project_id":project,"code_repository_id":repository,
            "consumer_resource_id":consumer,"purpose":"code_snapshot","access":"read","public_key":public,
            "idempotency_key":f"native-snapshot-{consumer}","expires_at":int(datetime.now(timezone.utc).timestamp())+300}
        with pytest.raises(PermissionError):
            keys.ensure(kr | {"access":"write"})
        key=keys.ensure(kr)
        assert key["access"]=="read" and key["purpose"]=="code_snapshot"
        deployed=client.request("GET",f"{repo_url}/keys")
        assert len(deployed)==1 and deployed[0]["read_only"] is True
        key_id=deployed[0]["id"]
        get_ref={"actor":kr["actor"],"project_id":project,"code_repository_id":repository}
        before=control.get_training_snapshot(get_ref)
        assert before["state"]=="active"
        snapshot_scope={k:kr[k] for k in ("actor","project_id","code_repository_id","consumer_resource_id","purpose")}
        keys.revoke(snapshot_scope | {"reason":"snapshot completed","idempotency_key":f"native-revoke-{consumer}"})
        key_worker=DeployKeyOutboxWorker(store=store,deploy_key_service=key_service)
        assert key_worker.process_one()["status"]=="completed"
        assert client.get_optional(f"{repo_url}/keys/{key_id}") is None
        assert keys.status(snapshot_scope)["state"]=="revoked"

        changes.change(member | {"desired_role":"removed","membership_version":2})
        assert worker.process_one()["status"]=="completed"
        assert stable_user_name(actor) not in [u["login"] for u in client.request("GET",f"/teams/{write_team['team_id']}/members")]
        assert control.get_training_snapshot(get_ref)==before
        assert client.request("GET",repo_url)["id"]==remote["id"]
