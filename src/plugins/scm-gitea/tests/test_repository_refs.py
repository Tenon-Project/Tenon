"""Gitea 仓库只读引用浏览（分支/提交/树）的契约与边界测试。"""
from __future__ import annotations

import pytest

from backend.services.repository_control_plane import RepositoryControlPlane
from backend.services.repository_refs import (
    RepositoryRefError,
    RepositoryRefService,
    archive_path,
    commit_sha,
    page_number,
    page_size,
    ref_name,
)


PROJECT_ID = "123e4567-e89b-12d3-a456-426614174000"
OTHER_PROJECT_ID = "223e4567-e89b-12d3-a456-426614174000"
REPOSITORY_ID = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
COMMIT = "a" * 40


class FakeStore:
    """最小仓库绑定存储，用于验证归属校验。"""

    def __init__(self, bindings=None):
        self.bindings = dict(bindings or {})

    def get_repository_binding(self, code_repository_id):
        return self.bindings.get(str(code_repository_id))

    def list_repository_bindings(self, *, owner_plugin_id, project_id):
        return [
            dict(item)
            for item in self.bindings.values()
            if item["owner_plugin_id"] == owner_plugin_id and item["project_id"] == project_id
        ]


class FakeClient:
    """记录请求并按路径返回固定响应。"""

    def __init__(self, responses=None):
        self.calls = []
        self.responses = dict(responses or {})

    def request(self, method, path, *, json=None, params=None):
        self.calls.append((method, path, dict(params or {})))
        for suffix, payload in self.responses.items():
            if path.endswith(suffix):
                return payload
        return []


def _binding(**overrides):
    base = {
        "owner_plugin_id": "training-workspace",
        "project_id": PROJECT_ID,
        "code_repository_id": REPOSITORY_ID,
        "organization_name": "project-abc",
        "repository_name": "demo",
        "default_branch": "main",
        "https_clone_url": "https://gitea.test/project-abc/demo.git",
        "ssh_clone_url": "ssh://git@gitea.test/project-abc/demo.git",
        "state": "active",
        "last_commit": "",
        "webhook_id": 1,
        "webhook_secret_ref": "secret",
    }
    base.update(overrides)
    return base


def _plane(*, caller, store, ref_service):
    return RepositoryControlPlane(
        caller_plugin_id=caller,
        store=store,
        identity_service=None,
        team_service=None,
        repository_service=None,
        webhook_service=None,
        audit=lambda *args: None,
        ref_service=ref_service,
    )


def _payload(**overrides):
    base = {
        "actor": {"user_id": 7},
        "project_id": PROJECT_ID,
        "code_repository_id": REPOSITORY_ID,
    }
    base.update(overrides)
    return base


class TestReaderSharing:
    """只读共享：同项目白名单插件可读，其他插件与跨项目一律拒绝。"""

    def test_training_core_can_read_binding_owned_by_workspace(self):
        store = FakeStore({REPOSITORY_ID: _binding()})
        client = FakeClient({"/branches": [{"name": "main"}]})
        plane = _plane(caller="training-core", store=store, ref_service=RepositoryRefService(client=client, bindings=store))

        result = plane.branches(_payload())

        assert [item["name"] for item in result["list"]] == ["main"]
        assert client.calls[0][1] == "/repos/project-abc/demo/branches"

    def test_any_authorized_caller_may_read_same_project_binding(self):
        """只读归属边界是同项目，不绑定具体插件名（避免宿主为单插件开分支）。"""
        store = FakeStore({REPOSITORY_ID: _binding()})
        client = FakeClient({"/branches": [{"name": "main"}]})
        plane = _plane(
            caller="other-consumer",
            store=store,
            ref_service=RepositoryRefService(client=client, bindings=store),
        )

        assert plane.branches(_payload())["list"] == [{"name": "main"}]

    def test_archived_binding_is_not_readable(self):
        store = FakeStore({REPOSITORY_ID: _binding(state="archived")})
        plane = _plane(
            caller="training-core",
            store=store,
            ref_service=RepositoryRefService(client=FakeClient(), bindings=store),
        )

        with pytest.raises(PermissionError):
            plane.branches(_payload())

    def test_cross_project_read_is_rejected(self):
        store = FakeStore({REPOSITORY_ID: _binding()})
        plane = _plane(
            caller="training-core",
            store=store,
            ref_service=RepositoryRefService(client=FakeClient(), bindings=store),
        )

        with pytest.raises(PermissionError):
            plane.branches(_payload(project_id=OTHER_PROJECT_ID))

    def test_missing_binding_raises_lookup_error(self):
        store = FakeStore()
        plane = _plane(
            caller="training-core",
            store=store,
            ref_service=RepositoryRefService(client=FakeClient(), bindings=store),
        )

        with pytest.raises(LookupError):
            plane.branches(_payload())

    def test_write_paths_still_require_ownership(self):
        store = FakeStore({REPOSITORY_ID: _binding()})
        plane = _plane(
            caller="training-core",
            store=store,
            ref_service=RepositoryRefService(client=FakeClient(), bindings=store),
        )

        # get 走严格 owner 校验：training-core 不是 owner，必须被拒绝。
        with pytest.raises(PermissionError):
            plane.get(_payload())

    def test_branches_commits_and_tree_do_not_require_ownership(self):
        store = FakeStore({REPOSITORY_ID: _binding()})
        client = FakeClient({
            "/branches": [{"name": "main"}],
            "/commits": [{
                "sha": COMMIT,
                "commit": {
                    "message": "init\n\nbody",
                    "author": {"name": "Alice", "email": "a@example.test", "date": "2026-01-01T00:00:00Z"},
                },
                "html_url": "https://gitea.test/commit/" + COMMIT,
            }],
            "/contents": [
                {"name": "src", "path": "src", "type": "dir", "size": 0},
                {"name": "train.py", "path": "train.py", "type": "file", "size": 128},
            ],
        })
        plane = _plane(caller="training-core", store=store, ref_service=RepositoryRefService(client=client, bindings=store))

        commits = plane.commits(_payload())
        tree = plane.tree(_payload(commit=COMMIT))

        assert commits["list"][0]["sha"] == COMMIT
        assert commits["list"][0]["subject"] == "init"
        assert tree["entries"][0]["kind"] == "directory"
        assert tree["entries"][1]["name"] == "train.py"


class TestPagination:
    """页大小与页码必须显式受限，避免超出 1 MiB egress 上限。"""

    def test_page_defaults_and_limits(self):
        assert page_number(None) == 1
        assert page_size(None) == 30
        assert page_size(50) == 50
        with pytest.raises(RepositoryRefError):
            page_size(51)
        with pytest.raises(RepositoryRefError):
            page_number(0)
        with pytest.raises(RepositoryRefError):
            page_size(True)

    def test_provider_passes_through_page_and_limit(self):
        store = FakeStore({REPOSITORY_ID: _binding()})
        client = FakeClient({"/branches": [{"name": "main"}]})
        plane = _plane(caller="training-core", store=store, ref_service=RepositoryRefService(client=client, bindings=store))

        plane.branches(_payload(page=2, limit=10))

        assert client.calls[0][2] == {"page": 2, "limit": 10}

    def test_has_more_detects_full_page(self):
        store = FakeStore({REPOSITORY_ID: _binding()})
        client = FakeClient({"/branches": [{"name": f"b{index}"} for index in range(3)]})
        plane = _plane(caller="training-core", store=store, ref_service=RepositoryRefService(client=client, bindings=store))

        result = plane.branches(_payload(limit=3))

        assert result["has_more"] is True


class TestRefValidation:
    """引用名、提交 SHA 与路径必须拒绝能改变 URL 语义的输入。"""

    def test_commit_requires_full_sha(self):
        assert commit_sha(COMMIT.upper()) == COMMIT
        for invalid in ("abc123", "", None, "z" * 40, COMMIT + "x"):
            with pytest.raises(RepositoryRefError):
                commit_sha(invalid)

    def test_ref_rejects_traversal_and_lock(self):
        assert ref_name("feature/x", default="main") == "feature/x"
        assert ref_name("", default="main") == "main"
        for invalid in ("../evil", "a..b", "branch.lock", "-bad", "a b"):
            with pytest.raises(RepositoryRefError):
                ref_name(invalid, default="main")

    def test_path_rejects_traversal_and_absolute(self):
        assert archive_path("src/train.py") == "src/train.py"
        assert archive_path("") == ""
        for invalid in ("/etc/passwd", "../x", "a/../b", "a//b", "a\\b"):
            with pytest.raises(RepositoryRefError):
                archive_path(invalid)


class TestResponseParsing:
    """远端响应必须严格校验，畸形数据不得污染面板状态。"""

    def test_malformed_branch_payload_is_rejected(self):
        service = RepositoryRefService(
            client=FakeClient({"/branches": {"unexpected": True}}),
            bindings=FakeStore(),
        )

        with pytest.raises(RepositoryRefError):
            service.branches(_binding())

    def test_commit_without_valid_sha_is_rejected(self):
        service = RepositoryRefService(
            client=FakeClient({"/commits": [{"sha": "not-a-sha", "commit": {"message": "x"}}]}),
            bindings=FakeStore(),
        )

        with pytest.raises(RepositoryRefError):
            service.commits(_binding(), ref="main")

    def test_tree_sorts_directories_before_files(self):
        service = RepositoryRefService(
            client=FakeClient({"/contents": [
                {"name": "z.py", "path": "z.py", "type": "file", "size": 1},
                {"name": "a", "path": "a", "type": "dir", "size": 0},
            ]}),
            bindings=FakeStore(),
        )

        result = service.tree(_binding(), commit=COMMIT)

        assert [item["kind"] for item in result["entries"]] == ["directory", "file"]

    def test_incomplete_binding_is_rejected(self):
        service = RepositoryRefService(client=FakeClient(), bindings=FakeStore())

        with pytest.raises(RepositoryRefError):
            service.branches(_binding(organization_name=""))


def test_empty_file_mode_is_editable_but_symlink_mode_is_not():
    binding = _binding()
    for mode, expected in [('100644', True), ('120000', False), ('160000', False)]:
        client = FakeClient({
            '/contents/empty.txt': {'type': 'file', 'path': 'empty.txt', 'encoding': 'base64', 'content': '', 'size': 0},
            f'/git/trees/{COMMIT}': {'tree': [{'path': 'empty.txt', 'mode': mode, 'sha': COMMIT}], 'truncated': False},
        })
        result = RepositoryRefService(client=client, bindings=FakeStore()).file(binding, commit=COMMIT, path='empty.txt')
        assert result['editable'] is expected
        assert result['mode'] == mode
        assert result['content'] == ''

def test_recursive_index_page_uses_bound_git_tree_and_metadata_only():
    client = FakeClient({"/git/trees/" + COMMIT: {
        "page": 2, "truncated": True, "tree": [
            {"path":"src/deep", "mode":"040000", "size":0},
            {"path":"src/deep/hidden.py", "mode":"100644", "size":42},
            {"path":"src/link", "mode":"120000", "size":12},
        ],
    }})
    store = FakeStore({REPOSITORY_ID:_binding()})
    plane = _plane(caller="training-core", store=store, ref_service=RepositoryRefService(client=client, bindings=store))
    response = plane.tree(_payload(commit=COMMIT,index_page=2))
    assert response["truncated"] is True
    assert response["entries"] == [
        {"name":"deep","path":"src/deep","kind":"directory","size_bytes":0},
        {"name":"hidden.py","path":"src/deep/hidden.py","kind":"file","size_bytes":42},
    ]
    assert client.calls == [("GET","/repos/project-abc/demo/git/trees/" + COMMIT, {"recursive":True,"page":2,"per_page":300})]
    with pytest.raises((PermissionError,LookupError,ValueError)):
        plane.tree(_payload(project_id=OTHER_PROJECT_ID,commit=COMMIT,index_page=2))
    with pytest.raises(ValueError):
        plane.tree(_payload(commit=COMMIT,index_page=101))
    with pytest.raises(ValueError):
        plane.tree(_payload(commit="main",index_page=2))
    assert len(client.calls)==1

def test_recursive_index_rejects_mismatching_page():
    client = FakeClient({"/git/trees/" + COMMIT: {"page":1,"truncated":False,"tree":[]}})
    service=RepositoryRefService(client=client,bindings=FakeStore())
    with pytest.raises(RepositoryRefError):
        service.tree_index_page(_binding(),commit=COMMIT,page=2)


def test_commit_author_uses_native_account_binding_and_never_guesses_email_or_name():
    store = FakeStore({REPOSITORY_ID: _binding()})
    def mapping(uid):
        return {"user_id": 7, "gitea_user_id": 22, "username": "sm-u-7", "state": "active"} if uid == 7 else None
    store.get_user_mapping = mapping
    def entry(name, native=None, sha=COMMIT):
        return {"sha": sha, "commit": {"message": "Update", "author": {"name": name, "email": "matched@example.invalid"}}, "author": native}
    items = [entry("sm-u-7", {"id": 22, "login": "sm-u-7"}),
             entry("sm-u-7", {"id": 23, "login": "sm-u-7"}),
             entry("sm-u-7"),
             entry("other", {"id": 22, "login": "sm-u-7"}),
             entry("sm-scm-service", {"id": 3, "login": "sm-scm-service"}),
             entry("sm-scm-service"),
             entry("external", {"id": 88, "login": "external"})]
    service = RepositoryRefService(client=FakeClient({"/commits": items}), bindings=store)
    result = service.commits(_binding(), ref="main")["list"]
    assert result[0]["author_user_id"] == 7
    assert result[4]["author_kind"] == "system"
    for i in [1, 2, 3, 5, 6]:
        assert "author_user_id" not in result[i] and "author_kind" not in result[i]
    assert result[6]["author_name"] == "external"
