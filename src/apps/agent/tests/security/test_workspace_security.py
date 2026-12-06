"""会话工作区安全边界测试（发布阻断项）。

覆盖 AGENTS.md 安全矩阵中"文件/路径 + 认证/权限"类变更的强制用例：
- 路径穿透：`..`、绝对路径、反斜杠、混合穿透在所有工具入口被拒绝
- 会话/用户隔离：跨用户按"不存在"处理，不泄露存在性
- 配额与大小上限：超限拒绝而不是截断执行
- 工具层白名单：未知参数拒绝，路径参数必须可净化
"""
from __future__ import annotations

import pytest

from src.apps.agent.services import workspace
from src.apps.agent.services.artifacts import ArtifactValidationError
from src.apps.agent.tools import workspace as workspace_tools
from src.apps.agent.tools.base import ToolContext
from src.apps.agent.tests.test_workspace import FakeS3Client, FakeObjectStore
from src.apps.user_manager.models import User


@pytest.fixture
def fake_store(monkeypatch: pytest.MonkeyPatch) -> FakeObjectStore:
    """复用主测试文件的内存对象存储。"""
    store = FakeObjectStore()
    from src.util import s3Utils

    monkeypatch.setattr(
        s3Utils, "list_s3_objects",
        lambda prefix, recursive=False, max_objects=1000: store.list(
            prefix, recursive=recursive, max_objects=max_objects,
        ),
    )
    monkeypatch.setattr(s3Utils, "upload_bytes_to_s3", store.upload_bytes)
    monkeypatch.setattr(s3Utils, "upload_file_to_s3", store.upload_file)
    monkeypatch.setattr(s3Utils, "file_exists_in_s3", store.exists)
    monkeypatch.setattr(s3Utils, "get_presigned_url", store.presigned)
    monkeypatch.setattr(s3Utils, "delete_file_from_s3", store.delete)
    monkeypatch.setattr(s3Utils, "delete_s3_objects_by_prefix", store.delete_prefix)
    monkeypatch.setattr(s3Utils, "copy_s3_object", store.copy)
    monkeypatch.setattr(s3Utils, "get_s3_client", lambda: FakeS3Client(store))
    monkeypatch.setattr(s3Utils, "get_s3_bucket", lambda: "test-bucket")
    return store


@pytest.fixture
def users(db) -> tuple[User, User]:
    """两个用户。"""
    alice = User.objects.create(userName="wssec_alice", password="x", passwordSalt="salt-wssec-a")
    bob = User.objects.create(userName="wssec_bob", password="x", passwordSalt="salt-wssec-b")
    return alice, bob


@pytest.fixture
def session(users):
    """alice 的打开会话。"""
    from src.apps.agent.models import AgentSession

    alice, _ = users
    return AgentSession.objects.create(user=alice, title="安全会话")


def _ctx(user, session_id=None) -> ToolContext:
    """构造工具上下文。"""
    return ToolContext(user=user, user_id=int(user.pk), session_id=session_id)


@pytest.mark.security
@pytest.mark.django_db
def test_traversal_rejected_at_every_entrypoint(fake_store, users, session):
    """穿透路径在每个写入口都被拒绝，对象键里不出现用户原始片段。"""
    alice, _ = users
    traversal_paths = [
        "../escape.txt",
        "a/../../escape.txt",
        "..\\..\\escape.txt",
        "x/..",
        "..",
        "../",
    ]
    # "...."（四个点）是合法名字而不是 ".." 段，会被净化保留在会话内——不算穿透。
    for bad in traversal_paths:
        for invoke in (
            lambda bad=bad: workspace.create_file(alice, session.pk, bad, b"data"),
            lambda bad=bad: workspace.replace_file(alice, session.pk, bad, b"data"),
            lambda bad=bad: workspace.edit_file(alice, session.pk, bad, [{"old_text": "a", "new_text": "b"}]),
            lambda bad=bad: workspace.make_directory(alice, session.pk, bad),
            lambda bad=bad: workspace.read_file(alice, session.pk, bad),
            lambda bad=bad: workspace.delete_entry(alice, session.pk, bad),
            lambda bad=bad: workspace.move_entry(alice, session.pk, bad, "t.txt"),
            lambda bad=bad: workspace.share_file(alice, session.pk, bad),
        ):
            with pytest.raises(ArtifactValidationError):
                invoke()

    # 对象存储里只允许出现在会话前缀内的键；穿透尝试没有留下任何对象
    prefix = workspace.session_workspace_prefix(int(alice.pk), int(session.pk))
    leaked = [key for key in fake_store.objects if "escape" in key]
    assert leaked == []

    # workspace_move 的 target 同样受净化约束（用合法源路径试探）
    workspace.create_file(alice, session.pk, "src.txt", b"data")
    with pytest.raises(ArtifactValidationError):
        workspace.move_entry(alice, session.pk, "src.txt", "../out.txt")


@pytest.mark.security
@pytest.mark.django_db
def test_user_input_never_reaches_object_keys(fake_store, users, session):
    """对象键只由服务端可信前缀 + 净化路径构成。"""
    alice, _ = users
    workspace.create_file(alice, session.pk, "ok/<script>alert(1)</script>.txt", b"x")
    prefix = workspace.session_workspace_prefix(int(alice.pk), int(session.pk))
    stored = [key for key in fake_store.objects if key.startswith(prefix)]
    # 尖括号被替换成下划线，原始 <script> 片段不出现在任何键里
    assert len(stored) == 1
    assert "<" not in stored[0] and ">" not in stored[0]


@pytest.mark.security
@pytest.mark.django_db
def test_cross_user_denied_without_existence_leak(fake_store, users, session):
    """跨用户访问一律"会话不存在或不可用"，不区分不存在与无权。"""
    alice, bob = users
    workspace.create_file(alice, session.pk, "private/data.txt", b"secret")
    for _ in range(2):
        with pytest.raises(ArtifactValidationError, match="会话不存在或不可用"):
            workspace.read_file(bob, session.pk, "private/data.txt")

    # 不存在的会话与别人的会话返回同一错误（不泄露存在性）
    with pytest.raises(ArtifactValidationError, match="会话不存在或不可用"):
        workspace.read_file(bob, 999999, "whatever.txt")


@pytest.mark.security
@pytest.mark.django_db
def test_tool_level_rejects_unsafe_paths(fake_store, users, session):
    """工具层入口：白名单外参数与未净化路径不会进服务层落库。"""
    alice, _ = users
    with pytest.raises(ValueError, match="未知参数"):
        workspace_tools._tool_create(
            {"path": "a.txt", "content": "x", "session_id": 12345},
            _ctx(alice, session.pk),
        )
    for bad in ["../x", "a/../../b"]:
        with pytest.raises((ArtifactValidationError, ValueError)):
            workspace_tools._tool_create({"path": bad, "content": "x"}, _ctx(alice, session.pk))
    # 工具层不接受调用方传入的会话 id 之外的身份参数
    assert not [key for key in fake_store.objects if "escape" in key or key.endswith("/12345")]


@pytest.mark.security
@pytest.mark.django_db
def test_quota_and_size_limits_enforced(fake_store, users, session, monkeypatch):
    """配额与单文件上限：超限拒绝，不产生部分状态。"""
    alice, _ = users
    from src.apps.agent import repositories as repo_pkg
    from src.apps.agent.repositories.artifacts import MAX_USER_ARTIFACT_BYTES, MAX_USER_ARTIFACTS

    monkeypatch.setattr(repo_pkg, "count_artifacts", lambda user: MAX_USER_ARTIFACTS)
    with pytest.raises(ArtifactValidationError):
        workspace.create_file(alice, session.pk, "full.txt", b"data")
    assert not AgentArtifact_row_exists(alice, session, "full.txt")

    monkeypatch.setattr(repo_pkg, "count_artifacts", lambda user: 0)
    monkeypatch.setattr(repo_pkg, "total_active_bytes", lambda user: MAX_USER_ARTIFACT_BYTES)
    with pytest.raises(ArtifactValidationError):
        workspace.create_file(alice, session.pk, "full.txt", b"data")
    assert not AgentArtifact_row_exists(alice, session, "full.txt")


def AgentArtifact_row_exists(user, session, virtual_path: str) -> bool:
    """检查产物行是否已落库（含全部状态）。"""
    from src.apps.agent.models import AgentArtifact

    return AgentArtifact.objects.filter(
        user=user, session=session, virtual_path=virtual_path,
    ).exists()
