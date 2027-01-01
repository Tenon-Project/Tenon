"""会话工作区（虚拟文件系统）服务与工具测试。

覆盖：
- 路径净化与穿透拒绝（安全用例集中在 security 目录，这里补齐行为面）
- create/edit/replace 三拆写语义、read/glob/search/list/mkdir/delete/move/pack/share
- 乐观锁（sha256）、批量替换 all-or-nothing、二进制/截断语义
- 配额、同名覆盖、对象存储失败的失败行
- TTL 清理对会话前缀（目录占位对象）的收口

对象存储全部替换成内存 fake（真实 S3存储 不进单测）。
"""
from __future__ import annotations

import io
import tarfile
import zipfile

import pytest

from src.apps.agent import repositories as repo_pkg
from src.apps.agent.models import AgentArtifact
from src.apps.agent.repositories.artifacts import (
    MAX_USER_ARTIFACTS,
    MAX_USER_ARTIFACT_BYTES,
    session_workspace_prefix,
)
from src.apps.agent.services import workspace
from src.apps.agent.services.artifacts import ArtifactValidationError
from src.apps.agent.tools import workspace as workspace_tools
from src.apps.agent.tools.base import ToolContext
from src.apps.user_manager.models import User


class FakeResponse:
    """模拟 get_object 的响应体（支持按字节数读取）。"""

    def __init__(self, data: bytes) -> None:
        """初始化并持有响应字节流。"""
        self._data = data

    def read(self, n: int = -1) -> bytes:
        """读取 n 字节；n 为 -1 时读出全部并清空。"""
        if n == -1:
            data, self._data = self._data, b""
            return data
        data, self._data = self._data[:n], self._data[n:]
        return data

    def __enter__(self) -> "FakeResponse":
        """上下文管理器入口：返回自身。"""
        return self

    def __exit__(self, *args: object) -> bool:
        """上下文管理器出口：不吞异常。"""
        return False


class FakeS3Client:
    """模拟 S3 存储客户端：只实现工作区用到的 get_object。"""

    def __init__(self, store: "FakeObjectStore") -> None:
        """绑定内存对象存储。"""
        self._store = store

    def get_object(self, bucket: str, name: str) -> FakeResponse:
        """按对象名返回响应体；不存在时抛 KeyError。"""
        if name not in self._store.objects:
            raise KeyError(name)
        return FakeResponse(self._store.objects[name])


class FakeObjectStore:
    """内存对象存储：键 → 字节。"""

    def __init__(self) -> None:
        """初始化空对象存储与上传/复制失败开关。"""
        self.objects: dict[str, bytes] = {}
        self.fail_upload = False
        self.fail_copy = False

    def upload_bytes(self, data: bytes, name: str, content_type: str = "") -> bool:
        """写入字节；失败开关打开时返回 False。"""
        if self.fail_upload:
            return False
        self.objects[name] = bytes(data)
        return True

    def upload_file(self, path: str, name: str, content_type: str = "") -> bool:
        """读取本地文件写入存储；失败开关打开时返回 False。"""
        if self.fail_upload:
            return False
        with open(path, "rb") as handle:
            self.objects[name] = handle.read()
        return True

    def exists(self, name: str) -> bool:
        """判断对象名是否存在。"""
        return name in self.objects

    def presigned(self, name: str, expires: int = 3600) -> str:
        """返回假的预签名 URL。"""
        return f"https://s3.test/{name}?sig=fake&expires={expires}"

    def delete(self, name: str) -> bool:
        """删除单个对象；返回删除前是否存在。"""
        return self.objects.pop(name, None) is not None

    def delete_prefix(self, prefix: str) -> bool:
        """删除前缀下的全部对象。"""
        for name in [key for key in self.objects if key.startswith(prefix)]:
            self.objects.pop(name, None)
        return True

    def copy(self, source: str, target: str) -> bool:
        """复制对象；失败开关打开或源不存在时返回 False。"""
        if self.fail_copy or source not in self.objects:
            return False
        self.objects[target] = self.objects[source]
        return True

    def list(self, prefix: str, recursive: bool = False, max_objects: int = 1000) -> list[dict]:
        """按前缀列出对象；非递归时按公共前缀聚合目录条目。"""
        keys = sorted(key for key in self.objects if key.startswith(prefix))
        if recursive:
            return [
                {"name": key, "is_dir": key.endswith("/"), "size": len(self.objects[key]), "last_modified": None}
                for key in keys[:max_objects]
            ]
        entries: list[dict] = []
        seen_prefixes: set[str] = set()
        for key in keys:
            rest = key[len(prefix):]
            if not rest:
                continue  # 被列目录自己的占位对象
            if "/" in rest:
                common = prefix + rest.split("/", 1)[0] + "/"
                if common not in seen_prefixes:
                    seen_prefixes.add(common)
                    entries.append({"name": common, "is_dir": True, "size": 0, "last_modified": None})
            else:
                entries.append({"name": key, "is_dir": key.endswith("/"), "size": len(self.objects[key]), "last_modified": None})
            if len(entries) >= max_objects:
                break
        return entries


@pytest.fixture
def fake_store(monkeypatch: pytest.MonkeyPatch) -> FakeObjectStore:
    """把 s3Utils 全部函数替换成内存实现。"""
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
    alice = User.objects.create(userName="ws_alice", password="x", passwordSalt="salt-ws-a")
    bob = User.objects.create(userName="ws_bob", password="x", passwordSalt="salt-ws-b")
    return alice, bob


@pytest.fixture
def session(users):
    """用户 alice 的一个打开会话。"""
    from src.apps.agent.models import AgentSession

    alice, _ = users
    return AgentSession.objects.create(user=alice, title="工作区会话")


def _ctx(user, session_id=None) -> ToolContext:
    """构造工具上下文。"""
    return ToolContext(user=user, user_id=int(user.pk), session_id=session_id)


@pytest.mark.django_db
def test_normalize_path_strips_and_sanitizes():
    """前导斜杠剥离、空段剔除、控制字符替换。"""
    assert workspace.normalize_vfs_path("/reports//draft v2.md") == "reports/draft v2.md"
    assert workspace.normalize_vfs_path("a\\b\\c.txt") == "a/b/c.txt"
    assert workspace.normalize_vfs_path("bad\x01name.txt") == "bad_name.txt"
    assert workspace.normalize_vfs_path("..hidden") == "..hidden"
    assert workspace.normalize_vfs_path("/") == ""
    assert workspace.normalize_vfs_path("") == ""


@pytest.mark.django_db
@pytest.mark.parametrize(
    "value",
    ["../x", "a/../b", "..", "../..", "a/../../b", "./x", ".", "a/./b", "", "   "],
)
def test_normalize_path_rejects_traversal(value):
    """穿透与空路径一律拒绝，不静默改写。"""
    with pytest.raises(ArtifactValidationError):
        workspace.normalize_vfs_path(value, allow_root=False)


@pytest.mark.django_db
def test_normalize_path_depth_and_length_caps():
    """深度与总长封顶。"""
    deep = "/".join(f"d{i}" for i in range(workspace.MAX_VFS_PATH_DEPTH + 1))
    with pytest.raises(ArtifactValidationError):
        workspace.normalize_vfs_path(deep)
    with pytest.raises(ArtifactValidationError):
        workspace.normalize_vfs_path("a/" + "x" * workspace.MAX_VFS_PATH_LENGTH)


@pytest.mark.django_db
def test_mkdir_and_list_roundtrip(fake_store, users, session):
    """建目录 → 列目录可见 → 写文件后仍是目录结构。"""
    alice, _ = users
    created = workspace.make_directory(alice, session.pk, "reports/2024")
    assert created == {"path": "reports/2024", "created": True}
    again = workspace.make_directory(alice, session.pk, "reports/2024")
    assert again["created"] is False

    root = workspace.list_directory(alice, session.pk, "/")
    assert [entry["name"] for entry in root["entries"]] == ["reports"]

    workspace.create_file(alice, session.pk, "reports/2024/summary.md", "# 摘要".encode())
    sub = workspace.list_directory(alice, session.pk, "reports/2024")
    assert [entry["name"] for entry in sub["entries"]] == ["summary.md"]
    assert sub["entries"][0]["type"] == "file"
    assert sub["entries"][0]["size_bytes"] == len("# 摘要".encode())


@pytest.mark.django_db
def test_mkdir_conflicts_with_file(fake_store, users, session):
    """同名文件已存在时不能建目录。"""
    alice, _ = users
    workspace.create_file(alice, session.pk, "a/file.txt", b"data")
    with pytest.raises(ArtifactValidationError, match="同名文件"):
        workspace.make_directory(alice, session.pk, "a/file.txt")


@pytest.mark.django_db
def test_create_conflicts_with_directory(fake_store, users, session):
    """同名目录已存在时不能创建文件；提示给出正确工具。"""
    alice, _ = users
    workspace.make_directory(alice, session.pk, "docs")
    with pytest.raises(ArtifactValidationError, match="已存在"):
        workspace.create_file(alice, session.pk, "docs", b"data")


@pytest.mark.django_db
def test_create_rejects_existing(fake_store, users, session):
    """创建：已存在（文件）即拒绝，不静默覆盖。"""
    alice, _ = users
    first = workspace.create_file(alice, session.pk, "out/report.txt", b"v1")
    assert first["action"] == "created"
    assert first["status"] == "ready"
    assert first["download_url"].startswith("https://s3.test/")

    with pytest.raises(ArtifactValidationError, match="已存在"):
        workspace.create_file(alice, session.pk, "out/report.txt", b"other")


@pytest.mark.django_db
def test_replace_keeps_same_row(fake_store, users, session):
    """替换：同一行、版本推进、大小与指纹更新、配额不重复计入。"""
    alice, _ = users
    created = workspace.create_file(alice, session.pk, "out/report.txt", b"v1")

    replaced = workspace.replace_file(alice, session.pk, "out/report.txt", b"version 2 longer")
    assert replaced["action"] == "replaced"
    assert replaced["artifact_id"] == created["artifact_id"]
    assert replaced["size_bytes"] == len(b"version 2 longer")
    assert replaced["sha256"] != created["sha256"]

    row = AgentArtifact.objects.get(artifact_uuid=created["artifact_id"])
    assert row.version == 3  # 创建(1) → ready(2) → 替换(3)
    assert row.virtual_path == "out/report.txt"
    assert row.file_name == "report.txt"

    # 配额只按覆盖后的最新大小算
    assert repo_pkg.total_active_bytes(alice) == len(b"version 2 longer")


@pytest.mark.django_db
def test_replace_sha256_optimistic_lock(fake_store, users, session):
    """替换乐观锁：指纹不符拒绝；匹配则成功；缺省允许。"""
    alice, _ = users
    created = workspace.create_file(alice, session.pk, "doc.txt", b"v1")

    with pytest.raises(ArtifactValidationError, match="指纹不匹配"):
        workspace.replace_file(
            alice, session.pk, "doc.txt", b"stale", expected_sha256="0" * 64,
        )
    replaced = workspace.replace_file(
        alice, session.pk, "doc.txt", b"v2", expected_sha256=created["sha256"],
    )
    assert replaced["action"] == "replaced"
    # 不带指纹的覆盖仍然放行（agent 自己的 scratch 空间）
    again = workspace.replace_file(alice, session.pk, "doc.txt", b"v3")
    assert again["size_bytes"] == 2


@pytest.mark.django_db
def test_replace_requires_existing(fake_store, users, session):
    """替换：不存在的文件拒绝并提示用 create。"""
    alice, _ = users
    with pytest.raises(ArtifactValidationError, match="create"):
        workspace.replace_file(alice, session.pk, "ghost.txt", b"x")
    workspace.make_directory(alice, session.pk, "d")
    with pytest.raises(ArtifactValidationError, match="目录"):
        workspace.replace_file(alice, session.pk, "d", b"x")


@pytest.mark.django_db
def test_edit_basic_and_multiple(fake_store, users, session):
    """编辑：单条替换；多条按顺序应用；返回替换处数。"""
    alice, _ = users
    workspace.create_file(alice, session.pk, "report.md", "# 标题\n\n第一章内容\n\n第二章内容\n".encode())

    result = workspace.edit_file(
        alice, session.pk, "report.md",
        [{"old_text": "第一章内容", "new_text": "第一章（修订）"}],
    )
    assert result["action"] == "modified"
    assert result["replacements"] == 1
    content = workspace.read_file(alice, session.pk, "report.md")
    assert "第一章（修订）" in content["content"]
    assert "第二章内容" in content["content"]

    multi = workspace.edit_file(
        alice, session.pk, "report.md",
        [
            {"old_text": "# 标题", "new_text": "# 报告"},
            {"old_text": "第二章内容", "new_text": "第二章（改）\n第三章（新增）"},
        ],
    )
    assert multi["replacements"] == 2
    content = workspace.read_file(alice, session.pk, "report.md")
    assert "# 报告" in content["content"]
    assert "第三章（新增）" in content["content"]


@pytest.mark.django_db
def test_edit_all_or_nothing(fake_store, users, session):
    """编辑：任一条不命中则整体失败，文件保持原样。"""
    alice, _ = users
    original = "line1\nline2\nline3\n".encode()
    created = workspace.create_file(alice, session.pk, "notes.txt", original)

    with pytest.raises(ArtifactValidationError, match="未命中"):
        workspace.edit_file(
            alice, session.pk, "notes.txt",
            [
                {"old_text": "line1", "new_text": "LINE1"},
                {"old_text": "ghost-line", "new_text": "x"},
            ],
        )
    # 文件未被部分修改
    assert workspace.read_file(alice, session.pk, "notes.txt")["content"] == original.decode()
    row = AgentArtifact.objects.get(artifact_uuid=created["artifact_id"])
    assert row.version == 2  # 创建(1) → ready(2)；失败的编辑不应推进版本


@pytest.mark.django_db
def test_edit_requires_unique_or_replace_all(fake_store, users, session):
    """编辑：多处命中未声明 replace_all 报数；声明后全部替换；空 new_text 是删除。"""
    alice, _ = users
    workspace.create_file(alice, session.pk, "dup.txt", "TODO\n正文\nTODO\n".encode())

    with pytest.raises(ArtifactValidationError, match="命中 2 处"):
        workspace.edit_file(alice, session.pk, "dup.txt", [{"old_text": "TODO", "new_text": "done"}])

    result = workspace.edit_file(
        alice, session.pk, "dup.txt", [{"old_text": "TODO", "new_text": "done", "replace_all": True}],
    )
    assert result["replacements"] == 2
    content = workspace.read_file(alice, session.pk, "dup.txt")["content"]
    assert content == "done\n正文\ndone\n"

    workspace.edit_file(alice, session.pk, "dup.txt", [{"old_text": "正文", "new_text": ""}])
    # 删除片段只移走"正文"两字，两侧换行保留
    assert workspace.read_file(alice, session.pk, "dup.txt")["content"] == "done\n\ndone\n"


@pytest.mark.django_db
def test_edit_rejects_binary_and_missing(fake_store, users, session):
    """编辑：二进制文件拒绝；不存在的文件拒绝；old==new 拒绝。"""
    alice, _ = users
    workspace.create_file(alice, session.pk, "img.bin", b"\x00\x01\x02")

    with pytest.raises(ArtifactValidationError, match="二进制"):
        workspace.edit_file(alice, session.pk, "img.bin", [{"old_text": "a", "new_text": "b"}])
    with pytest.raises(ArtifactValidationError, match="create"):
        workspace.edit_file(alice, session.pk, "ghost.txt", [{"old_text": "a", "new_text": "b"}])
    workspace.create_file(alice, session.pk, "same.txt", b"body")
    with pytest.raises(ArtifactValidationError, match="相同"):
        workspace.edit_file(alice, session.pk, "same.txt", [{"old_text": "body", "new_text": "body"}])


@pytest.mark.django_db
def test_create_content_type_from_extension(fake_store, users, session):
    """按扩展名推断内容类型；未知类型降级为二进制流。"""
    alice, _ = users
    payload = workspace.create_file(alice, session.pk, "a/data.zip", b"PK")
    assert payload["content_type"] == "application/zip"
    payload = workspace.create_file(alice, session.pk, "a/blob.xyz", b"\x00\x01")
    assert payload["content_type"] == "application/octet-stream"


@pytest.mark.django_db
def test_read_text_truncated_and_binary(fake_store, users, session):
    """读取：文本整读、按字节截断、二进制只报元数据；返回 sha256 锚点。"""
    alice, _ = users
    created = workspace.create_file(alice, session.pk, "t/note.txt", "0123456789".encode())

    full = workspace.read_file(alice, session.pk, "t/note.txt")
    assert full["content"] == "0123456789"
    assert full["binary"] is False and full["truncated"] is False
    assert full["sha256"] == created["sha256"]

    cut = workspace.read_file(alice, session.pk, "t/note.txt", max_bytes=4)
    assert cut["content"] == "0123"
    assert cut["truncated"] is True

    workspace.create_file(alice, session.pk, "t/blob.bin", b"\x00\x01\x02")
    blob = workspace.read_file(alice, session.pk, "t/blob.bin")
    assert blob["binary"] is True and blob["content"] == ""


@pytest.mark.django_db
def test_read_missing_and_directory(fake_store, users, session):
    """读取不存在的文件报错；目录不能按文件读。"""
    alice, _ = users
    with pytest.raises(ArtifactValidationError, match="文件不存在"):
        workspace.read_file(alice, session.pk, "nope.txt")
    workspace.make_directory(alice, session.pk, "d")
    with pytest.raises(ArtifactValidationError, match="目录"):
        workspace.read_file(alice, session.pk, "d")


@pytest.mark.django_db
def test_glob_patterns(fake_store, users, session):
    """通配匹配：跨目录匹配、单层模式、path 限定、目录不返回。"""
    alice, _ = users
    workspace.create_file(alice, session.pk, "src/main.py", b"x=1")
    workspace.create_file(alice, session.pk, "src/lib/util.py", b"y=2")
    workspace.create_file(alice, session.pk, "README.md", b"# r")
    workspace.make_directory(alice, session.pk, "src/empty")

    result = workspace.glob_files(alice, session.pk, "*.py")
    assert sorted(item["path"] for item in result["files"]) == ["src/lib/util.py", "src/main.py"]

    result = workspace.glob_files(alice, session.pk, "*.md")
    assert [item["path"] for item in result["files"]] == ["README.md"]

    result = workspace.glob_files(alice, session.pk, "main.py", path_prefix="src")
    assert [item["path"] for item in result["files"]] == ["src/main.py"]

    result = workspace.glob_files(alice, session.pk, "*.py", path_prefix="src/lib")
    assert [item["path"] for item in result["files"]] == ["src/lib/util.py"]

    with pytest.raises(ArtifactValidationError, match="pattern"):
        workspace.glob_files(alice, session.pk, "")
    with pytest.raises(ArtifactValidationError, match="目录"):
        workspace.glob_files(alice, session.pk, "*.py", path_prefix="ghost")


@pytest.mark.django_db
def test_search_contents_basic(fake_store, users, session):
    """内容搜索：命中行、行号、大小写默认不敏感。"""
    alice, _ = users
    workspace.create_file(alice, session.pk, "logs/run1.log", b"INFO start\nERROR disk full\nINFO done\n")
    workspace.create_file(alice, session.pk, "logs/run2.log", b"error disk quota\n")

    result = workspace.search_contents(alice, session.pk, "error")
    assert result["searched_files"] == 2
    assert len(result["matches"]) == 2
    by_path = {item["path"]: item for item in result["matches"]}
    assert by_path["logs/run1.log"]["line_number"] == 2
    assert by_path["logs/run1.log"]["line"] == "ERROR disk full"
    assert by_path["logs/run2.log"]["line"] == "error disk quota"

    # 大小写敏感时只命中小写文件里的行
    strict = workspace.search_contents(alice, session.pk, "error", case_sensitive=True)
    assert [item["path"] for item in strict["matches"]] == ["logs/run2.log"]

    rx = workspace.search_contents(alice, session.pk, r"disk \w+")
    assert len(rx["matches"]) == 2


@pytest.mark.django_db
def test_search_context_and_filters(fake_store, users, session):
    """内容搜索：上下文行、目录限定、文件名过滤、截断标记。"""
    alice, _ = users
    workspace.create_file(alice, session.pk, "a/report.md", b"title\nERROR one\nmiddle\nERROR two\ntail\n")
    workspace.create_file(alice, session.pk, "b/other.log", b"ERROR elsewhere\n")

    result = workspace.search_contents(
        alice, session.pk, "ERROR", path_prefix="a", context_lines=1,
    )
    assert result["matches"][0]["path"] == "a/report.md"
    assert result["matches"][0]["context_before"] == ["title"]
    assert result["matches"][0]["context_after"] == ["middle"]

    only_md = workspace.search_contents(alice, session.pk, "ERROR", file_glob="*.md")
    assert [item["path"] for item in only_md["matches"]] == ["a/report.md", "a/report.md"]

    limited = workspace.search_contents(alice, session.pk, "ERROR", max_matches=1)
    assert len(limited["matches"]) == 1 and limited["truncated"] is True

    with pytest.raises(ArtifactValidationError, match="正则不合法"):
        workspace.search_contents(alice, session.pk, "(unclosed")


@pytest.mark.django_db
def test_search_skips_binary(fake_store, users, session):
    """内容搜索：二进制文件跳过并计数。"""
    alice, _ = users
    workspace.create_file(alice, session.pk, "text.txt", b"hello target\n")
    workspace.create_file(alice, session.pk, "blob.bin", b"\x00\x01 target")

    result = workspace.search_contents(alice, session.pk, "target")
    assert result["searched_files"] == 1
    assert result["skipped_files"] == 1
    assert [item["path"] for item in result["matches"]] == ["text.txt"]


@pytest.mark.django_db
def test_search_rejects_nested_quantifiers(fake_store, users, session):
    """内容搜索：嵌套量词（指数回溯）在编译前拒绝；常见线性正则放行。"""
    alice, _ = users
    for bad in ["(a+)+", "(.*)*", "([^/]+)*$", "(a|b+)*"]:
        with pytest.raises(ArtifactValidationError, match="嵌套量词"):
            workspace.search_contents(alice, session.pk, bad)
    for good in ["error\\d+", "def run", "(?:ab)+", "(ab)+", "[A-Z]{2,}"]:
        result = workspace.search_contents(alice, session.pk, good)
        assert result["matches"] == []


@pytest.mark.django_db
def test_create_rejects_object_key_overflow(fake_store, users, session):
    """对象键字节上限：4 字节字符（emoji）按字节判定，超限直接拒绝。

    注意 CJK 是 3 字节：全路径 255 个 CJK 字符 ≈ 765B + 前缀仍在存储上限
    内；只有 4 字节字符（emoji 等）才能在字符数封顶内超出键字节上限。
    """
    alice, _ = users
    long_path = "🗂" * 220 + ".txt"  # 220×4B=880B，加前缀必超 900B
    with pytest.raises(ArtifactValidationError, match="路径过长"):
        workspace.create_file(alice, session.pk, long_path, b"data")
    # 长度合法的 CJK 路径不受影响
    ok = workspace.create_file(alice, session.pk, "normal/文件名.txt", b"data")
    assert ok["status"] == "ready"


@pytest.mark.django_db
def test_recursive_delete_failure_keeps_objects(fake_store, users, session, monkeypatch):
    """递归删除：部分行删除失败时不清扫前缀，该行对象保持可用。"""
    alice, _ = users
    workspace.create_file(alice, session.pk, "doomed/keep.txt", b"alive")
    workspace.create_file(alice, session.pk, "doomed/ok.txt", b"gone")

    # 注入"删除 keep.txt 时并发冲突"：delete_upload 对该 uuid 抛 VersionConflict
    from src.apps.agent.repositories import conversation as conversation_repo
    from src.apps.agent.services import artifacts as artifact_service

    keep_uuid = AgentArtifact.objects.get(virtual_path="doomed/keep.txt", session=session).artifact_uuid
    real_delete_upload = artifact_service.delete_upload

    def flaky_delete_upload(user, artifact_uuid, *, expected_version):
        """注入版本冲突：仅对指定 uuid 抛 VersionConflict，其余走真实删除。"""
        if artifact_uuid == keep_uuid:
            raise conversation_repo.VersionConflict("制品版本冲突")
        return real_delete_upload(user, artifact_uuid, expected_version=expected_version)

    monkeypatch.setattr(workspace, "delete_upload", flaky_delete_upload)

    result = workspace.delete_entry(alice, session.pk, "doomed", recursive=True)
    assert result["deleted_files"] == 1
    assert result["cleanup_pending"] is True

    prefix = session_workspace_prefix(int(alice.pk), int(session.pk))
    # 失败行的对象仍在（状态 ready、对象可用）；成功行的对象已删
    assert f"{prefix}doomed/keep.txt" in fake_store.objects
    assert f"{prefix}doomed/ok.txt" not in fake_store.objects
    assert AgentArtifact.objects.get(virtual_path="doomed/keep.txt", session=session).status == "ready"


@pytest.mark.django_db
def test_create_quota_file_count(fake_store, users, session, monkeypatch):
    """文件数配额：达到上限后拒绝写入。"""
    alice, _ = users
    monkeypatch.setattr(repo_pkg, "count_artifacts", lambda user: MAX_USER_ARTIFACTS)
    with pytest.raises(ArtifactValidationError, match="最多保留"):
        workspace.create_file(alice, session.pk, "x.txt", b"data")


@pytest.mark.django_db
def test_create_quota_capacity(fake_store, users, session, monkeypatch):
    """容量配额：已用量逼近上限时拒绝写入。"""
    alice, _ = users
    monkeypatch.setattr(repo_pkg, "total_active_bytes", lambda user: MAX_USER_ARTIFACT_BYTES)
    with pytest.raises(ArtifactValidationError, match="容量不足"):
        workspace.create_file(alice, session.pk, "x.txt", b"data")


@pytest.mark.django_db
def test_create_storage_failure_marks_failed(fake_store, users, session):
    """对象上传失败：留 failed 行，不留 pending 僵尸。"""
    alice, _ = users
    fake_store.fail_upload = True
    with pytest.raises(ArtifactValidationError, match="对象存储不可用"):
        workspace.create_file(alice, session.pk, "x.txt", b"data")
    row = AgentArtifact.objects.get(virtual_path="x.txt", session=session)
    assert row.status == "failed"


@pytest.mark.django_db
def test_create_recovers_path_after_storage_failure(fake_store, users, session):
    """路径投毒回归：存储失败留下的 failed 行不阻塞同路径后续写入。"""
    alice, _ = users
    fake_store.fail_upload = True
    with pytest.raises(ArtifactValidationError, match="对象存储不可用"):
        workspace.create_file(alice, session.pk, "poisoned/report.txt", b"v1")

    fake_store.fail_upload = False
    retried = workspace.create_file(alice, session.pk, "poisoned/report.txt", b"v2")
    assert retried["status"] == "ready"
    content = workspace.read_file(alice, session.pk, "poisoned/report.txt")
    assert content["content"] == "v2"
    assert AgentArtifact.objects.filter(
        virtual_path="poisoned/report.txt", session=session, status="ready",
    ).count() == 1

    # 真同名（ready 行占位）仍然拒绝，不会被误回收
    with pytest.raises(ArtifactValidationError, match="已存在"):
        workspace.create_file(alice, session.pk, "poisoned/report.txt", b"v3")


@pytest.mark.django_db
def test_purge_recovers_expired_failed_rows(fake_store, users, session):
    """过期回收：failed 行过期后同样被清扫，路径可复用。"""
    from src.apps.agent.services.maintenance import purge_artifacts

    alice, _ = users
    fake_store.fail_upload = True
    with pytest.raises(ArtifactValidationError):
        workspace.create_file(alice, session.pk, "stale.txt", b"data")
    fake_store.fail_upload = False
    AgentArtifact.objects.update(expires_at="2020-01-01T00:00:00Z")

    result = purge_artifacts(now="2020-06-01T00:00:00Z")
    assert result["expired"] == 1
    retried = workspace.create_file(alice, session.pk, "stale.txt", b"ok")
    assert retried["status"] == "ready"


@pytest.mark.django_db
def test_delete_file(fake_store, users, session):
    """删除文件：行与对象都清掉。"""
    alice, _ = users
    workspace.create_file(alice, session.pk, "tmp/old.txt", b"data")
    result = workspace.delete_entry(alice, session.pk, "tmp/old.txt")
    assert result["type"] == "file" and result["deleted_files"] == 1
    row = AgentArtifact.objects.get(virtual_path="tmp/old.txt", session=session)
    assert row.status == "deleted"
    prefix = session_workspace_prefix(int(alice.pk), int(session.pk))
    assert f"{prefix}tmp/old.txt" not in fake_store.objects


@pytest.mark.django_db
def test_delete_dir_requires_recursive(fake_store, users, session):
    """非空目录必须显式递归删除。"""
    alice, _ = users
    workspace.create_file(alice, session.pk, "tree/a.txt", b"1")
    with pytest.raises(ArtifactValidationError, match="非空"):
        workspace.delete_entry(alice, session.pk, "tree")
    result = workspace.delete_entry(alice, session.pk, "tree", recursive=True)
    assert result["deleted_files"] == 1
    prefix = session_workspace_prefix(int(alice.pk), int(session.pk))
    assert not [key for key in fake_store.objects if key.startswith(f"{prefix}tree/")]


@pytest.mark.django_db
def test_delete_empty_dir(fake_store, users, session):
    """空目录直接删：占位对象被清掉。"""
    alice, _ = users
    workspace.make_directory(alice, session.pk, "empty")
    prefix = session_workspace_prefix(int(alice.pk), int(session.pk))
    assert f"{prefix}empty/" in fake_store.objects
    result = workspace.delete_entry(alice, session.pk, "empty")
    assert result["type"] == "dir"
    assert f"{prefix}empty/" not in fake_store.objects


@pytest.mark.django_db
def test_move_file(fake_store, users, session):
    """移动文件：对象复制、行更新、旧对象清理、新路径可读。"""
    alice, _ = users
    workspace.create_file(alice, session.pk, "old/name.txt", b"payload")
    result = workspace.move_entry(alice, session.pk, "old/name.txt", "new/dir/renamed.txt")
    assert result["type"] == "file" and result["target"] == "new/dir/renamed.txt"

    row = AgentArtifact.objects.get(virtual_path="new/dir/renamed.txt", session=session)
    assert row.file_name == "renamed.txt"
    prefix = session_workspace_prefix(int(alice.pk), int(session.pk))
    assert f"{prefix}new/dir/renamed.txt" in fake_store.objects
    assert f"{prefix}old/name.txt" not in fake_store.objects

    content = workspace.read_file(alice, session.pk, "new/dir/renamed.txt")
    assert content["content"] == "payload"


@pytest.mark.django_db
def test_move_dir_cascades(fake_store, users, session):
    """移动目录：后代文件路径与对象键级联改写。"""
    alice, _ = users
    workspace.create_file(alice, session.pk, "proj/src/main.py", b"print(1)")
    workspace.create_file(alice, session.pk, "proj/src/lib/util.py", b"x=1")
    workspace.make_directory(alice, session.pk, "proj/docs")

    result = workspace.move_entry(alice, session.pk, "proj", "archive/2024")
    assert result["moved_files"] == 2

    assert AgentArtifact.objects.filter(virtual_path="archive/2024/src/main.py", session=session).exists()
    assert AgentArtifact.objects.filter(virtual_path="archive/2024/src/lib/util.py", session=session).exists()
    content = workspace.read_file(alice, session.pk, "archive/2024/src/main.py")
    assert content["content"] == "print(1)"

    listing = workspace.list_directory(alice, session.pk, "archive/2024")
    names = {entry["name"] for entry in listing["entries"]}
    assert names == {"src", "docs"}

    prefix = session_workspace_prefix(int(alice.pk), int(session.pk))
    assert not [key for key in fake_store.objects if key.startswith(f"{prefix}proj/")]


@pytest.mark.django_db
def test_move_onto_stale_row_succeeds(fake_store, users, session):
    """移动回归：目标路径残留 stale 行（deleted 占 object_key）时自动清行重试。"""
    alice, _ = users
    workspace.create_file(alice, session.pk, "old.txt", b"1")
    workspace.create_file(alice, session.pk, "src.txt", b"2")
    workspace.delete_entry(alice, session.pk, "old.txt")  # deleted 行仍占 object_key

    result = workspace.move_entry(alice, session.pk, "src.txt", "old.txt")
    assert result["moved_files"] == 1
    content = workspace.read_file(alice, session.pk, "old.txt")
    assert content["content"] == "2"
    assert AgentArtifact.objects.filter(virtual_path="src.txt", session=session).exists() is False


@pytest.mark.django_db
def test_move_rejects_bad_targets(fake_store, users, session):
    """移动：目标已存在、移进自身、源不存在都要拒绝。"""
    alice, _ = users
    workspace.create_file(alice, session.pk, "f1.txt", b"1")
    workspace.create_file(alice, session.pk, "f2.txt", b"2")
    workspace.make_directory(alice, session.pk, "d1")

    with pytest.raises(ArtifactValidationError, match="目标路径已存在"):
        workspace.move_entry(alice, session.pk, "f1.txt", "f2.txt")
    with pytest.raises(ArtifactValidationError, match="自身内部"):
        workspace.move_entry(alice, session.pk, "d1", "d1/sub")
    with pytest.raises(ArtifactValidationError, match="源路径不存在"):
        workspace.move_entry(alice, session.pk, "ghost.txt", "else.txt")


@pytest.mark.django_db
def test_move_metadata_scan_limit_precedes_object_copy(fake_store, users, session, monkeypatch):
    alice, _ = users
    workspace.create_file(alice, session.pk, "proj/f.txt", b"payload")
    initial = dict(fake_store.objects)
    monkeypatch.setattr(workspace, "MAX_PACK_MEMBERS", 1)
    original = workspace.repo.list_session_files_under_prefix
    monkeypatch.setattr(workspace.repo, "list_session_files_under_prefix",
                        lambda *args, **kwargs: original(*args, **kwargs) * 5)
    with pytest.raises(ArtifactValidationError, match="目录内容过多"):
        workspace.move_entry(alice, session.pk, "proj", "archive")
    assert fake_store.objects == initial


@pytest.mark.django_db
def test_pack_rejects_source_and_listing_overflow_without_writes(fake_store, users, session, monkeypatch):
    alice, _ = users
    workspace.create_file(alice, session.pk, "proj/f.txt", b"payload")
    for i in range(5):
        workspace.make_directory(alice, session.pk, f"proj/dir{i}")
    initial = dict(fake_store.objects)
    monkeypatch.setattr(workspace, "MAX_PACK_SOURCES", 1)
    with pytest.raises(ArtifactValidationError, match="来源过多"):
        workspace.pack_entries(alice, session.pk, ["proj", "proj/f.txt"], "out.zip")
    monkeypatch.setattr(workspace, "MAX_PACK_MEMBERS", 1)
    with pytest.raises(ArtifactValidationError, match="无法完整打包"):
        workspace.pack_entries(alice, session.pk, ["proj"], "out.zip")
    assert fake_store.objects == initial


@pytest.mark.django_db
def test_pack_overlapping_sources_charge_member_once(fake_store, users, session, monkeypatch):
    alice, _ = users
    workspace.create_file(alice, session.pk, "proj/f.txt", b"payload")
    monkeypatch.setattr(workspace, "MAX_PACK_INPUT_BYTES", 7)
    result = workspace.pack_entries(alice, session.pk, ["proj", "proj/f.txt"], "out.zip")
    assert result["members"] == 1


@pytest.mark.django_db
def test_pack_zip(fake_store, users, session):
    """打包 zip：成员齐全、路径结构保留、容器落回工作区并带链接。"""
    alice, _ = users
    workspace.create_file(alice, session.pk, "src/main.py", b"print('hi')")
    workspace.create_file(alice, session.pk, "src/lib/util.py", b"X = 1\n")
    workspace.create_file(alice, session.pk, "README.md", b"# demo")

    payload = workspace.pack_entries(
        alice, session.pk, ["src", "README.md"], "dist/bundle.zip", archive_format="zip",
    )
    assert payload["members"] == 3
    assert payload["path"] == "dist/bundle.zip"
    assert payload["download_url"].startswith("https://s3.test/")

    prefix = session_workspace_prefix(int(alice.pk), int(session.pk))
    blob = fake_store.objects[f"{prefix}dist/bundle.zip"]
    with zipfile.ZipFile(io.BytesIO(blob)) as bundle:
        names = set(bundle.namelist())
        assert names == {"src/main.py", "src/lib/util.py", "README.md"}
        assert bundle.read("src/main.py") == b"print('hi')"

    row = AgentArtifact.objects.get(virtual_path="dist/bundle.zip", session=session)
    assert row.status == "ready"
    assert row.content_type == "application/zip"


@pytest.mark.django_db
def test_pack_tar_gz(fake_store, users, session):
    """打包 tar.gz：内容可解出。"""
    alice, _ = users
    workspace.create_file(alice, session.pk, "data/a.csv", b"1,2\n3,4\n")
    payload = workspace.pack_entries(
        alice, session.pk, ["data"], "archive.tgz", archive_format="tar.gz",
    )
    assert payload["content_type"] == "application/gzip"

    prefix = session_workspace_prefix(int(alice.pk), int(session.pk))
    blob = fake_store.objects[f"{prefix}archive.tgz"]
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as bundle:
        member = bundle.extractfile("data/a.csv")
        assert member.read() == b"1,2\n3,4\n"


@pytest.mark.django_db
def test_pack_overwrite_and_errors(fake_store, users, session):
    """打包：重复打包覆盖同一行；缺来源/坏格式/目录落点都拒绝。"""
    alice, _ = users
    workspace.create_file(alice, session.pk, "f.txt", b"v1")
    first = workspace.pack_entries(alice, session.pk, ["f.txt"], "out.zip")
    second = workspace.pack_entries(alice, session.pk, ["f.txt"], "out.zip")
    assert second["artifact_id"] == first["artifact_id"]
    assert AgentArtifact.objects.filter(virtual_path="out.zip", session=session).count() == 1

    with pytest.raises(ArtifactValidationError, match="来源不存在"):
        workspace.pack_entries(alice, session.pk, ["ghost.txt"], "out.zip")
    with pytest.raises(ArtifactValidationError, match="不支持的打包格式"):
        workspace.pack_entries(alice, session.pk, ["f.txt"], "out.rar", archive_format="rar")
    workspace.make_directory(alice, session.pk, "adir")
    with pytest.raises(ArtifactValidationError, match="同名目录"):
        workspace.pack_entries(alice, session.pk, ["f.txt"], "adir")


@pytest.mark.django_db
def test_share_link(fake_store, users, session):
    """分享：ready 文件拿到签名链接；目录提示先打包。"""
    alice, _ = users
    workspace.create_file(alice, session.pk, "deliver/report.md", b"# report")
    payload = workspace.share_file(alice, session.pk, "deliver/report.md")
    assert payload["url"].startswith("https://s3.test/")
    assert payload["expires_seconds"] > 0
    assert payload["path"] == "deliver/report.md"

    workspace.make_directory(alice, session.pk, "empty-dir")
    with pytest.raises(ArtifactValidationError, match="打包"):
        workspace.share_file(alice, session.pk, "empty-dir")


@pytest.mark.django_db
def test_session_isolation(fake_store, users, session):
    """用户 bob 不能读/写/删/打包/分享 alice 会话的工作区。"""
    alice, bob = users
    workspace.create_file(alice, session.pk, "secret/key.txt", b"top")

    for invoke in (
        lambda: workspace.create_file(bob, session.pk, "evil.txt", b"x"),
        lambda: workspace.replace_file(bob, session.pk, "secret/key.txt", b"x"),
        lambda: workspace.edit_file(bob, session.pk, "secret/key.txt", [{"old_text": "t", "new_text": "x"}]),
        lambda: workspace.list_directory(bob, session.pk, "/"),
        lambda: workspace.read_file(bob, session.pk, "secret/key.txt"),
        lambda: workspace.glob_files(bob, session.pk, "*.txt"),
        lambda: workspace.search_contents(bob, session.pk, "top"),
        lambda: workspace.delete_entry(bob, session.pk, "secret/key.txt"),
        lambda: workspace.move_entry(bob, session.pk, "secret/key.txt", "stolen.txt"),
        lambda: workspace.pack_entries(bob, session.pk, ["secret"], "stolen.zip"),
        lambda: workspace.share_file(bob, session.pk, "secret/key.txt"),
        lambda: workspace.make_directory(bob, session.pk, "evil"),
    ):
        with pytest.raises(ArtifactValidationError, match="会话不存在或不可用"):
            invoke()

    assert workspace.read_file(alice, session.pk, "secret/key.txt")["content"] == "top"


@pytest.mark.django_db
def test_closed_session_rejected(fake_store, users):
    """关闭的会话不能再操作工作区。"""
    from src.apps.agent.models import AgentSession

    alice, _ = users
    closed = AgentSession.objects.create(user=alice, title="已关", state="archived")
    with pytest.raises(ArtifactValidationError, match="会话不存在或不可用"):
        workspace.create_file(alice, closed.pk, "x.txt", b"x")


@pytest.mark.django_db
def test_purge_sweeps_session_prefix(fake_store, users, session):
    """会话最后一个产物过期后，目录占位对象随前缀清扫。"""
    from src.apps.agent.services.maintenance import purge_artifacts

    alice, _ = users
    workspace.create_file(alice, session.pk, "sweep/a.txt", b"data")
    workspace.make_directory(alice, session.pk, "sweep/empty")
    prefix = session_workspace_prefix(int(alice.pk), int(session.pk))
    assert any(key.startswith(prefix) for key in fake_store.objects)

    AgentArtifact.objects.update(expires_at="2020-01-01T00:00:00Z")
    result = purge_artifacts(now="2030-01-01T00:00:00Z")
    assert result["expired"] == 1
    assert not [key for key in fake_store.objects if key.startswith(prefix)]


@pytest.mark.django_db
def test_purge_keeps_prefix_when_artifacts_remain(fake_store, users, session):
    """会话还有别的有效产物时不清扫前缀。"""
    from src.apps.agent.services.maintenance import purge_artifacts

    alice, _ = users
    workspace.create_file(alice, session.pk, "keep/a.txt", b"old")
    workspace.create_file(alice, session.pk, "keep/b.txt", b"fresh")
    AgentArtifact.objects.filter(virtual_path="keep/a.txt").update(expires_at="2020-01-01T00:00:00Z")

    # 时刻取两条过期时间之间：a.txt 已过期、b.txt（24h TTL）未过期
    purge_artifacts(now="2020-06-01T00:00:00Z")
    prefix = session_workspace_prefix(int(alice.pk), int(session.pk))
    assert any(key.startswith(prefix) for key in fake_store.objects)


@pytest.mark.django_db
def test_tool_create_list_read_roundtrip(fake_store, users, session):
    """工具层读写回路：参数装配正确，结果带链接、路径与指纹。"""
    alice, _ = users
    result = workspace_tools._tool_create(
        {"path": "reports/summary.md", "content": "# 总结", "content_type": "text/markdown"},
        _ctx(alice, session.pk),
    )
    assert result["status"] == "ready"
    assert result["download_url"].startswith("https://s3.test/")
    assert result["action"] == "created"

    listed = workspace_tools._tool_list({"path": "reports"}, _ctx(alice, session.pk))
    assert listed["entries"][0]["path"] == "reports/summary.md"

    content = workspace_tools._tool_read({"path": "reports/summary.md"}, _ctx(alice, session.pk))
    assert content["content"] == "# 总结"
    assert content["sha256"] == result["sha256"]


@pytest.mark.django_db
def test_tool_edit_and_replace(fake_store, users, session):
    """工具层编辑与替换：edit 批量、replace 乐观锁。"""
    alice, _ = users
    created = workspace_tools._tool_create(
        {"path": "draft.md", "content": "# 草稿\n正文\n"}, _ctx(alice, session.pk),
    )

    edited = workspace_tools._tool_edit(
        {"path": "draft.md", "edits": [{"old_text": "# 草稿", "new_text": "# 定稿"}]},
        _ctx(alice, session.pk),
    )
    assert edited["action"] == "modified" and edited["replacements"] == 1

    replaced = workspace_tools._tool_replace(
        {
            "path": "draft.md",
            "content": "全新内容",
            "expected_sha256": edited["sha256"],
        },
        _ctx(alice, session.pk),
    )
    assert replaced["action"] == "replaced"

    # 指纹过期（create 时的旧值）→ 拒绝
    with pytest.raises(ArtifactValidationError, match="指纹不匹配"):
        workspace_tools._tool_replace(
            {"path": "draft.md", "content": "x", "expected_sha256": created["sha256"]},
            _ctx(alice, session.pk),
        )


@pytest.mark.django_db
def test_tool_search_and_glob(fake_store, users, session):
    """工具层搜索与 glob。"""
    alice, _ = users
    workspace_tools._tool_create({"path": "code/app.py", "content": "def run():\n    pass\n"}, _ctx(alice, session.pk))

    found = workspace_tools._tool_glob({"pattern": "*.py"}, _ctx(alice, session.pk))
    assert [item["path"] for item in found["files"]] == ["code/app.py"]

    hits = workspace_tools._tool_search({"pattern": "def run", "context_lines": 1}, _ctx(alice, session.pk))
    assert hits["matches"][0]["line_number"] == 1
    assert hits["matches"][0]["context_after"] == ["    pass"]


@pytest.mark.django_db
def test_tool_write_base64(fake_store, users, session):
    """按 base64 编码写入，非法 base64 拒绝。"""
    alice, _ = users
    import base64 as b64

    encoded = b64.b64encode(b"\x89PNG\r\n\x1a\n").decode()
    result = workspace_tools._tool_create(
        {"path": "img/logo.png", "content": encoded, "encoding": "base64"},
        _ctx(alice, session.pk),
    )
    assert result["size_bytes"] == 8
    assert result["content_type"] == "image/png"

    with pytest.raises(ValueError, match="base64"):
        workspace_tools._tool_create(
            {"path": "bad.bin", "content": "!!!not-base64!!!", "encoding": "base64"},
            _ctx(alice, session.pk),
        )


@pytest.mark.django_db
def test_tool_rejects_over_limit_arrays(fake_store, users, session):
    """工具层：数组超限显式拒绝（不再静默截断），显式 0 值不被 or 默认值吞掉。"""
    alice, _ = users
    with pytest.raises(ValueError, match="超过上限"):
        workspace_tools._tool_edit(
            {"path": "a.txt", "edits": [{"old_text": "a", "new_text": "b"}] * 21},
            _ctx(alice, session.pk),
        )
    with pytest.raises(ValueError, match="超过上限"):
        workspace_tools._tool_delete(
            {"paths": ["a.txt"] * 11}, _ctx(alice, session.pk),
        )
    with pytest.raises(ValueError, match="超过上限"):
        workspace_tools._tool_pack(
            {"sources": ["a.txt"] * 51, "archive_path": "a.zip"}, _ctx(alice, session.pk),
        )
    with pytest.raises(ValueError, match="max_matches"):
        workspace_tools._tool_search({"pattern": "x", "max_matches": 0}, _ctx(alice, session.pk))
    with pytest.raises(ValueError, match="context_lines"):
        workspace_tools._tool_search({"pattern": "x", "context_lines": 9}, _ctx(alice, session.pk))


@pytest.mark.django_db
def test_tool_arg_validation(fake_store, users, session):
    """未知参数、缺参数、非法枚举都在工具层拒绝。"""
    alice, _ = users
    with pytest.raises(ValueError, match="未知参数"):
        workspace_tools._tool_create({"path": "a.txt", "content": "x", "evil": 1}, _ctx(alice, session.pk))
    with pytest.raises(ValueError, match="encoding"):
        workspace_tools._tool_create({"path": "a.txt", "content": "x", "encoding": "hex"}, _ctx(alice, session.pk))
    with pytest.raises(ValueError, match="content"):
        workspace_tools._tool_create({"path": "a.txt"}, _ctx(alice, session.pk))
    with pytest.raises(ValueError, match="edits"):
        workspace_tools._tool_edit({"path": "a.txt", "edits": []}, _ctx(alice, session.pk))
    with pytest.raises(ValueError, match="paths"):
        workspace_tools._tool_delete({"paths": []}, _ctx(alice, session.pk))
    with pytest.raises(ValueError, match="sources"):
        workspace_tools._tool_pack({"sources": [], "archive_path": "a.zip"}, _ctx(alice, session.pk))
    with pytest.raises(ValueError, match="archive_path"):
        workspace_tools._tool_pack({"sources": ["a.txt"]}, _ctx(alice, session.pk))
    with pytest.raises(ValueError, match="source"):
        workspace_tools._tool_move({"target": "b"}, _ctx(alice, session.pk))
    with pytest.raises(ValueError, match="max_bytes"):
        workspace_tools._tool_read({"path": "a.txt", "max_bytes": 0}, _ctx(alice, session.pk))
    with pytest.raises(ValueError, match="pattern"):
        workspace_tools._tool_search({"pattern": ""}, _ctx(alice, session.pk))
    with pytest.raises(ValueError, match="pattern"):
        workspace_tools._tool_glob({"pattern": ""}, _ctx(alice, session.pk))
    with pytest.raises(ValueError, match="会话"):
        workspace_tools._tool_create({"path": "a.txt", "content": "x"}, _ctx(alice, None))


@pytest.mark.django_db
def test_tool_delete_partial_failures(fake_store, users, session):
    """批量删除：单路径失败不影响其余路径，错误进结果。"""
    alice, _ = users
    workspace.create_file(alice, session.pk, "ok.txt", b"1")
    workspace.make_directory(alice, session.pk, "full")
    workspace.create_file(alice, session.pk, "full/inner.txt", b"2")

    result = workspace_tools._tool_delete(
        {"paths": ["ok.txt", "full", "ghost.txt"]}, _ctx(alice, session.pk),
    )
    assert result["deleted_files"] == 1
    by_path = {item["path"]: item for item in result["results"]}
    assert by_path["ok.txt"]["type"] == "file"
    assert "error" in by_path["full"]  # 非空目录未带 recursive
    assert "error" in by_path["ghost.txt"]

    assert AgentArtifact.objects.get(virtual_path="ok.txt", session=session).status == "deleted"
    assert AgentArtifact.objects.get(virtual_path="full/inner.txt", session=session).status == "ready"


@pytest.mark.django_db
def test_tool_pack_and_share(fake_store, users, session):
    """打包与分享工具：链接可直接取件。"""
    alice, _ = users
    workspace_tools._tool_create({"path": "a.txt", "content": "A"}, _ctx(alice, session.pk))
    packed = workspace_tools._tool_pack(
        {"sources": ["a.txt"], "archive_path": "deliver/a.zip"}, _ctx(alice, session.pk),
    )
    assert packed["members"] == 1
    assert packed["download_url"].startswith("https://s3.test/")

    shared = workspace_tools._tool_share({"path": "deliver/a.zip"}, _ctx(alice, session.pk))
    assert shared["url"].startswith("https://s3.test/")
    assert shared["expires_seconds"] > 0
