"""发布回归证据脚本的单元测试：门禁记录、源码归档与 LFS 载荷校验。"""

from pathlib import Path
import hashlib
import io
import stat
import subprocess
import zipfile

import pytest

from scripts.release_regression_evidence import archive_source, capture, record, verify, REQUIRED_GATES, _copy_git_entry, verify_workspace_extension_archive_entries


def _git(path, *args):
    """在指定路径执行 git 命令并返回标准输出。"""
    return subprocess.run(["git", "-C", str(path), *args], check=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout


def _repo(path, value):
    """初始化一个含单次提交的临时 git 仓库。"""
    path.mkdir()
    _git(path, "init", "-q")
    _git(path, "config", "user.email", "fixture@example.invalid")
    _git(path, "config", "user.name", "Regression Fixture")
    (path/"file.txt").write_text(value)
    _git(path, "add", "file.txt")
    _git(path, "commit", "-qm", "fixture")


def test_candidate_must_have_complete_reports_and_same_root_or_submodule(tmp_path):
    """候选须有完整门禁报告，且根与子模块版本一致方可通过。"""
    root, child = tmp_path/"root", tmp_path/"source-child"
    _repo(root, "root")
    _repo(child, "nested")
    _git(root, "-c", "protocol.file.allow=always", "submodule", "add", str(child), "nested")
    _git(root, "commit", "-qam", "pin child")
    evidence=tmp_path/"release-evidence.json"
    capture(root,evidence)
    with pytest.raises(ValueError, match="Missing"):
        verify(root,evidence)
    for gate in sorted(REQUIRED_GATES):
        record(root,evidence,gate)
    assert set(verify(root,evidence)["candidate"])=={".","nested"}

    # Different tracked content and even a clean different child revision
    # cannot inherit the previously successful results.
    (root/"file.txt").write_text("dirty")
    with pytest.raises(ValueError, match="Tracked source changes"):
        verify(root,evidence)
    _git(root,"restore","file.txt")
    _git(root/"nested","config","user.email","fixture@example.invalid")
    _git(root/"nested","config","user.name","Regression Fixture")
    (root/"nested"/"file.txt").write_text("changed")
    _git(root/"nested","commit","-qam","new child revision")
    with pytest.raises(ValueError):
        verify(root,evidence)
    _git(root/"nested","checkout","--detach","HEAD~1")
    assert verify(root,evidence)
    _git(root,"commit","--allow-empty","-qm","different root revision")
    with pytest.raises(ValueError,match="revision differs"):
        verify(root,evidence)
    with pytest.raises(ValueError,match="revision differs"):
        record(root,evidence,"browser")


def test_evidence_rejects_missing_file_unknown_gate_and_overwrite(tmp_path):
    """证据文件缺失、未知门禁与重复覆盖均被拒绝。"""
    root=tmp_path/"root"
    _repo(root,"root")
    evidence=tmp_path/"release-evidence.json"
    with pytest.raises(OSError):
        verify(root,evidence)
    capture(root,evidence)
    with pytest.raises(ValueError,match="Unknown"):
        record(root,evidence,"fake")
    with pytest.raises(ValueError,match="overwrite"):
        capture(root,evidence)


def test_archive_is_pinned_git_source_not_working_tree(tmp_path):
    """归档取自锁定的 git 源而非工作区，未跟踪文件不入包。"""
    root, child = tmp_path/"root", tmp_path/"source-child"
    _repo(root, "root")
    _repo(child, "nested")
    _git(root, "-c", "protocol.file.allow=always", "submodule", "add", str(child), "nested")
    _git(root, "commit", "-qam", "pin child")
    evidence, output = tmp_path/"release-evidence.json", tmp_path/"source-code.zip"
    capture(root, evidence)
    with pytest.raises(ValueError, match="Missing"):
        archive_source(root, evidence, output)
    for gate in sorted(REQUIRED_GATES):
        record(root, evidence, gate)
    (root/"untracked-token.txt").write_text("fixture secret")
    (root/"nested"/"untracked-report.json").write_text("fixture report")
    archive_source(root, evidence, output)
    with zipfile.ZipFile(output) as bundle:
        assert bundle.read("file.txt") == b"root"
        assert bundle.read("nested/file.txt") == b"nested"
        assert not any(part in name for name in bundle.namelist()
                       for part in ("untracked-token", "untracked-report", ".git/"))
    with pytest.raises(ValueError, match="overwrite"):
        archive_source(root, evidence, output)
    (root/"nested"/"file.txt").write_text("different source")
    with pytest.raises(ValueError, match="Tracked source changes"):
        archive_source(root, evidence, tmp_path/"dirty.zip")
    assert not (tmp_path/"dirty.zip").exists()


def test_archive_rejects_ignored_tracked_nested_build_and_fixture_files(tmp_path):
    """归档拒绝被 export-ignore 的构建产物与 fixture 输入。"""
    root = tmp_path / "root"
    _repo(root, "root")
    for filename in ("module/dist/built.js", "fixtures/data/vectors.json"):
        path = root / filename
        path.parent.mkdir(parents=True)
        path.write_text("tracked runtime asset")
    (root / ".gitattributes").write_text("module/dist export-ignore\nfixtures/data export-ignore\n")
    _git(root, "add", ".")
    _git(root, "commit", "-qm", "tracked build and fixture inputs")
    evidence, output = tmp_path / "release-evidence.json", tmp_path / "source-code.zip"
    capture(root, evidence)
    for gate in sorted(REQUIRED_GATES):
        record(root, evidence, gate)
    with pytest.raises(ValueError, match="missing.*fixtures/data/vectors.json.*module/dist/built.js"):
        archive_source(root, evidence, output)
    assert not output.exists()


def test_workspace_extension_compiled_assets_are_required_in_release_archive():
    """工作区扩展的编译产物必须存在于发布归档中。"""
    prefix = "src/plugins/training/training-workspace/"
    entries = {prefix + "plugin.yaml"} | {
        prefix + "extension/dist/" + name for name in
        ("extension.js", "trainingConsole.js", "trainingSse.js", "trainingSubmissionAttempt.js")
    }
    verify_workspace_extension_archive_entries(entries)
    for missing in entries - {prefix + "plugin.yaml"}:
        with pytest.raises(ValueError, match=missing.rsplit("/", 1)[-1]):
            verify_workspace_extension_archive_entries(entries - {missing})
    verify_workspace_extension_archive_entries({"file.txt"})


def test_lfs_payload_must_match_pinned_pointer(tmp_path):
    """LFS 载荷大小与摘要必须与锁定指针一致。"""
    payload = b"synthetic dependency fixture" * 80
    digest = hashlib.sha256(payload).hexdigest()
    pointer = f"version https://git-lfs.github.com/spec/v1\noid sha256:{digest}\nsize {len(payload)}\n".encode()
    source_path = tmp_path/"pointer.zip"
    info = zipfile.ZipInfo("runtime.bin")
    info.external_attr = (stat.S_IFREG | 0o644) << 16
    with zipfile.ZipFile(source_path, "w") as source:
        source.writestr(info, pointer)
    target = tmp_path/"runtime.bin"
    with zipfile.ZipFile(source_path) as source:
        entry = source.getinfo("runtime.bin")
        with pytest.raises(ValueError, match="missing or wrong size"):
            _copy_git_entry(source, entry, io.BytesIO(), tmp_path)
        target.write_bytes(b"X"*len(payload))
        with pytest.raises(ValueError, match="digest mismatch"):
            _copy_git_entry(source, entry, io.BytesIO(), tmp_path)
        target.write_bytes(payload)
        output = io.BytesIO()
        _copy_git_entry(source, entry, output, tmp_path)
        assert output.getvalue() == payload
