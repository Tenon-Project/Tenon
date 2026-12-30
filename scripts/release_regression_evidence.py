"""将发布门禁通过记录绑定到一份干净且递归固定提交的检出版本上。

仅发布工作流在门禁命令成功返回后立即记录通过状态。本文件不是签名安全证明，
也不会把跳过测试视作通过；部署演练仍需另行提供环境证据与镜像摘要。
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import re
import stat
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path

REQUIRED_GATES = frozenset({
    "migration-shipping", "sandbox", "guard", "backend-sqlite",
    "backend-postgres", "object-storage", "node", "gateway", "security-matrix",
    "frontend", "browser", "model-drift", "architecture",
})


def _git(root: Path, *args: str) -> bytes:
    """在指定仓库根目录执行 git 命令并返回原始标准输出字节。

    Args:
        root: Git 仓库根目录。
        *args: 传给 git 的子命令及参数。

    Returns:
        命令标准输出原始字节串。

    Raises:
        subprocess.CalledProcessError: 当 git 命令以非零状态退出时抛出。
    """
    return subprocess.run(["git", "-C", str(root), *args], check=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout


def snapshot(root: Path) -> dict[str, str]:
    """校验每个 Gitlink 与自身检出一致，并拒绝存在已跟踪改动的仓库。

    Args:
        root: 待采集快照的根仓库目录。

    Returns:
        相对路径到提交 SHA 的映射字典。

    Raises:
        ValueError: 子模块缺失、版本不匹配或存在已跟踪未提交改动时抛出。
    """
    result: dict[str, str] = {}

    def visit(directory: Path, relative: str) -> None:
        """递归检查仓库及所有子模块的干净状态与固定提交。

        Args:
            directory: 当前检查的仓库目录。
            relative: 当前仓库相对根仓库的路径标识。

        Raises:
            ValueError: 目录缺失、有已跟踪改动或子模块提交不一致时抛出。
        """
        if not directory.is_dir():
            raise ValueError(f"Missing submodule: {relative}")
        head = _git(directory, "rev-parse", "HEAD").decode("ascii").strip()
        if _git(directory, "status", "--porcelain=v1", "--untracked-files=no", "--ignore-submodules=untracked").strip():
            raise ValueError(f"Tracked source changes: {relative}")
        result[relative] = head
        for raw in _git(directory, "ls-files", "--stage", "-z").split(b"\0"):
            if not raw:
                continue
            metadata, path = raw.split(b"\t", 1)
            mode, expected, stage = metadata.decode("ascii").split()
            if mode != "160000":
                continue
            name = path.decode("utf-8")
            nested = directory / name
            nested_relative = name if relative == "." else f"{relative}/{name}"
            if stage != "0" or not nested.is_dir() or not (nested / ".git").exists():
                raise ValueError(f"Unresolved submodule: {nested_relative}")
            actual = _git(nested, "rev-parse", "HEAD").decode("ascii").strip()
            if actual != expected:
                raise ValueError(f"Submodule revision mismatch: {nested_relative}")
            visit(nested, nested_relative)

    visit(root.resolve(), ".")
    return result


def _load(path: Path) -> dict:
    """读取并校验发布证据 JSON 文件结构。

    Args:
        path: 证据 JSON 文件路径。

    Returns:
        通过结构校验的证据字典。

    Raises:
        ValueError: 文件内容不符合预期的字段与类型约束时抛出。
    """
    value = json.loads(path.read_text(encoding="utf-8"))
    if (type(value) is not dict or set(value) != {"candidate", "gates"}
            or type(value["candidate"]) is not dict or type(value["gates"]) is not list
            or any(type(gate) is not str for gate in value["gates"])
            or len(value["gates"]) != len(set(value["gates"]))):
        raise ValueError("Malformed release evidence")
    return value


def _save(path: Path, value: dict) -> None:
    """以临时文件原子替换方式写入发布证据 JSON。

    Args:
        path: 目标证据文件路径。
        value: 待序列化的证据字典。
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    temporary.replace(path)


def capture(root: Path, path: Path) -> None:
    """采集当前干净检出快照并写入新的证据文件。

    Args:
        root: 根仓库目录。
        path: 待创建的证据文件路径。

    Raises:
        ValueError: 目标证据文件已存在或检出校验失败时抛出。
    """
    if path.exists():
        raise ValueError("Refusing to overwrite existing release evidence")
    _save(path, {"candidate": snapshot(root), "gates": []})


def record(root: Path, path: Path, gate: str) -> None:
    """在当前快照与证据一致时记录一个已通过的发布门禁。

    Args:
        root: 根仓库目录。
        path: 证据 JSON 文件路径。
        gate: 发布门禁名称。

    Raises:
        ValueError: 门禁名未知或当前检出修订与证据不一致时抛出。
    """
    if gate not in REQUIRED_GATES:
        raise ValueError("Unknown release gate")
    value = _load(path)
    if snapshot(root) != value["candidate"]:
        raise ValueError("Release candidate revision differs from evidence")
    if gate not in value["gates"]:
        value["gates"].append(gate)
        _save(path, value)


def verify(root: Path, path: Path) -> dict:
    """校验当前检出快照与证据一致且必需门禁已全部通过。

    Args:
        root: 根仓库目录。
        path: 证据 JSON 文件路径。

    Returns:
        校验通过的证据字典。

    Raises:
        ValueError: 修订不一致或存在缺失/多余门禁时抛出。
    """
    value = _load(path)
    if snapshot(root) != value["candidate"]:
        raise ValueError("Release candidate revision differs from evidence")
    if set(value["gates"]) != REQUIRED_GATES:
        raise ValueError("Missing or unexpected release gates: " +
                         ", ".join(sorted(REQUIRED_GATES.symmetric_difference(value["gates"]))))
    return value




_LFS_POINTER = re.compile(rb"version https://git-lfs.github.com/spec/v1\noid sha256:([0-9a-f]{64})\nsize ([0-9]+)\n")


def _copy_git_entry(source: zipfile.ZipFile, info: zipfile.ZipInfo, writer, root: Path) -> None:
    """将 Git 归档条目写入目标压缩包，并校验已展开的 LFS 对象。

    小型常规 Git blob 可能是 LFS 指针文件；发布归档前必须对照指针校验本地
    实际对象的字节大小与 SHA-256 摘要。

    Args:
        source: ``git archive`` 产生的源 ZIP 对象。
        info: 当前正在复制的 ZIP 条目元数据。
        writer: 目标 ZIP 条目写入句柄。
        root: 根仓库目录，用于解析 LFS 实际文件路径。

    Raises:
        ValueError: LFS 指针格式非法、负载缺失、大小或摘要不匹配时抛出。
    """
    # 小型常规 Git blob 可能是 LFS 指针；发布归档前必须校验实际对象与不可变指针一致。
    if not info.is_dir() and stat.S_IFMT(info.external_attr >> 16) == stat.S_IFREG and info.file_size <= 1024:
        raw = source.read(info)
        match = _LFS_POINTER.fullmatch(raw)
        if not match:
            if raw.startswith(b"version https://git-lfs.github.com/spec/v1\n"):
                raise ValueError("Malformed or unsupported Git LFS pointer: " + info.filename)
            writer.write(raw)
            return
        expected_hash, expected_bytes = match[1].decode("ascii"), int(match[2])
        path = root / info.filename
        if path.is_symlink() or not path.is_file() or path.stat().st_size != expected_bytes:
            raise ValueError("Git LFS payload missing or wrong size: " + info.filename)
        digest = hashlib.sha256()
        count = 0
        with path.open("rb") as reader:
            for chunk in iter(lambda: reader.read(1024 * 1024), b""):
                digest.update(chunk)
                count += len(chunk)
                writer.write(chunk)
        if count != expected_bytes or digest.hexdigest() != expected_hash:
            raise ValueError("Git LFS payload digest mismatch: " + info.filename)
        return
    with source.open(info) as reader:
        shutil.copyfileobj(reader, writer, length=1024 * 1024)


def verify_pinned_source_archive_entries(root: Path, candidate: dict[str, str], file_names: set[str]) -> None:
    """逐仓校验归档恰好覆盖固定 Git 对象中的全部文件，不误删嵌套 data/dist。"""
    expected = set()
    for relative, revision in candidate.items():
        directory = root if relative == "." else root / relative
        prefix = "" if relative == "." else relative + "/"
        raw = subprocess.check_output(["git", "-C", str(directory), "ls-tree", "-r", "-z", revision])
        for entry in raw.split(b"\0"):
            if entry:
                metadata, name = entry.split(b"\t", 1)
                if metadata.split()[1] == b"blob":
                    expected.add(prefix + name.decode("utf-8"))
    actual = {name for name in file_names if not name.endswith("/")}
    if expected != actual:
        raise ValueError(
            "Pinned source archive has missing or unexpected files: "
            + ", ".join(sorted(expected - actual)) + "; unexpected: "
            + ", ".join(sorted(actual - expected))
        )


def verify_workspace_extension_archive_entries(
    file_names: set[str],
    *,
    root: Path | None = None,
) -> None:
    """拒绝缺少内置插件受控 extension/dist 编译运行产物的发布包。

    编译输出虽位于 dist/，但属于已跟踪的扩展构建输入，不能由通用清理规则忽略。
    本检查按插件目录结构通用发现已跟踪的 extension/dist/*.js，不硬编码具体插件名。
    """
    repo_root = (root or Path(__file__).resolve().parents[1]).resolve()
    plugin_prefixes = sorted(
        entry[: -len("plugin.yaml")]
        for entry in file_names
        if entry.startswith("src/plugins/") and entry.endswith("/plugin.yaml")
    )
    missing: set[str] = set()
    for prefix in plugin_prefixes:
        ext_dist_dir = repo_root / prefix / "extension" / "dist"
        if not ext_dist_dir.is_dir():
            continue
        for asset in sorted(ext_dist_dir.glob("*.js")):
            if asset.is_file():
                expected_entry = f"{prefix}extension/dist/{asset.name}"
                if expected_entry not in file_names:
                    missing.add(expected_entry)
    if missing:
        raise ValueError(
            "Workspace extension runtime assets missing from release archive: "
            + ", ".join(sorted(missing))
        )


def archive_source(root: Path, evidence: Path, output: Path) -> None:
    """仅从已校验的根仓库与递归 Gitlink 提交对象打包源码归档。

    测试可能产生被忽略或未跟踪产物，发布归档绝不能包含工作区状态、本地 Git
    元数据或凭据；所有字节均直接读取自已校验的不可变提交。

    Args:
        root: 根仓库目录。
        evidence: 证据 JSON 文件路径。
        output: 目标源码 ZIP 归档输出路径。

    Raises:
        ValueError: 目标归档已存在、出现重复条目或校验期间检出发生漂移时抛出。
    """
    root = root.resolve()
    candidate = verify(root, evidence)["candidate"]
    if output.exists():
        raise ValueError("Refusing to overwrite existing source archive")
    with tempfile.NamedTemporaryFile(dir=output.parent, prefix=".release-", delete=False) as temporary:
        temporary_path = Path(temporary.name)
    try:
        seen: set[str] = set()
        with zipfile.ZipFile(temporary_path, mode="w", allowZip64=True) as destination:
            for relative, revision in sorted(candidate.items(), key=lambda item: (item[0] != ".", item[0])):
                directory = root if relative == "." else root / relative
                prefix = "" if relative == "." else relative + "/"
                with tempfile.TemporaryFile() as raw:
                    subprocess.run(
                        ["git", "-C", str(directory), "archive", "--format=zip", "--prefix=" + prefix, revision],
                        check=True, stdout=raw, stderr=subprocess.PIPE,
                    )
                    raw.seek(0)
                    with zipfile.ZipFile(raw) as source:
                        for info in source.infolist():
                            if info.filename in seen:
                                if info.is_dir():
                                    continue
                                raise ValueError("Duplicate archive entry: " + info.filename)
                            seen.add(info.filename)
                            with destination.open(copy.copy(info), "w", force_zip64=True) as writer:
                                _copy_git_entry(source, info, writer, root)
        verify_pinned_source_archive_entries(root, candidate, seen)
        verify_workspace_extension_archive_entries(seen)
        # 捕获读取固定提交对象期间发生的检出漂移。
        verify(root, evidence)
        temporary_path.replace(output)
    finally:
        temporary_path.unlink(missing_ok=True)


def main() -> int:
    """解析命令行参数并执行发布证据采集、记录、校验或打包操作。

    Returns:
        操作成功返回 ``0``，校验失败或子进程异常返回 ``1``。
    """
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("capture", "record", "verify", "archive"))
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--gate")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    try:
        if args.action == "capture":
            capture(args.root, args.evidence)
        elif args.action == "record":
            record(args.root, args.evidence, args.gate)
        elif args.action == "archive":
            if args.output is None:
                raise ValueError("Archive output path required")
            archive_source(args.root, args.evidence, args.output)
        else:
            verify(args.root, args.evidence)
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"Release evidence blocked: {exc}")
        return 1
    print(f"Release evidence {args.action}: ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
