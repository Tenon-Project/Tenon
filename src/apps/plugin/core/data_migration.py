import errno
import os
import shutil
from contextlib import contextmanager
from itertools import chain
from pathlib import Path

from src.apps.plugin.core.file_paths import check_data_dir


@contextmanager
def _migration_lock(directory: Path):
    if directory.is_symlink():
        raise PermissionError("迁移目录不能是链接")
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    lock = directory / "lock"
    if lock.is_symlink():
        raise PermissionError("迁移锁不能是链接")
    with lock.open("a+b") as handle:
        if os.name == "nt":
            import msvcrt
            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_LOCK, 1)
        else:
            import fcntl
            fcntl.flock(handle, fcntl.LOCK_EX)
        yield


def _identity(source: Path, destination: Path) -> str:
    old, new = source.stat(), destination.stat()
    return f"{old.st_dev}:{old.st_ino}:{new.st_dev}:{new.st_ino}"


def _validate_tree(source: Path) -> bool:
    found = False
    for entry in source.iterdir():
        if entry.is_symlink():
            raise PermissionError("插件旧数据包含链接")
        if entry.is_dir():
            found |= _validate_tree(entry)
        elif entry.is_file() or entry.is_socket():
            found = True
        else:
            raise PermissionError("插件旧数据包含特殊文件")
    return found


def _remove_verified_copy(source: Path, target: Path) -> None:
    if target.is_symlink() or not target.is_dir():
        raise PermissionError("迁移目标目录已变更")
    for old in source.iterdir():
        new = target / old.name
        if old.is_symlink() or new.is_symlink():
            raise PermissionError("迁移过程中出现链接")
        if old.is_dir():
            _remove_verified_copy(old, new)
            continue
        if not old.is_file() or not new.is_file():
            raise PermissionError("迁移过程中出现未复制的文件")
        with old.open("rb") as before, new.open("rb") as after:
            while True:
                chunk = before.read(1024 * 1024)
                if chunk != after.read(1024 * 1024):
                    raise ValueError("迁移期间文件内容已改变，保留两份数据")
                if not chunk:
                    break
        old.unlink()
    source.rmdir()


def _copy_across_mounts(source: Path, target: Path, state: Path) -> None:
    staged = state / "pending"
    receipt = state / "receipt"
    if staged.is_symlink() or receipt.is_symlink():
        raise PermissionError("迁移工作文件不能是链接")
    if staged.exists():
        shutil.rmtree(staged)
    shutil.copytree(source, staged, symlinks=True)
    _validate_tree(staged)
    for original in chain((source,), source.rglob("*")):
        copied = staged / original.relative_to(source)
        if original.is_symlink() or copied.is_symlink():
            raise PermissionError("迁移过程中出现链接")
        if os.name != "nt":
            old, new = original.stat(), copied.stat()
            if (old.st_uid, old.st_gid) != (new.st_uid, new.st_gid):
                os.chown(copied, old.st_uid, old.st_gid)
    receipt.write_text(_identity(source, staged), encoding="ascii")
    if target.exists() or target.is_symlink():
        raise FileExistsError("插件数据目录已存在，拒绝覆盖")
    os.rename(staged, target)
    _remove_verified_copy(source, target)
    receipt.unlink()


def migrate_plugin_data(plugin_dir: str, plugin_id: str, *, dry_run: bool = False) -> bool:
    if not plugin_dir:
        return False
    root = Path(plugin_dir)
    source = root / "data"
    if not source.is_symlink() and not source.exists():
        return False
    if root.name != plugin_id or root.is_symlink() or source.is_symlink():
        raise ValueError(f"{plugin_id} 旧数据目录不合法")
    target = check_data_dir(plugin_id)
    state = target.parent / ".migration" / plugin_id
    if state.parent.is_symlink() or state.is_symlink():
        raise PermissionError("迁移目录不能是链接")
    receipt = state / "receipt"
    if dry_run:
        if target.exists() and not receipt.is_symlink() and receipt.is_file() and (
            receipt.read_text(encoding="ascii") == _identity(source, target)
        ):
            _validate_tree(source)
            return True
        if not _validate_tree(source):
            return False
        if target.exists():
            raise FileExistsError(f"{plugin_id} 新旧数据同时存在，拒绝覆盖")
        return True
    with _migration_lock(state):
        if source.is_symlink() or root.is_symlink():
            raise PermissionError("旧数据目录不能是链接")
        if not source.exists():
            return False
        target = check_data_dir(plugin_id)
        if target.exists() and not receipt.is_symlink() and receipt.is_file() and (
            receipt.read_text(encoding="ascii") == _identity(source, target)
        ):
            _validate_tree(source)
            _remove_verified_copy(source, target)
            receipt.unlink()
            return True
        if not _validate_tree(source):
            return False
        if target.exists():
            raise FileExistsError(f"{plugin_id} 新旧数据同时存在，拒绝覆盖")
        try:
            os.rename(source, target)
        except OSError as exc:
            if exc.errno != errno.EXDEV:
                raise
            _copy_across_mounts(source, target, state)
        return True
