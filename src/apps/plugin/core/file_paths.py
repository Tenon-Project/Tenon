import os
import re
from pathlib import Path, PureWindowsPath

from django.conf import settings


def plugin_data_root() -> Path:
    return Path(settings.DATA_DIR) / "plugin-data"


def plugin_data_dir(plugin_id: str) -> Path:
    if not isinstance(plugin_id, str) or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}", plugin_id) or plugin_id.endswith("."):
        raise ValueError("无效的插件标识")
    return plugin_data_root() / plugin_id


def check_data_dir(plugin_id: str) -> Path:
    path = plugin_data_dir(plugin_id)
    for component in (path.parent, path):
        if component.is_symlink() or (os.name == "nt" and os.path.realpath(component) != os.path.abspath(component)):
            raise PermissionError("插件数据目录不能是链接")
    return path


def has_legacy_data(legacy: Path) -> bool:
    if legacy.is_symlink():
        return True
    if not legacy.exists():
        return False
    if not legacy.is_dir():
        raise ValueError("旧版插件数据路径不是目录")
    return any(entry.is_symlink() or not entry.is_dir() or has_legacy_data(entry)
               for entry in legacy.iterdir())


def validate_package_data(plugin_dir: str) -> None:
    if has_legacy_data(Path(plugin_dir) / "data"):
        raise ValueError("插件安装包不得包含运行数据目录 data/ 下的文件")


def child_path(root: Path, relative: str) -> Path:
    if not isinstance(relative, str) or "\x00" in relative or "\\" in relative or ":" in relative:
        raise ValueError("无效的相对路径")
    if PureWindowsPath(relative).anchor or ".." in relative.split("/"):
        raise PermissionError("路径超出允许的目录")
    path = root
    for part in Path(relative).parts:
        path = path / part
        if path.is_symlink():
            raise PermissionError("文件路径不能包含符号链接")
    if os.name == "nt" and not path.resolve().is_relative_to(root.resolve()):
        raise PermissionError("路径超出允许的目录")
    return path


def read_resource(plugin_dir: str, relative: str, *, binary: bool):
    if not plugin_dir or not isinstance(relative, str) or not relative:
        raise ValueError("缺少插件资源路径")
    path = child_path(Path(plugin_dir), relative)
    parts = path.relative_to(plugin_dir).parts
    if not parts or any(p.startswith(".") or p.lower() in {"data", "venv", "__pycache__"} for p in parts):
        raise PermissionError("无权访问该插件资源")
    if not path.is_file():
        raise FileNotFoundError(relative)
    with path.open("rb") as stream:
        content = stream.read(8 * 1024 * 1024 + 1)
    if len(content) > 8 * 1024 * 1024:
        raise ValueError("插件资源超过 8 MiB")
    return content if binary else content.decode("utf-8")
