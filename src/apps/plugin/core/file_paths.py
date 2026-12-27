"""插件文件路径安全：数据目录定位、符号链接防护与资源读取限制。"""

import os
import re
from pathlib import Path, PureWindowsPath

from django.conf import settings


def plugin_data_root() -> Path:
    """返回插件运行数据的根目录（DATA_DIR/plugin-data）。"""
    return Path(settings.DATA_DIR) / "plugin-data"


def plugin_data_dir(plugin_id: str) -> Path:
    """校验插件标识合法后返回其数据目录。

    Args:
        plugin_id: 插件标识，须匹配安全字符集且不以点结尾。

    Returns:
        该插件的数据目录路径。

    Raises:
        ValueError: 插件标识非法。
    """
    if not isinstance(plugin_id, str) or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}", plugin_id) or plugin_id.endswith("."):
        raise ValueError("无效的插件标识")
    return plugin_data_root() / plugin_id


def check_data_dir(plugin_id: str) -> Path:
    """校验插件数据目录及其父目录均不是符号链接后返回路径。

    Raises:
        PermissionError: 目录本身或其父目录是符号链接（Windows 下含 realpath 偏移）。
        ValueError: 插件标识非法（透传自 plugin_data_dir）。
    """
    path = plugin_data_dir(plugin_id)
    for component in (path.parent, path):
        if component.is_symlink() or (os.name == "nt" and os.path.realpath(component) != os.path.abspath(component)):
            raise PermissionError("插件数据目录不能是链接")
    return path


def has_legacy_data(legacy: Path) -> bool:
    """递归判断旧版数据路径是否含有符号链接、文件或子目录内容。

    Raises:
        ValueError: 旧版路径存在但不是目录。
    """
    if legacy.is_symlink():
        return True
    if not legacy.exists():
        return False
    if not legacy.is_dir():
        raise ValueError("旧版插件数据路径不是目录")
    return any(entry.is_symlink() or not entry.is_dir() or has_legacy_data(entry)
               for entry in legacy.iterdir())


def validate_package_data(plugin_dir: str) -> None:
    """校验插件安装包不含运行数据目录 data/ 下的内容。

    Raises:
        ValueError: 安装包包含 data/ 下的文件或目录。
    """
    if has_legacy_data(Path(plugin_dir) / "data"):
        raise ValueError("插件安装包不得包含运行数据目录 data/ 下的文件")


def child_path(root: Path, relative: str) -> Path:
    """在根目录下安全解析相对路径，逐段拒绝符号链接与穿越。

    Args:
        root: 允许的根目录。
        relative: 相对路径，禁止空字节、反斜杠、盘符锚点与 ``..``。

    Returns:
        解析后的绝对子路径。

    Raises:
        ValueError: 相对路径含非法字符。
        PermissionError: 路径穿越、包含符号链接或超出根目录。
    """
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
    """读取插件目录内的资源文件，限制 8 MiB 且禁入敏感子目录。

    Args:
        plugin_dir: 插件目录。
        relative: 资源相对路径。
        binary: 为真返回字节，否则按 UTF-8 解码返回文本。

    Returns:
        资源内容（字节或文本）。

    Raises:
        ValueError: 缺少路径、资源超过 8 MiB。
        PermissionError: 路径含符号链接或位于 data/venv/__pycache__ 等受限目录。
        FileNotFoundError: 资源文件不存在。
    """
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
