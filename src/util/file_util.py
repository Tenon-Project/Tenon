import os
from enum import Enum

import chardet

from src.util.logger import Log


class SizeType(Enum):
    """文件大小换算单位枚举（基于 1024 进制）。"""
    B = 1
    KB = 1024
    MB = 1024 ** 2
    GB = 1024 ** 3
    TB = 1024 ** 4


def is_dir(path: str) -> bool:
    """判断给定路径是否为目录。

    Args:
        path: 文件系统路径字符串。

    Returns:
        路径指向目录时返回 ``True``，否则返回 ``False``。
    """
    return os.path.isdir(path)


def is_file(path: str) -> bool:
    """判断给定路径是否为普通文件。

    Args:
        path: 文件系统路径字符串。

    Returns:
        路径指向文件时返回 ``True``，为空或非文件时返回 ``False``。
    """
    if not path:
        return False
    return os.path.isfile(path)


def file_to_size(file_path: str, size_type: SizeType = SizeType.B) -> int | float:
    """按指定单位获取文件大小。

    Args:
        file_path: 目标文件路径。
        size_type: 返回的大小单位枚举值。

    Returns:
        换算后的文件大小；路径不存在或为目录时返回 ``-1``。
    """
    if not os.path.exists(file_path):
        return -1
    if is_dir(file_path):
        return -1
    if is_file(file_path):
        return os.path.getsize(file_path) / size_type.value
    return -1


def read_text_file(file_path: str,
                   encoding: str = 'utf-8',
                   read_lines: int = 0,
                   is_asc: bool = True) -> list[str]:
    """按行读取文本文件内容，支持指定行数与正反序读取。

    Args:
        file_path: 目标文本文件路径。
        encoding: 文件字符编码名称。
        read_lines: 最大读取行数；为 ``0`` 表示读取全部行。
        is_asc: 为 True 时从头正序读取，否则从末尾倒序读取。

    Returns:
        读取到的行字符串列表；参数非法或读取失败时返回空列表。
    """
    if not isinstance(file_path, str) or not file_path.strip():
        Log.error('file_path无效')
        return []

    if not isinstance(read_lines, int) or read_lines < 0:
        Log.error('read_lines无效')
        return []

    if not os.path.exists(file_path):
        Log.error('文件不存在')
        return []

    try:
        with open(file_path, 'r', encoding=encoding) as file:
            lines = []
            if is_asc:
                if read_lines > 0:
                    for _ in range(read_lines):
                        line = file.readline()
                        if not line:
                            break
                        lines.append(line)
                else:
                    lines = file.readlines()
            else:
                if read_lines > 0:
                    for line in reversed(list(file)):
                        lines.insert(0, line)
                        if len(lines) == read_lines:
                            break
                else:
                    lines = list(reversed(list(file)))

        return lines

    except UnicodeDecodeError as e:
        Log.error('文件编码错误' + str(e))
        return []
    except IOError as e:
        Log.error('文件读取错误' + str(e))
        return []
    except Exception as e:
        Log.error('未知的错误' + str(e))
        return []


def file_encode(file_path: str) -> str:
    """通过 ``chardet`` 采样探测文件字符编码。

    Args:
        file_path: 目标文件路径。

    Returns:
        探测到的编码名称（默认回退 ``utf-8``）；非文件时返回 ``""``。
    """
    if not is_file(file_path):
        return ''
    with open(file_path, 'rb') as f:
        raw_data = f.read(10000)
        detected = chardet.detect(raw_data)
        encoding = detected['encoding'] or 'utf-8'
    return encoding


def getFileName(file_path):
    """提取路径中的文件名部分。

    Args:
        file_path: 文件路径字符串。

    Returns:
        文件名字符串；路径为空时返回 ``None``。
    """
    if not file_path: return None
    return os.path.basename(file_path)


# snake_case 别名
get_file_name = getFileName


def file_iterator(file_path: str, chunk_size: int = 8192):
    """按固定块大小流式读取文件内容。

    Args:
        file_path: 目标文件路径。
        chunk_size: 每次读取的字节数。

    Yields:
        二进制文件数据块。
    """
    if not file_path:
        return None
    if not is_file(file_path):
        return None
    with open(file_path, 'rb') as file:
        while True:
            chunk = file.read(chunk_size)
            if not chunk:
                break
            yield chunk

