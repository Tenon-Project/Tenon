"""漂移比较器 — 对比基线值与实际值，判定是否发生漂移。"""
from __future__ import annotations

import re
from typing import Callable


def compare_strict(baseline: str, actual: str) -> bool:
    """严格比较：去除首尾空白后要求字符串完全相等。

    Args:
        baseline: 基线值
        actual: 实际值

    Returns:
        一致时返回 ``True``，否则返回 ``False``
    """
    return baseline.strip() == actual.strip()


def compare_normalize(baseline: str, actual: str) -> bool:
    """归一化比较：去除首尾空白、压缩连续空白并转小写后比较。

    适用于服务状态、命令输出等格式可能略有差异的场景。

    Args:
        baseline: 基线值
        actual: 实际值

    Returns:
        一致时返回 ``True``，否则返回 ``False``
    """
    def _normalize(s: str) -> str:
        """归一化文本空白与大小写。

        Args:
            s: 待归一化的原始字符串

        Returns:
            去除首尾空白、压缩连续空白并转小写后的字符串
        """
        return re.sub(r'\s+', ' ', s.strip().lower())
    return _normalize(baseline) == _normalize(actual)


def compare_version(baseline: str, actual: str) -> bool:
    """版本号比较：解析语义化版本号后比较。

    支持 ``x.y.z`` 格式，忽略前缀 ``v``/``V``。

    Args:
        baseline: 基线版本字符串
        actual: 实际版本字符串

    Returns:
        一致（无漂移）返回 ``True``，漂移返回 ``False``
    """
    def _parse_version(v: str) -> tuple[int, ...]:
        """提取语义化版本号的数字元组。

        Args:
            v: 原始版本字符串

        Returns:
            解析得到的数字版本号元组；未匹配时返回 ``(0,)``
        """
        v = v.strip().lower().lstrip('v')
        # 提取数字部分
        match = re.match(r'^(\d+)(?:\.(\d+))?(?:\.(\d+))?', v)
        if not match:
            return (0,)
        return tuple(int(x) for x in match.groups(default='0') if x is not None)

    return _parse_version(baseline) == _parse_version(actual)


# 比较器注册表
_COMPARATORS: dict[str, Callable[[str, str], bool]] = {
    "strict": compare_strict,
    "normalize": compare_normalize,
    "version": compare_version,
}


def is_drifted(baseline: str, actual: str, comparator: str = "strict") -> bool:
    """判定是否发生漂移。

    Args:
        baseline: 基线值
        actual: 实际值
        comparator: 比较器名称（``strict``/``normalize``/``version``）

    Returns:
        ``True`` 表示发生漂移，``False`` 表示一致

    Raises:
        ValueError: 传入了不支持的比较器名称
    """
    fn = _COMPARATORS.get(comparator)
    if fn is None:
        raise ValueError(f"未知比较器: {comparator}，支持: {list(_COMPARATORS.keys())}")
    # 比较器返回 True 表示一致，is_drifted 返回 True 表示漂移
    return not fn(baseline, actual)
