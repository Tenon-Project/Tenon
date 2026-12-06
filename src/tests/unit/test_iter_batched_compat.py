"""``itertools.batched`` 的 3.11 兼容分批实现回归测试。

生产镜像基线是 python:3.11（pyproject ``requires-python >=3.11``），而
``itertools.batched`` 直到 3.12 才引入。三个调用方（``src.util.s3Utils``、
``src.apps.tdengine.fallback``、``src.apps.tdengine.recovery``）此前直接
import 标准库版本，导致 Panel / worker 在 3.11 容器内 ImportError 无法
启动（E2E Docker 全栈验收实测暴露）。本套件锁定兼容实现的分批语义：
- 与标准库 ``batched`` 输出逐项一致（3.12+ 环境下对照验证）；
- 最后一批允许短于给定大小；
- 生成器输入不要求可迭代两次；
- 空输入不产出任何批次。
"""

import sys
from itertools import islice
from typing import Iterator

import pytest

from src.apps.tdengine.fallback import iter_batched
from src.util.s3Utils import _iter_batched


def _range_gen(n: int) -> Iterator[int]:
    """返回一个一次性生成器，模拟调用方的惰性输入形态。"""
    yield from range(n)


def test_iter_batched_matches_stdlib_on_312_plus() -> None:
    """3.12+ 环境下兼容实现必须与标准库 batched 完全一致。"""
    if sys.version_info < (3, 12):
        pytest.skip("标准库 itertools.batched 需要 3.12+")
    from itertools import batched

    for size in (1, 2, 3, 32, 50, 256):
        data = list(range(size * 2 + 5))
        assert list(iter_batched(data, size)) == list(batched(data, size))
        assert list(_iter_batched(data, size)) == list(batched(data, size))


def test_iter_batched_short_tail() -> None:
    """最后一批允许短于给定大小。"""
    batches = list(iter_batched(_range_gen(7), 3))
    assert [list(b) for b in batches] == [[0, 1, 2], [3, 4, 5], [6]]


def test_iter_batched_generator_input() -> None:
    """生成器输入只被消费一次，不依赖二次迭代。"""
    gen = _range_gen(10)
    batches = list(iter_batched(gen, 4))
    assert [list(b) for b in batches] == [[0, 1, 2, 3], [4, 5, 6, 7], [8, 9]]
    # 生成器被取尽
    assert list(gen) == []


def test_iter_batched_empty_input() -> None:
    """空输入不产出任何批次。"""
    assert list(iter_batched([], 32)) == []
    assert list(iter_batched(_range_gen(0), 32)) == []


def test_iter_batched_lazy_consumption() -> None:
    """批次按需产出：只取第一批时生成器剩余部分未被消费。"""
    gen = _range_gen(100)
    first = next(iter_batched(gen, 5))
    assert list(first) == [0, 1, 2, 3, 4]
    assert list(islice(gen, 3)) == [5, 6, 7]


def test_no_stdlib_batched_import_in_production_modules() -> None:
    """生产模块源码不得再直接 import itertools.batched（3.11 会 ImportError）。"""
    import importlib
    from pathlib import Path

    for module_name in ("src.util.s3Utils", "src.apps.tdengine.fallback", "src.apps.tdengine.recovery"):
        module = importlib.import_module(module_name)
        # 用 Path.read_text 而不是裸 open()：后者不关闭句柄，pytest 会报
        # ResourceWarning（unclosed file），污染测试输出。
        source = Path(module.__file__).read_text(encoding="utf-8")
        assert "from itertools import batched" not in source, module_name
