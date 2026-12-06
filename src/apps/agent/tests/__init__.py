"""Agent 应用测试包。

为什么用 `apps/agent/tests/` 而不是 `tests.py`：pytest 默认只收集
`test_*.py`，`tests.py` 不会被任何配置发现——仓库里多个 app 的
`tests.py` 因此从未进入常规回归。Agent 的测试放在这里，确保
`python3 -m pytest apps/agent` 真的会跑到。
"""
from __future__ import annotations

__all__: list[str] = []