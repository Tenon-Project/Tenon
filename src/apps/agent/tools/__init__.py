"""Agent 工具集。

按域分包：每个域（`node` / `command` / `system` / `dev` …）只声明自己的
工具，`builtin.py` 负责把它们注册进冻结的全局注册表。

为什么按域分包而不是一个大文件：工具会随业务增长到几十上百个，
放在一个文件里既难查也难按权限域做代码评审。
"""
from __future__ import annotations

__all__: list[str] = []