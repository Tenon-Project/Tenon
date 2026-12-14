"""有界子进程执行（stack/nodeops 共用）。

统一行为：命令入运行日志、捕获输出、超时控制、失败时附输出尾部抛错。
验收框架不静默失败：任何非零退出都带上下文上抛，由调用方决定阶段失败。
"""
from __future__ import annotations

import subprocess
from typing import TYPE_CHECKING, Sequence

if TYPE_CHECKING:
    from src.acceptance.evidence import RunContext


class ShellError(RuntimeError):
    """子进程执行失败（附命令与输出尾部）。"""


def run_command(cmd: Sequence[str], ctx: 'RunContext | None' = None,
                timeout: float = 60.0, log_cmd: bool = True,
                check: bool = True) -> str:
    """执行命令并返回 stdout；``check=False`` 时非零退出不抛错。"""
    if ctx is not None and log_cmd:
        ctx.log(f'$ {" ".join(cmd)}')
    try:
        proc = subprocess.run(list(cmd), capture_output=True, text=True,
                              timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        raise ShellError(f'命令无法执行：{" ".join(cmd)}：{exc}') from exc
    if proc.returncode != 0 and check:
        tail = (proc.stderr or proc.stdout or '')[-2000:]
        raise ShellError(f'命令失败（exit={proc.returncode}）：{" ".join(cmd)}\n{tail}')
    return proc.stdout
