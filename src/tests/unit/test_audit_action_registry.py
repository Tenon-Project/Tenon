"""审计动作注册守门测试。

背景：2026-11 断链审计发现 6 个业务代码正在写入的 ``action_id`` 从未在
任何模块 manifest 的 ``audit_actions`` 中注册，全部落到 publisher 的
「未注册动作降级写入」路径（severity 被压成 warn、module_id 变
unregistered、sensitive 强置 True，审计筛选与统计口径失真）。

本测试以 AST 扫描 ``write_registered_audit(action_id=...)`` 的字面量调用点
（变量/动态拼接不参与，由调用方自行保证），断言其全部已在 manifest 注册。

只做 used → registered 单向断言：反向（注册但未调用）无法静态判定，
因为大量动作经封装函数（如 ``_write_container_audit``）、动态 action_id
（插件定义表、审批服务）写入，双向等价会大量误报。
"""

from __future__ import annotations

import ast
from pathlib import Path

REPOSITORY_ROOT = Path(__file__).resolve().parents[3]
SCAN_DIRECTORIES = ("src/apps", "src/util", "src/middleware", "Tenon/consumers")

# 例外白名单：允许以未注册方式写入的 action_id。
# 空集为当前口径——新增条目必须写明原因，不得静默放行。
UNREGISTERED_ALLOWLIST: frozenset[str] = frozenset()


def _literal_action_ids() -> dict[str, set[str]]:
    """AST 扫描字面量 action_id，返回 action_id → 调用点文件集合。"""

    found: dict[str, set[str]] = {}
    for directory in SCAN_DIRECTORIES:
        for path in (REPOSITORY_ROOT / directory).rglob("*.py"):
            try:
                tree = ast.parse(path.read_text(encoding="utf-8"))
            except (SyntaxError, UnicodeDecodeError):
                continue
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                func = node.func
                if isinstance(func, ast.Attribute):
                    name = func.attr
                elif isinstance(func, ast.Name):
                    name = func.id
                else:
                    continue
                if name != "write_registered_audit":
                    continue
                for keyword in node.keywords:
                    if keyword.arg != "action_id":
                        continue
                    value = keyword.value
                    if isinstance(value, ast.Constant) and isinstance(value.value, str):
                        found.setdefault(value.value, set()).add(str(path))
    return found


def _registered_action_ids() -> set[str]:
    """返回全部 manifest 声明的审计动作 id。"""

    from src.apps.core.modules.registry import default_module_registry

    return {
        action.id
        for manifest in default_module_registry.manifests
        for action in manifest.audit_actions
    }


def test_every_literal_audit_action_is_registered_in_a_manifest():
    """业务代码写入字面量 action_id 必须已在 manifest 注册。"""

    used = _literal_action_ids()
    assert used, "AST 扫描未命中任何 write_registered_audit 字面量调用，扫描口径失效"

    registered = _registered_action_ids()
    unregistered = {
        action_id: sorted(paths)
        for action_id, paths in used.items()
        if action_id not in registered and action_id not in UNREGISTERED_ALLOWLIST
    }

    assert not unregistered, (
        "以下 action_id 正在被写入但未在 manifest 的 audit_actions 注册"
        "（会落未注册降级路径）：" + repr(unregistered)
    )
