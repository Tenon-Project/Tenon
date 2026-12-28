"""事件名三方契约：内建声明集 == HOOK_EVENT_MAP 映射名 == 桥接目标名。

历史背景（B-8）：发布方曾使用 ``file_download.success`` 而内建声明与说明书
使用 ``file.download_success``，三方失配使插件按说明书订阅也收不到事件。
本测试锁定"映射/桥接目标名必须属于内建冻结集"，任何改名必须同步三处。
"""

from __future__ import annotations

import ast
from pathlib import Path

from src.apps.core.events.plugin_bridge import _EVENT_MAP
from src.apps.plugin.base import HOOK_EVENT_MAP
from src.apps.plugin.core.event_bus import BUILTIN_PLUGIN_EVENTS

_REPO_ROOT = Path(__file__).resolve().parents[3]
_SRC_ROOT = _REPO_ROOT / "src"


def _builtin_names() -> set[str]:
    """返回内建插件事件冻结名的集合。"""
    return set(BUILTIN_PLUGIN_EVENTS)


def test_hook_event_map_targets_are_builtin_events():
    """HOOK_EVENT_MAP 的每个映射名必须属于冻结内建集。"""
    builtin = _builtin_names()
    stray = set(HOOK_EVENT_MAP.values()) - builtin
    assert not stray, f"HOOK_EVENT_MAP 映射到未声明内建事件: {sorted(stray)}"


def test_plugin_bridge_targets_are_builtin_events():
    """域事件→插件总线桥接目标名必须属于冻结内建集。"""
    builtin = _builtin_names()
    stray = set(_EVENT_MAP.values()) - builtin
    assert not stray, f"plugin_bridge 映射到未声明内建事件: {sorted(stray)}"


def test_file_download_publishers_use_canonical_names():
    """宿主发布方不得使用已废弃的 file_download.* 别名。"""
    source = (_SRC_ROOT / "apps/node_manager/workers/gateway_async_handlers.py").read_text(
        encoding="utf-8"
    )
    assert "file.download_success" in source, "缺规范名 file.download_success 发布"
    assert "file.download_failure" in source, "缺规范名 file.download_failure 发布"
    assert "'file_download.success'" not in source, "仍在使用历史别名 file_download.success"
    assert "'file_download.failure'" not in source, "仍在使用历史别名 file_download.failure"


def _event_type_attr_chain(node: ast.AST) -> str | None:
    """取 ``attr.attr...`` 属性链的完整名（``A.B.C`` 形态）；非属性节点返回 None。"""
    parts: list[str] = []
    cur = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if not isinstance(cur, ast.Name) or not parts:
        return None
    return f"{cur.id}." + ".".join(reversed(parts))


def _build_parent_map(tree: ast.AST) -> dict[ast.AST, ast.AST]:
    """AST 节点 → 直接父节点 的反查表（Module 为全局作用域根）。"""
    parent: dict[ast.AST, ast.AST] = {}
    for node in ast.walk(tree):
        for child in ast.iter_child_nodes(node):
            parent[child] = node
    return parent


def _scope_literal_dict_keys(
    node: ast.AST,
    parent_map: dict[ast.AST, ast.AST],
) -> dict[str, set[str]]:
    """沿 node 的**作用域链**（node→…→模块顶）收集
    ``变量 = {全字面量字符串键 dict}`` 赋值的键集合。

    从 node 所在最内层作用域逐层向外回溯（Python 闭包读的是任意外层范围）。
    每层取值 ``ast.walk(cur)``，内嵌函数/lambda 里的同名赋值允许并集——
    这只会放宽搜索域，不会把真实来源漏成"查无字面量来源"（该方向断言
    失败才是回归锁的目标）。
    """
    collected: dict[str, set[str]] = {}
    cur: ast.AST | None = node
    while cur is not None:
        if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.Module)):
            for assign in ast.walk(cur):
                if isinstance(assign, ast.Assign) and isinstance(assign.value, ast.Dict):
                    keys = [
                        k.value for k in assign.value.keys
                        if isinstance(k, ast.Constant) and isinstance(k.value, str)
                    ]
                    if len(keys) != len(assign.value.keys):
                        continue
                    for tgt in assign.targets:
                        if isinstance(tgt, ast.Name):
                            collected.setdefault(tgt.id, set()).update(keys)
        cur = parent_map.get(cur)
    return collected


def _domain_event_payload_keys(source: str, event_type: str) -> list[set[str]]:
    """AST 提取某文件内指定事件类型**每个** ``DomainEvent(...)`` 发布的载荷键集。

    比文本切片强的锁：payload 内联 dict 直接取键；payload 经变量传入时沿
    Python 作用域链（含闭包/lambda）向上回溯 ``变量 = {字面量 dict}`` 赋值
    取键；既非内联、也回溯不到字面量赋值来源时直接断言失败——回归锁不可
    穿透，改为运行时构造载荷会被显式拒绝。同一事件类型的多个发布点
    （如审批恢复/重试路径）逐一覆盖。

    Returns:
        该事件类型全部发布点的键集合列表。

    Raises:
        AssertionError: 找不到发布点；payload 键非字面量字符串；或 payload
        变量沿作用域链无字面量 dict 赋值来源。
    """
    tree = ast.parse(source)
    parent_map = _build_parent_map(tree)
    wanted = f"ClusterEventTypes.{event_type}"
    results: list[set[str]] = []
    for node in ast.walk(tree):
        if not (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "DomainEvent"
        ):
            continue
        event_kw = next((k for k in node.keywords if k.arg == "event_type"), None)
        if event_kw is None or _event_type_attr_chain(event_kw.value) != wanted:
            continue
        payload_kw = next((k for k in node.keywords if k.arg == "payload"), None)
        if payload_kw is None:
            continue
        pv = payload_kw.value
        if isinstance(pv, ast.Dict):
            non_const = [
                k for k in pv.keys
                if not (isinstance(k, ast.Constant) and isinstance(k.value, str))
            ]
            if non_const:
                raise AssertionError(f"{wanted} 载荷键非字面量字符串（行 {pv.lineno}），无法静态锁定")
            results.append({k.value for k in pv.keys})
        elif isinstance(pv, ast.Name):
            keys = _scope_literal_dict_keys(pv, parent_map).get(pv.id)
            if not keys:
                raise AssertionError(
                    f"{wanted} 的 payload 变量 {pv.id!r} 沿作用域链无字面量 dict 赋值来源"
                    f"（行 {pv.lineno}），无法静态锁定键集合"
                )
            results.append(keys)
        else:
            raise AssertionError(f"{wanted} 载荷非内联 dict/本地变量（行 {pv.lineno}），静态锁不适用")
    assert results, f"未找到 {wanted} 的 DomainEvent 发布点（断链或写法逃逸，请重新登记契约）"
    return results


def test_domain_event_payloads_carry_no_command_text():
    """命令域事件载荷不得携带命令原文（插件总线透传面禁带 shell/command）。

    command.submitted（CLUSTER_COMMAND_SUBMITTED）、command.executed
    （CLUSTER_COMMAND_START）与 group_task.executed（GROUP_TASK_EXECUTED）
    经 plugin_bridge 原样透传 payload 到插件总线。命令属配置态敏感内容：
    只允许 task_uuid / 指纹等关联字段（sha256 摘要，不可还原原文）。
    断言对全部同名发布点生效（含审批恢复/重试路径）；载荷所在作用域链上
    找不到字面量 dict 赋值 = 变形逃逸（如改为运行时构造），显式拒绝。
    """
    execute_service = (_SRC_ROOT / "apps/group/commandExecution/services/execute_service.py").read_text(encoding="utf-8")
    for event_type in ("CLUSTER_COMMAND_SUBMITTED", "CLUSTER_COMMAND_START"):
        union: set[str] = set()
        for keys in _domain_event_payload_keys(execute_service, event_type):
            union |= keys
        banned = union & {"shell", "command", "access_token", "password", "secret"}
        assert not banned, f"{event_type} 载荷含敏感键: {sorted(banned)}（可用 shell_fingerprint 替代）"
    for keys in _domain_event_payload_keys(execute_service, "CLUSTER_COMMAND_START"):
        assert "shell_fingerprint" in keys, (
            "CLUSTER_COMMAND_START 载荷应逐发布点改用 shell_fingerprint（不可仅靠并集存在）"
        )

    handlers = (_SRC_ROOT / "apps/workers/handlers.py").read_text(encoding="utf-8")
    executed_keys: set[str] = set().union(*_domain_event_payload_keys(handlers, "GROUP_TASK_EXECUTED"))
    assert "command" not in executed_keys, "GROUP_TASK_EXECUTED 载荷仍携带 command 原文"
    assert "command_fingerprint" in executed_keys, "GROUP_TASK_EXECUTED 载荷应可关联（command_fingerprint）"


def test_no_duplicate_event_names_in_hook_map():
    """HOOK_EVENT_MAP 不得映射同名的不同 hook（一对多歧义会让订阅无法归属）。"""
    values = list(HOOK_EVENT_MAP.values())
    assert len(values) == len(set(values)), "HOOK_EVENT_MAP 存在重名事件映射"


# 文档宿主要求"宿主必须发布"的事件 → 稳定发布点文件。
# 域事件经 plugin_bridge 自动桥接的（command.* / group_task.* / task.completed /
# group.* / file_distribution.created 等）不在此表——它们的发布方是域事件，
# 由 tests/domain/test_event_name_contract 与各自的单测保证。
# 此表锁定"文档承诺的插件总线路径不至于再次断联"（断链接口见 2026-11 扫描）。
_HOST_PUBLISHER_FILES = {
    "node.online": "apps/node_manager/workers/gateway_presence_handlers.py",
    "node.offline": "apps/node_manager/workers/gateway_presence_handlers.py",
    "node.alarm": "apps/node_manager/workers/gateway_presence_handlers.py",
    "node.alarm_resolved": "apps/node_manager/workers/gateway_presence_handlers.py",
    "node.info_updated": "apps/node_manager/workers/gateway_presence_handlers.py",
    "node.accelerator_inventory.updated": "apps/workers/handlers.py",
    "file.download_success": "apps/node_manager/workers/gateway_async_handlers.py",
    "file.download_failure": "apps/node_manager/workers/gateway_async_handlers.py",
    "task.started": "apps/group/commandExecution/services/dispatcher.py",
    "task.failed": "apps/group/commandExecution/services/dispatcher.py",
    "terminal.session_created": "apps/node_manager/workers/gateway_terminal_handlers.py",
    "terminal.session_closed": "apps/node_manager/workers/gateway_terminal_handlers.py",
    "user.login": "apps/auth/api/auth/user_auth_drf.py",
    "user.logout": "apps/auth/api/auth/user_auth_drf.py",
    "user.created": "apps/user_manager/api/user_manager.py",
    "user.updated": "apps/user_manager/api/user_manager.py",
    "user.disabled": "apps/user_manager/api/user_manager.py",
    "system.setting_changed": "apps/setting/api/settings.py",
    "system.plugin_loaded": "apps/plugin/core/loader.py",
    "system.plugin_unloaded": "apps/plugin/core/loader.py",
    "playbook.before_run": "apps/group/playbook/services/playbook_runner.py",
    "playbook.step_complete": "apps/group/playbook/services/playbook_runner.py",
    "playbook.complete": "apps/group/playbook/tasks.py",
    "drift.before_run": "apps/group/drift/services/drift_service.py",
    "drift.finding": "apps/group/drift/services/drift_service.py",
    "drift.complete": "apps/group/drift/services/drift_service.py",
    "federation.before_execute": "apps/group/commandExecution/services/federation_dispatcher.py",
    "federation.step_complete": "apps/group/commandExecution/services/federation_dispatcher.py",
    "file_distribution.before_deploy": "apps/group/file_send/services/file_send_service_v2.py",
    "file_distribution.complete": "apps/group/file_send/services/file_send_service_v2.py",
}


def test_host_events_have_registered_publishers():
    """文档承诺的宿主插件总线事件必须在声明文件内有真实发布点。

    仅检查字符串发布标记（非测试文件源码，无数据库访问）——防止再次出现
    "事件已冻结声明、文档已编写但宿主从不发布"的断链（见 2026-11 全量扫描
    报告）；弱断言（源码包含事件名字面量）是为了交给不止"只在 import 里出现
    名称"，但不硬绑发布语句格式，以免重构挪动写法造成假失败。
    """
    for event_name, rel_path in _HOST_PUBLISHER_FILES.items():
        source = (_SRC_ROOT / rel_path).read_text(encoding="utf-8")
        assert f'"{event_name}"' in source or f"'{event_name}'" in source, (
            f"事件 {event_name} 在 {rel_path} 内找不到发布点（断链回归）"
        )


def test_host_publisher_files_stay_inside_contract():
    """发布点表内的文件必须存在且属于各 app（防误指向/路径漂移）。"""
    for rel_path in _HOST_PUBLISHER_FILES.values():
        path = _SRC_ROOT / rel_path
        assert path.is_file(), f"发布点文件不存在: {rel_path}"
        assert rel_path.startswith("apps/"), f"发布点文件必须在 apps/ 内: {rel_path}"


# 有意不经过「插件总线发布方」而有真实送达链路的内置事件名。
# 必须在此登记原因——否则 test_all_builtin_events_have_a_publisher 会失败。
# identity.user_sessions_revoked 经 session-revocation outbox（worker 重试链 +
# publish_sync_strict）投递，不是宿主主流程直发（见 apps/auth 撤销链路）。
_PUBLISHER_EXEMPTIONS = {
    "identity.user_sessions_revoked": "经 session-revocation outbox 投递，非宿主动态直发",
    "node.usage_updated": "高频遥测已由 Go Gateway 直写 TDengine 与 Redis NodeUsageData，不再逐帧经 Panel 事件总线广播",
}


def test_all_builtin_events_have_a_publisher():
    """冻结契约内每个内置事件必须有真实发布路径，防止再次出现断链事件。

    发布路径判定（满足其一即可，与 HOOK_EVENT_MAP 兼容 Hook 语义无关）：
    1. plugin_bridge._EVENT_MAP 的桥接目标名（域事件经桥自动分发）；
    2. _HOST_PUBLISHER_FILES 声明的宿主直发文件；
    3. _PUBLISHER_EXEMPTIONS 登记的豁免项（必须写明替代链路）。
    三者并集不能覆盖某个冻结事件名 = 断链回归。
    """
    bridge_names = set(_EVENT_MAP.values())
    declared = set(_HOST_PUBLISHER_FILES) | set(_PUBLISHER_EXEMPTIONS)
    orphan = set(BUILTIN_PLUGIN_EVENTS) - bridge_names - declared
    assert not orphan, (
        "以下内置事件冻结已声明但无任何发布方（不再发送 Broker 会变成断链）: "
        f"{sorted(orphan)}；请在 _EVENT_MAP / _HOST_PUBLISHER_FILES / "
        f"_PUBLISHER_EXEMPTIONS 三处之一登记"
    )
