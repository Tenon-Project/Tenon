"""存储模块自查：针对我最近反复引入的几类缺陷做机械检查。

每类检查对应一个真实发生过的回归：
  C1 对称调用点   — 31-02 修了直接回执、漏了对账分支
  C2 崩溃恢复对称  — 32-02 加了 .reclaiming 但没有失主接管
  C3 互斥双方配对  — 31-01 回收方看标记、写入方不看
  C4 状态容器位置  — 31-08 历史根跟着当前根父目录走
  C5 终态守卫      — 32-03 无条件 UPDATE 覆盖终态
  C6 预算传递      — 31-04 子步骤自带超时不继承 deadline
  C7 静默吞噬      — 失败被 except: pass 掩盖，调用方当成功
"""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NODE = ROOT / "node"
findings: list[tuple[str, str, str]] = []


def read(path: Path) -> str:
    """读取指定文本文件内容，读取失败时返回空字符串。

    Args:
        path: 目标文件路径。

    Returns:
        UTF-8 文件内容；发生 ``OSError`` 时返回 ``""``。
    """
    try:
        return path.read_text(encoding="utf-8")
    except OSError:
        return ""


def add(code: str, where: str, detail: str) -> None:
    """向全局自查发现列表追加一条问题记录。

    Args:
        code: 检查规则编号（如 ``C1``–``C7``）。
        where: 问题所在的文件与位置说明。
        detail: 问题具体描述。
    """
    findings.append((code, where, detail))


# ---------- C1 对称调用点 ----------
def check_symmetric_call_sites() -> None:
    """同名守卫函数在所有推理路径上是否都被调用。"""
    storage = read(ROOT / "src/apps/node_manager/services/storage.py")
    if not storage:
        add("C1", "storage.py", "文件缺失")
        return
    # 单调代际守卫必须出现在每个写 applied_root 的地方。
    writes = [m.start() for m in re.finditer(r"config\.applied_root\s*=", storage)]
    for pos in writes:
        window = storage[max(0, pos - 2200):pos]
        if "_is_stale_receipt" not in window and "applied_change_at" not in window:
            line = storage[:pos].count("\n") + 1
            add("C1", f"storage.py:{line}", "写 applied_root 前没有代际守卫")


# ---------- C2 崩溃恢复对称 ----------
def check_crash_recovery() -> None:
    """每个自己创建的标记/日志/锁文件，都要有失主或残留的恢复路径。"""
    targets = {
        NODE / "node_agent/services/system_storage/data_root.py": [
            ("RECLAIM_MARKER_NAME", ("_reclaim_claim_is_stale", "unlink")),
        ],
        NODE / "node_agent/services/system_storage/gate.py": [
            ("_owner_token_path", ("_is_token_stale",)),
        ],
        NODE / "node_agent/services/system_storage/switch_marker.py": [
            ("_MARKER_FILENAME", ("reclaim_stale_marker",)),
        ],
        NODE / "node_agent/plugins/runtime_port.py": [
            # .writing 与 .reclaiming 对称：崩溃残留必须能被接管，否则
            # 资源目录永久写不进、也回收不掉（子代理第 3 轮 MAJOR）。
            ("WRITING_MARKER_NAME", ("_writing_marker_is_stale", "claim_owner_is_dead")),
        ],
    }
    # 恢复路径可能实现在别的模块（如 reclaim_stale_marker 在 gate.py），
    # 因此在 storage 包内整体搜索，避免跨文件误报。
    package = NODE / "node_agent/services/system_storage"
    corpus = "\n".join(read(p) for p in package.glob("*.py"))
    # 恢复路径也可能实现在包外（如 .writing 的失主接管在 runtime_port 自身），
    # 语料必须把它一起纳入，否则会误报"缺少恢复路径"。
    corpus += "\n" + read(NODE / "node_agent/plugins/runtime_port.py")
    for path, checks in targets.items():
        text = read(path)
        for token, needed in checks:
            if token not in text:
                continue
            for required in needed:
                if required not in corpus:
                    add("C2", f"{path.name}:{token}", f"缺少恢复路径 {required}")


# ---------- C3 互斥双方配对 ----------
def check_mutex_both_sides() -> None:
    """排他标记必须双方都检查。"""
    data_root = read(NODE / "node_agent/services/system_storage/data_root.py")
    port = read(NODE / "node_agent/plugins/runtime_port.py")
    if "RECLAIM_MARKER_NAME" in data_root:
        # 回收方检查 .lease；写入方必须检查 .reclaiming
        if "LEASE_MARKER_NAME" not in data_root:
            add("C3", "data_root.py", "回收方不检查租约")
        if "RECLAIM_MARKER_NAME" not in port:
            add("C3", "runtime_port.py", "写入方不检查 .reclaiming（31-01 回归）")
    # **AST 驱动而不是名字白名单**：名字清单（write_\w+|remove|move|…）每加
    # 一个新落盘 API 就要同步一次，漏了就静默失明（ensure_directory 漏网、
    # cleanup_workload 漏网都是同一类错误）。改为解析 AST：凡是**调用过落盘
    # 动作**（mkdir/rmtree/unlink/os.replace/write_text/open(w)/shutil.move
    # 等）的方法都必须有准入 + 互斥。
    import ast

    try:
        tree = ast.parse(port)
    except SyntaxError as exc:
        add("C3", "runtime_port.py", f"AST 解析失败: {exc}")
        return

    #: 落盘动作调用名（属性或裸函数名）。命中任意一个即视为"该方法会修改
    #: 文件系统"。
    WRITE_CALLS = {
        "mkdir", "rmtree", "unlink", "rename", "replace", "move", "rmdir",
        "write_text", "write_bytes", "chmod", "chown", "touch",
        "open", "makedirs", "symlink", "link", "copytree", "copy2", "copy",
        # **委托型落盘**：方法本身不直接调 os API，而是把落盘委托给外部
        # 模块（download_files → workload_files.download_workload_files）。
        # AST 只看本文件调用名，这类方法必须按**方法名前缀**补进受检集合，
        # 否则去掉 guard 后 C3 依旧 0 项（Codex 第 37 轮 MAJOR-7 实测）。
    }
    #: 受检方法名正则：命中即视为落盘方法（与 WRITE_CALLS 是"或"关系）。
    WRITE_METHOD_RE = re.compile(
        r"^(write_\w+|put_\w+|download\w*|extract\w+|remove$|move$|cleanup_workload$|ensure_directory$)"
    )

    #: 逐方法豁免清单。**必须带理由**，且理由要能被代码复核——不是"它报了
    #: 所以豁免"，而是"该方法确实不需要 guard"。
    EXEMPT = {
        # 切根期间的宿主侧操作：整个切根被 gate.py 的排他切换锁覆盖
        # （StorageSwitchBusy 语义），且此刻旧根已被排空、新根只允许宿主
        # 写入；guard 的 .writing 协议针对的是"GC 与插件并发"，这里不适用。
        "reload_data_root": "切根排他锁覆盖，非 GC 并发路径",
        # 只读 open（O_RDONLY）：AST 分不清读写 flag，该方法只读。
        "read_text": "只读 open（O_RDONLY）",
    }

    def _called_write_actions(func_node: ast.AST) -> list[str]:
        """收集函数体内所有落盘动作调用名。

        Args:
            func_node: 待扫描的函数 AST 节点。

        Returns:
            命中的落盘调用名列表。
        """
        found: list[str] = []
        for node in ast.walk(func_node):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            name = ""
            if isinstance(func, ast.Attribute):
                name = func.attr
            elif isinstance(func, ast.Name):
                name = func.id
            if name in WRITE_CALLS:
                found.append(name)
        return found

    def _method_source(func_node: ast.FunctionDef | ast.AsyncFunctionDef) -> str:
        """提取函数源码文本，用于确认 guard 调用存在。

        Args:
            func_node: 目标函数 AST 节点。

        Returns:
            函数对应的源码片段；无法切片时返回空字符串。
        """
        try:
            lines = port.splitlines()
            start = func_node.lineno - 1
            end = func_node.end_lineno
            return "\n".join(lines[start:end])
        except (AttributeError, IndexError):  # pragma: no cover - 结构异常
            return ""

    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if node.name.startswith("_"):
            # 私有方法（_move_locked/_download_locked/_resource_write_guard…）
            # 由公有方法持锁后调用，自身不重复 guard。
            continue
        actions = _called_write_actions(node)
        by_name = bool(WRITE_METHOD_RE.match(node.name))
        if not actions and not by_name:
            continue
        if node.name in EXEMPT:
            continue
        source = _method_source(node)
        # 两种准入写法都要认：短路径 ``_write_allowed``（自己拿租约），
        # 长耗时路径 ``_write_notified``（调用方已持租约）。只认前者会把
        # 协程路径整段跳过——download 互斥缺失曾被漏掉两轮。
        if "_write_allowed" not in source and "_write_notified" not in source:
            add(
                "C3",
                f"runtime_port.py:{node.name}",
                f"落盘方法（{','.join(sorted(set(actions)))}）没有写准入",
            )
            continue
        # 两种合规互斥写法：直调 _refuse_if_being_reclaimed，或进入
        # _resource_write_guard（内部先检查、再持有 .writing 标记）。
        has_guard = (
            "_refuse_if_being_reclaimed" in source or "_resource_write_guard" in source
        )
        if not has_guard:
            add(
                "C3",
                f"runtime_port.py:{node.name}",
                "落盘方法未进入回收互斥保护",
            )
            continue
        # move / cleanup_workload 这类**多资源**API 必须两侧都受保护：只护
        # 一侧时另一侧仍会被回收删掉（verifier 实测：删掉源侧保护后本脚本
        # 曾 0 发现）。**按 AST 数实际调用**：文本计数会被注释/错误分支里的
        # 提及干扰（注入 retained 侧失效后 count 仍是 2，漏报）。
        if node.name in ("move", "cleanup_workload"):
            guard_calls = 0
            for sub in ast.walk(node):
                if not isinstance(sub, ast.Call):
                    continue
                func = sub.func
                if isinstance(func, ast.Attribute) and func.attr == "_resource_write_guard":
                    guard_calls += 1
                elif isinstance(func, ast.Name) and func.id == "_refuse_if_being_reclaimed":
                    guard_calls += 1
            if guard_calls < 2:
                add(
                    "C3",
                    f"runtime_port.py:{node.name}",
                    f"{node.name} 涉及多个资源但只保护了一侧",
                )


# ---------- C4 状态容器位置 ----------
def check_state_location() -> None:
    """必须跨"移动"存活的状态，不能放在被移动的位置里。"""
    s3 = read(ROOT / "src/apps/s3_storage/local_backend.py")
    block = s3.split("def _history_file(", 1)[-1][:400] if "def _history_file(" in s3 else ""
    if block and "local_root()" in block:
        add("C4", "local_backend.py:_history_file", "历史根路径依赖当前根（跨父目录会丢）")
    if block and "BASE_DIR" not in block:
        add("C4", "local_backend.py:_history_file", "历史根未固定到与根无关的位置")

    gate = read(NODE / "node_agent/services/system_storage/gate.py")
    # 锁与回执不能放在数据根下
    for name, text in (("gate.py", gate),):
        if "data_root" in text and "lock_path" in text:
            lock_block = text.split("def lock_path(", 1)[-1][:300]
            if "data_root" in lock_block:
                add("C4", f"{name}:lock_path", "锁路径依赖数据根")


# ---------- C5 终态守卫 ----------
def check_terminal_guard() -> None:
    """状态 UPDATE 必须限定前置状态，避免覆盖已到达的终态。

    判据刻意做得简单稳健：找出所有 ``.objects ... .update(`` 调用，回看它
    前面的 filter 子句；update 里写了 status 却没在 filter 里写
    ``status__in`` 的，就可能覆盖终态。

    早前版本用一条大正则匹配"filter(...).update(...)"，结果既漏掉单行
    ``filter(operation_id=...)`` 形式，又在缺守卫时因看不到 status 字样而
    恒失明（verifier 注入 32-03 原始回归后 0 发现）。改成"先找 update、
    再回看"后不再依赖书写形式。
    """
    for rel in ("src/apps/node_manager/services/storage.py",
                "src/apps/node_manager/services/storage_approval.py"):
        text = read(ROOT / rel)
        if not text:
            continue
        for match in re.finditer(r"\.update\(", text):
            # 找这条语句的起点：向前回看到最近的 "; " 或空行之前。
            head = text[max(0, match.start() - 700):match.start()]
            target = text[:match.start()]
            if "NodeStorageOperation" not in head and "NodeStorageDataRootChange" not in head:
                continue
            # update 的实参（到配对括号）。必须从 `update(` 的**左括号**开始
            # 计数：从右括号之后起算时，遇到第一个 ')' 深度就变 -1，永远
            # 回不到 0，args 恒为空——单实参的 `update(status=...)` 因此漏检
            # （Codex 第 34 轮 34-02 实测）。
            depth = 0
            args_end = match.end()
            open_at = match.end() - 1
            for index in range(open_at, min(len(text), open_at + 800)):
                if text[index] == "(":
                    depth += 1
                elif text[index] == ")":
                    depth -= 1
                    if depth == 0:
                        args_end = index
                        break
            args = text[open_at + 1:args_end]
            if "status" not in args:
                continue
            # 守卫只可能写在 **filter(...) 的括号内**。早前版本取
            # "head.rsplit(';')[-1]" 会把 update 自己的 status= 参数也算作
            # 守卫，导致注入回归后仍报 0（verifier 两轮实测一致）。
            filter_args = ""
            filter_at = head.rfind("filter(")
            if filter_at >= 0:
                depth = 0
                for index in range(filter_at + len("filter(") - 1, len(head)):
                    char = head[index]
                    if char == "(":
                        depth += 1
                    elif char == ")":
                        depth -= 1
                        if depth == 0:
                            filter_args = head[filter_at:index + 1]
                            break
            if (
                "status__in" in filter_args
                or "status=" in filter_args
                or "status__in" in args
            ):
                continue
            line = target.count("\n") + 1
            add("C5", f"{rel}:{line}", "状态 UPDATE 未限定前置状态（status__in）")


# ---------- C6 预算传递 ----------
def check_deadline_propagation() -> None:
    """所有等待循环必须接收并使用 deadline。"""
    candidates = [
        NODE / "node_agent/services/system_storage/gate.py",
        NODE / "node_agent/services/system_storage/actions.py",
    ]
    for path in candidates:
        text = read(path)
        for m in re.finditer(r"def (\w*(?:wait|acquire|lock|drain)\w*)\(([^)]*)\)", text):
            name, params = m.group(1), m.group(2)
            body = text[m.end():m.end() + 2600]
            if "while True" in body and "sleep(" in body:
                if "deadline" not in params and "deadline" not in body:
                    line = text[:m.start()].count("\n") + 1
                    add("C6", f"{path.name}:{line}", f"{name} 有等待循环但无 deadline")


# ---------- C7 静默吞噬 ----------
def check_silent_swallow() -> None:
    """关键路径的 except: pass 会掩盖失败。"""
    critical = {
        NODE / "node_agent/services/system_storage/data_root.py": ("migration", "journal", "claim"),
        NODE / "node_agent/services/system_storage/gate.py": ("token", "marker", "receipt"),
    }
    for path, keywords in critical.items():
        text = read(path)
        for m in re.finditer(r"except (?:OSError|Exception)[^\n]*:\s*\n(\s+)pass\s*\n", text):
            # 只报"吞掉状态判定"的情形：清理性 pass（关 fd、删临时文件）是
            # 正当的，不掩盖任何结论。判据：紧邻上下文没有 close/unlink/mkdir/
            # chmod/fsync 这类纯清理动作，却有 return/赋值/状态推进。
            after = text[m.end():m.end() + 260]
            before = text[max(0, m.start() - 160):m.start()]
            cleanup_only = any(
                token in after or token in before
                for token in ("os.close(", ".unlink(", "os.chmod(", "os.fsync(", "shutil.rmtree(")
            )
            if cleanup_only:
                continue
            if "return" in after or "=" in after.split("\n")[1:3].__str__():
                line = text[:m.start()].count("\n") + 1
                add("C7", f"{path.name}:{line}", "状态分支被静默 pass 吞掉")


for check in (
    check_symmetric_call_sites, check_crash_recovery, check_mutex_both_sides,
    check_state_location, check_terminal_guard, check_deadline_propagation,
    check_silent_swallow,
):
    try:
        check()
    except Exception as exc:  # noqa: BLE001 - 自查脚本本身不能中断
        add("XX", check.__name__, f"检查自身异常: {type(exc).__name__}: {exc}")

if not findings:
    print("SELF-CHECK: 未发现该类缺陷")
else:
    for code, where, detail in findings:
        print(f"{code}  {where}  {detail}")
print(f"\n总计 {len(findings)} 项")

# 有发现即非 0 退出，才能当门禁用（原先无论结果都 exit 0，挂进 CI 或
# pre-commit 等于永远通过，子代理复查指出过）。
raise SystemExit(1 if findings else 0)
