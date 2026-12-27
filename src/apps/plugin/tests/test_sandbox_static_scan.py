"""沙箱静态扫描兜底层（动态执行汇点感知）的守护测试。

兜底正则曾对整个文件原文做词边界匹配，把内嵌「要下发到节点容器执行的
脚本」里的 ``import socket`` 误判为沙箱违规，导致某 Docker Runner 插件
在启用时被拒绝加载（2026-11-21 生产事故）。修复后兜底只扫描真正进入
``exec`` / ``eval`` / ``compile`` 汇点的字符串常量；这里锁定两类行为：

- 反向：字面量、变量绑定、常量拼接（含全常量 f-string）进入汇点必须被抓到；
- 正向：仅作为数据外发的内嵌脚本、docstring 示例不得误报。
"""
from __future__ import annotations

import os
import shutil
import tempfile

import pytest

from src.apps.plugin.core.sandbox import (
    PluginSandbox,
    _collect_dynamic_execution_strings,
)


class TestDynamicExecutionStringCollection:
    """动态执行字符串收集函数 _collect_dynamic_execution_strings 的汇点收集行为。"""

    def test_exec_with_literal_is_collected(self):
        """动态执行汇点（exec/eval/compile）直接收到的字面量必须被收集。"""
        assert _collect_dynamic_execution_strings('exec("import socket")') == ["import socket"]
        assert _collect_dynamic_execution_strings('eval("from socket import socket")') == [
            "from socket import socket"
        ]
        assert _collect_dynamic_execution_strings('compile("import subprocess", "x", "exec")') == [
            "import subprocess"
        ]

    def test_exec_with_bound_variable_is_collected(self):
        """变量绑定后传入汇点必须被收集（含多目标赋值）。"""
        source = 'code = "import socket"\nexec(code)'
        assert _collect_dynamic_execution_strings(source) == ["import socket"]
        source = 'a = b = "import ftplib"\nexec(a)'
        assert _collect_dynamic_execution_strings(source) == ["import ftplib"]

    def test_exec_with_constant_concatenation_is_collected(self):
        """常量拼接规避（含全常量 f-string）必须被收集。"""
        source = 'eval("import " + "socket")'
        assert _collect_dynamic_execution_strings(source) == ["import socket"]
        source = 'parts = "from s" + "ocket import socket"\nexec(parts)'
        assert _collect_dynamic_execution_strings(source) == ["from socket import socket"]
        # 同引号嵌套 f-string 依赖 PEP 701（Python 3.12+），生产镜像是 3.11，
        # 这里用交错引号写法保持在 3.11 可解析。
        source = 'exec(f"import {\'sock\' + \'et\'}")'
        assert _collect_dynamic_execution_strings(source) == ["import socket"]

    def test_exec_with_keyword_source_argument_is_collected(self):
        """以 source=... 关键字实参调用 compile 的形态必须被收集。

        内置汇点中只有 compile 接受 source= 关键字（exec/eval 拒绝关键字
        实参），因此只认 source；自定义 ``def compile(string)`` 不误判。
        """
        source = 'compile(source="import socket", filename="x", mode="exec")'
        assert _collect_dynamic_execution_strings(source) == ["import socket"]
        source = 'code = "import subprocess"\ncompile(source=code, filename="y", mode="exec")'
        assert _collect_dynamic_execution_strings(source) == ["import subprocess"]
        # 非 source 关键字不视为汇点首参，避免同名自定义函数误报。
        source = 'compile(string="import socket", filename="z")'
        assert _collect_dynamic_execution_strings(source) == []

    def test_fstring_with_conversion_is_not_folded(self):
        """带 !r 等格式转换的 f-string 折叠结果与实际值不同，不收集。"""
        source = 'exec(f"{\'import socket\'!r}")'
        assert _collect_dynamic_execution_strings(source) == []

    def test_exec_with_interpolated_fstring_is_skipped(self):
        """带变量插值的 f-string 无法静态定值，不收集（运行期由 import guard 拦截）。"""
        source = 'name = "socket"\nexec(f"import {name}")'
        assert _collect_dynamic_execution_strings(source) == []

    def test_non_exec_strings_are_not_collected(self):
        """内嵌外发脚本与 docstring 不经过汇点，不得收集。"""
        source = (
            '_SCRIPT = """\nimport socket\nwith socket.socket() as s:\n    pass\n"""\n'
            "send_to_node(_SCRIPT)\n"
        )
        assert _collect_dynamic_execution_strings(source) == []
        source = 'def f():\n    """用法示例: exec("import os")"""\n    return 1\n'
        assert _collect_dynamic_execution_strings(source) == []

    def test_invalid_source_returns_empty(self):
        """非法源码（语法错误 / 非字符串输入）返回空列表，不抛异常。"""
        assert _collect_dynamic_execution_strings("def broken(:\n") == []
        assert _collect_dynamic_execution_strings("") == []


class TestValidatePluginCodeBackstop:
    """兜底层 validate_plugin_code 的集成行为。"""

    def _make_plugin(self, backend_content: str) -> str:
        """创建临时插件目录并写入待扫描的 backend/svc.py，返回插件目录路径。"""
        plugin_dir = tempfile.mkdtemp()
        backend_dir = os.path.join(plugin_dir, "backend")
        os.makedirs(backend_dir)
        with open(os.path.join(backend_dir, "svc.py"), "w", encoding="utf-8") as fh:
            fh.write(backend_content)
        return plugin_dir

    def _scan(self, backend_content: str) -> list[str]:
        """对写入的后端代码执行沙箱静态扫描并返回告警列表，扫描后清理临时目录。"""
        plugin_dir = self._make_plugin(backend_content)
        try:
            return PluginSandbox().validate_plugin_code(plugin_dir, permissions=[])
        finally:
            shutil.rmtree(plugin_dir, ignore_errors=True)

    def test_embedded_container_script_passes(self):
        """内嵌下发给节点容器的脚本（含 import socket）不得阻断插件加载。"""
        content = (
            "import json\n"
            "\n"
            '_LISTENER = """\n'
            "import socket\n"
            "with socket.socket() as server:\n"
            "    server.bind(('0.0.0.0', 29831))\n"
            "    server.listen()\n"
            '"""\n'
            "\n"
            "def dispatch():\n"
            "    return json.dumps(_LISTENER)\n"
        )
        warnings = self._scan(content)
        assert warnings == []

    def test_exec_blocked_module_is_flagged(self):
        """在 exec 内执行被禁模块导入必须被抓到（兜底层的核心职责）。"""
        warnings = self._scan('def run():\n    exec("import socket")\n')
        assert any("socket" in w for w in warnings), warnings

    def test_module_name_substring_collision_keeps_both_warnings(self):
        """模块名互为子串时两条告警都要保留（socket 与 socketserver）。

        去重曾用子串匹配，同文件 ``import socketserver`` 会让
        ``exec("import socket")`` 的兜底告警被误抑制。
        """
        content = 'import socketserver\n\nexec("import socket")\n'
        warnings = self._scan(content)
        assert any("socketserver" in w for w in warnings), warnings
        assert any("发现被禁止的模块导入: socket" in w for w in warnings), warnings

    def test_same_module_warning_is_not_duplicated(self):
        """同文件同模块的 AST 告警与兜底告警只保留一条。"""
        content = 'import socket\n\nexec("import socket")\n'
        warnings = self._scan(content)
        socket_warnings = [w for w in warnings if "socket" in w]
        assert len(socket_warnings) == 1, warnings

    def test_real_import_still_flagged_by_ast_layer(self):
        """模块级真实导入仍由权威 AST 层抓到（回归保护）。"""
        warnings = self._scan("import socket\n\n\ndef run():\n    return socket\n")
        assert any("socket" in w for w in warnings), warnings

    @pytest.mark.parametrize("module", ["subprocess", "ctypes", "socket"])
    def test_ast_layer_blocks_typical_modules(self, module: str):
        """权威 AST 层对典型被禁模块保持拦截。"""
        warnings = self._scan(f"import {module}\n")
        assert any(module in w for w in warnings), warnings
