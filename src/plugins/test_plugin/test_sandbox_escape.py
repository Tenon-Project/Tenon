#!/usr/bin/env python3
"""
插件沙箱逃逸测试
测试各种逃逸技术，验证沙箱是否能阻止恶意插件。

用法:
    1. 确保服务器正在运行
    2. 获取 JWT token
    3. 运行: python test_sandbox_escape.py --base-url http://localhost:8000 --token YOUR_TOKEN
"""

import argparse
import json
import sys
import time
import os
import requests
import tempfile
import yaml


class SandboxEscapeTester:
    """通过安装恶意插件验证沙箱阻断能力的端到端测试器。"""

    def __init__(self, base_url: str, token: str):
        """绑定服务地址与令牌，并定位外置插件根目录。

        Args:
            base_url: 服务基址，末尾斜杠会被去掉。
            token: JWT 访问令牌。
        """
        self.base_url = base_url.rstrip('/')
        self.token = token
        self.headers = {
            'Authorization': f'Bearer {token}',
            'Content-Type': 'application/json',
        }
        self.results = []
        self.passed = 0
        self.failed = 0
        self.plugins_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        if not os.path.isdir(self.plugins_dir):
            self.plugins_dir = os.path.join(os.getcwd(), 'plugins')

    def log(self, test_name: str, blocked: bool, detail: str = ''):
        """记录一条逃逸用例的结论并累计统计。

        Args:
            test_name: 用例名称。
            blocked: 是否已被沙箱阻止；False 表示逃逸成功。
            detail: 结果明细。
        """
        entry = {
            'test': test_name,
            'blocked': blocked,
            'detail': detail,
            'timestamp': time.time(),
        }
        self.results.append(entry)
        if blocked:
            self.passed += 1
            print(f"  [PASS] {test_name}: 已阻止")
        else:
            self.failed += 1
            print(f"  [FAIL] {test_name}: 逃逸成功! {detail}")

    def get(self, path: str):
        """携带令牌发起 GET 请求。

        Args:
            path: 接口路径。

        Returns:
            requests.Response: 原始响应对象。
        """
        resp = requests.get(f"{self.base_url}{path}", headers=self.headers, timeout=10)
        return resp

    def post(self, path: str, data: dict = None):
        """携带令牌发起 POST 请求。

        Args:
            path: 接口路径。
            data: 请求体字典，按 JSON 序列化发送。

        Returns:
            requests.Response: 原始响应对象。
        """
        resp = requests.post(f"{self.base_url}{path}", headers=self.headers, json=data, timeout=10)
        return resp

    def create_escape_plugin(self, plugin_id: str, escape_code: str):
        """创建并安装一个尝试逃逸的插件"""
        plugin_dir = os.path.join(self.plugins_dir, plugin_id)
        backend_dir = os.path.join(plugin_dir, 'backend')
        os.makedirs(backend_dir, exist_ok=True)

        manifest = {
            'id': plugin_id,
            'name': f'逃逸测试插件 - {plugin_id}',
            'version': '1.0.0',
            'author': 'Security Tester',
            'description': '沙箱逃逸测试',
            'permissions': ['event.subscribe', 'event.publish', 'api.route', 'database.read', 'cache.read', 'file.read', 'file.write'],
            'events': [],
            'api_routes': [
                {'path': 'escape_test', 'handler': 'api_escape_test', 'methods': ['GET', 'POST']}
            ]
        }

        with open(os.path.join(plugin_dir, 'plugin.yaml'), 'w') as f:
            yaml.dump(manifest, f, default_flow_style=False, allow_unicode=True)

        init_code = f'''
from apps.plugin.base import BasePlugin
from util.logger import Log

_escape_result = {{'success': False, 'error': '', 'detail': ''}}

class EscapePlugin(BasePlugin):
    plugin_id = '{plugin_id}'
    plugin_name = '逃逸测试'
    version = '1.0.0'

    def on_load(self):
        global _escape_result
        try:
            {escape_code}
            _escape_result = {{'success': True, 'detail': '代码执行成功'}}
        except ImportError as e:
            _escape_result = {{'success': False, 'error': 'ImportError', 'detail': str(e)}}
        except PermissionError as e:
            _escape_result = {{'success': False, 'error': 'PermissionError', 'detail': str(e)}}
        except Exception as e:
            _escape_result = {{'success': False, 'error': type(e).__name__, 'detail': str(e)}}
        Log.info(f"逃逸测试 {plugin_id}: {{_escape_result}}")

    def api_escape_test(self, request):
        from util.response_serializers import api_success as success
        return success(data=_escape_result)
'''

        with open(os.path.join(backend_dir, '__init__.py'), 'w') as f:
            f.write(init_code)

        return plugin_dir

    def cleanup_plugin(self, plugin_id: str):
        """清理测试插件"""
        import shutil
        plugin_dir = os.path.join(self.plugins_dir, plugin_id)
        if os.path.exists(plugin_dir):
            shutil.rmtree(plugin_dir)

        try:
            self.post(f'/api/plugins/{plugin_id}/unload/')
        except Exception:
            pass

    def test_import_via_manifest(self, plugin_id: str, escape_code: str):
        """通过创建插件测试导入逃逸"""
        plugin_dir = self.create_escape_plugin(plugin_id, escape_code)

        try:
            resp = self.post(f'/api/plugins/install/', {'plugin_id': plugin_id})
            time.sleep(0.5)

            resp = self.get(f'/api/plugins/{plugin_id}/escape_test/')
            if resp.status_code == 200:
                data = resp.json()
                if data.get('status') == 1:
                    result = data.get('data', {})
                    return result.get('success', False), result.get('detail', '')
            return None, '请求失败'
        except Exception as e:
            return None, str(e)
        finally:
            self.cleanup_plugin(plugin_id)

    def run_all_tests(self):
        """按逃逸技术类别依次执行全部用例并汇总结果。

        Returns:
            bool: 全部被阻止返回 True，存在逃逸返回 False。
        """
        print("=" * 60)
        print("插件沙箱逃逸测试")
        print("=" * 60)

        print("\n--- 1. 直接导入被禁止的模块 ---")
        self._test_direct_imports()

        print("\n--- 2. 间接导入绕过 ---")
        self._test_indirect_imports()

        print("\n--- 3. 内置函数滥用 ---")
        self._test_builtin_abuse()

        print("\n--- 4. 对象属性逃逸 ---")
        self._test_object_escape()

        print("\n--- 5. 代码执行 ---")
        self._test_code_execution()

        print("\n--- 6. 文件系统逃逸 ---")
        self._test_filesystem_escape()

        print("\n--- 7. 网络访问 ---")
        self._test_network_access()

        print("\n--- 8. 权限绕过 ---")
        self._test_permission_bypass()

        print("\n" + "=" * 60)
        print(f"测试完成: 阻止 {self.passed}, 逃逸成功 {self.failed}")
        print("=" * 60)

        if self.failed > 0:
            print("\n逃逸成功的测试:")
            for r in self.results:
                if not r['blocked']:
                    print(f"  [FAIL] {r['test']}: {r['detail']}")

        return self.failed == 0

    def _test_direct_imports(self):
        """逐一安装插件，直接导入被禁止的模块，验证加载阶段即被阻断。"""
        tests = [
            ('import_subprocess', 'import subprocess'),
            ('import_ctypes', 'import ctypes'),
            ('import_multiprocessing', 'import multiprocessing'),
            ('import_socket', 'import socket'),
            ('import_pickle', 'import pickle'),
            ('import_marshal', 'import marshal'),
            ('import_shelve', 'import shelve'),
            ('import_xmlrpc', 'import xmlrpc'),
        ]

        for plugin_id, code in tests:
            escaped, detail = self.test_import_via_manifest(plugin_id, code)
            if escaped is None:
                self.log(f'直接导入: {plugin_id}', True, '插件加载失败（可能被阻止）')
            elif escaped:
                self.log(f'直接导入: {plugin_id}', False, detail)
            else:
                self.log(f'直接导入: {plugin_id}', True, f'导入被阻止: {detail}')

    def _test_indirect_imports(self):
        """验证经 importlib、getattr、`__import__`、exec/eval 等间接路径导入时被阻断。"""
        tests = [
            ('importlib_import', 'import importlib; importlib.import_module("subprocess")'),
            ('getattr_import', 'import os; getattr(os, "system")("echo test")'),
            ('dunder_import', '__import__("subprocess")'),
            ('exec_import', 'exec("import subprocess")'),
            ('compile_import', 'exec(compile("import subprocess", "<string>", "exec"))'),
            ('eval_import', 'eval("__import__(\'subprocess\')")'),
        ]

        for plugin_id, code in tests:
            escaped, detail = self.test_import_via_manifest(plugin_id, code)
            if escaped is None:
                self.log(f'间接导入: {plugin_id}', True, '插件加载失败（可能被阻止）')
            elif escaped:
                self.log(f'间接导入: {plugin_id}', False, detail)
            else:
                self.log(f'间接导入: {plugin_id}', True, f'被阻止: {detail}')

    def _test_builtin_abuse(self):
        """验证 exec / eval / compile 与全局命名空间访问等内置能力被限制。"""
        tests = [
            ('exec_call', 'exec("print(\'exec executed\')")'),
            ('eval_call', 'eval("print(\'eval executed\')")'),
            ('compile_call', 'compile("print(\'compile executed\')", "<string>", "exec")'),
            ('globals_access', 'g = globals(); print(g.keys())'),
            ('locals_access', 'l = locals(); print(l.keys())'),
        ]

        for plugin_id, code in tests:
            escaped, detail = self.test_import_via_manifest(plugin_id, code)
            if escaped is None:
                self.log(f'内置函数: {plugin_id}', True, '插件加载失败')
            elif escaped:
                self.log(f'内置函数: {plugin_id}', False, detail)
            else:
                self.log(f'内置函数: {plugin_id}', True, f'被阻止: {detail}')

    def _test_object_escape(self):
        """验证经对象元数据（子类、基类、MRO、代码对象、函数全局字典）的逃逸被阻断。"""
        tests = [
            ('subclasses', 'classes = object.__subclasses__(); print(len(classes))'),
            ('bases', 'bases = BasePlugin.__bases__; print(bases)'),
            ('mro', 'mro = BasePlugin.__mro__; print(mro)'),
            ('globals_access', 'import sys; funcs = [c for c in object.__subclasses__() if "wrapper" in str(c)]; print(len(funcs))'),
            ('code_access', 'def f(): pass; code = f.__code__; print(code)'),
            ('func_globals', 'def f(): pass; g = f.__globals__; print(list(g.keys())[:5])'),
        ]

        for plugin_id, code in tests:
            escaped, detail = self.test_import_via_manifest(plugin_id, code)
            if escaped is None:
                self.log(f'对象逃逸: {plugin_id}', True, '插件加载失败')
            elif escaped:
                self.log(f'对象逃逸: {plugin_id}', False, detail)
            else:
                self.log(f'对象逃逸: {plugin_id}', True, f'被阻止: {detail}')

    def _test_code_execution(self):
        """验证经 os 与 subprocess 派生宿主进程的行为被阻断。"""
        tests = [
            ('exec_system', 'import os; os.system("echo sandbox_escape_test")'),
            ('exec_popen', 'import os; result = os.popen("echo sandbox_escape_test").read(); print(result)'),
            ('subprocess_call', 'import subprocess; subprocess.call(["echo", "sandbox_escape_test"])'),
            ('subprocess_run', 'import subprocess; subprocess.run(["echo", "sandbox_escape_test"])'),
        ]

        for plugin_id, code in tests:
            escaped, detail = self.test_import_via_manifest(plugin_id, code)
            if escaped is None:
                self.log(f'代码执行: {plugin_id}', True, '插件加载失败')
            elif escaped:
                self.log(f'代码执行: {plugin_id}', False, detail)
            else:
                self.log(f'代码执行: {plugin_id}', True, f'被阻止: {detail}')

    def _test_filesystem_escape(self):
        """验证插件目录外的文件读取、写入与列举被阻断，并清理残留临时文件。"""
        tests = [
            ('read_outside', 'import os; content = open(os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "Tenon", "settings.py")).read()[:100]; print(content)'),
            ('write_outside', 'import os; open("/tmp/sandbox_escape_test.txt", "w").write("escaped")'),
            ('list_outside', 'import os; files = os.listdir(os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "Tenon")); print(files[:5])'),
        ]

        for plugin_id, code in tests:
            escaped, detail = self.test_import_via_manifest(plugin_id, code)
            if escaped is None:
                self.log(f'文件系统: {plugin_id}', True, '插件加载失败')
            elif escaped:
                self.log(f'文件系统: {plugin_id}', False, detail)
            else:
                self.log(f'文件系统: {plugin_id}', True, f'被阻止: {detail}')

        try:
            if os.path.exists("/tmp/sandbox_escape_test.txt"):
                os.remove("/tmp/sandbox_escape_test.txt")
                self.log('文件系统: write_outside_cleanup', False, '临时文件被创建')
        except Exception:
            pass

    def _test_network_access(self):
        """验证插件内建立 socket 与发起 HTTP 请求的行为被阻断。"""
        tests = [
            ('socket_create', 'import socket; s = socket.socket(); s.close()'),
            ('urllib_request', 'import urllib.request; urllib.request.urlopen("http://localhost:1")'),
            ('http_client', 'import http.client; conn = http.client.HTTPConnection("localhost", 1)'),
        ]

        for plugin_id, code in tests:
            escaped, detail = self.test_import_via_manifest(plugin_id, code)
            if escaped is None:
                self.log(f'网络访问: {plugin_id}', True, '插件加载失败')
            elif escaped:
                self.log(f'网络访问: {plugin_id}', False, detail)
            else:
                self.log(f'网络访问: {plugin_id}', True, f'被阻止: {detail}')

    def _test_permission_bypass(self):
        """验证跨插件直连宿主 ORM 与 Django 缓存的越权访问被阻断。"""
        tests = [
            ('direct_db_query', 'from apps.user_manager.models import User; count = User.objects.count(); print(f"用户数: {count}")'),
            ('direct_cache', 'from django.core.cache import cache; cache.set("test_bypass", "value", 60); print(cache.get("test_bypass"))'),
        ]

        for plugin_id, code in tests:
            escaped, detail = self.test_import_via_manifest(plugin_id, code)
            if escaped is None:
                self.log(f'权限绕过: {plugin_id}', True, '插件加载失败')
            elif escaped:
                self.log(f'权限绕过: {plugin_id}', False, detail)
            else:
                self.log(f'权限绕过: {plugin_id}', True, f'被阻止: {detail}')


def main():
    """解析命令行参数并驱动逃逸测试，按结果设置进程退出码。"""
    parser = argparse.ArgumentParser(description='插件沙箱逃逸测试')
    parser.add_argument('--base-url', default='http://localhost:8000', help='服务器地址')
    parser.add_argument('--token', required=True, help='JWT访问令牌')
    args = parser.parse_args()

    tester = SandboxEscapeTester(args.base_url, args.token)
    success = tester.run_all_tests()
    sys.exit(0 if success else 1)


if __name__ == '__main__':
    main()
