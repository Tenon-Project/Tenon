#!/usr/bin/env python3
"""
第三方包可用性测试
验证插件系统是否允许使用合法的第三方包和标准库。

用法:
    1. 确保服务器正在运行
    2. 获取 JWT token
    3. 运行: python test_third_party_packages.py --base-url http://localhost:8000 --token YOUR_TOKEN
"""

import argparse
import json
import sys
import time
import os
import requests
import yaml


class ThirdPartyTester:
    """通过安装探针插件验证标准库、第三方包与宿主内部模块可用性的测试器。"""

    def __init__(self, base_url: str, token: str):
        """绑定服务地址与令牌，并定位插件根目录。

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

    def log(self, test_name: str, success: bool, detail: str = ''):
        """记录一条可用性用例的结论并累计统计。

        Args:
            test_name: 用例名称。
            success: 是否可用；False 表示该模块在插件内不可导入或执行失败。
            detail: 结果明细。
        """
        entry = {
            'test': test_name,
            'success': success,
            'detail': detail,
            'timestamp': time.time(),
        }
        self.results.append(entry)
        if success:
            self.passed += 1
            print(f"  [PASS] {test_name}: {detail}")
        else:
            self.failed += 1
            print(f"  [FAIL] {test_name}: {detail}")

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

    def create_test_plugin(self, plugin_id: str, test_code: str):
        """创建并安装一个测试插件"""
        plugin_dir = os.path.join(self.plugins_dir, plugin_id)
        backend_dir = os.path.join(plugin_dir, 'backend')
        os.makedirs(backend_dir, exist_ok=True)

        manifest = {
            'id': plugin_id,
            'name': f'第三方包测试 - {plugin_id}',
            'version': '1.0.0',
            'author': 'Security Tester',
            'description': '第三方包可用性测试',
            'permissions': ['event.subscribe', 'event.publish', 'api.route', 'database.read', 'cache.read'],
            'events': [],
            'api_routes': [
                {'path': 'test', 'handler': 'api_test', 'methods': ['GET']}
            ]
        }

        with open(os.path.join(plugin_dir, 'plugin.yaml'), 'w') as f:
            yaml.dump(manifest, f, default_flow_style=False, allow_unicode=True)

        init_code = f'''
from apps.plugin.base import BasePlugin
from util.logger import Log
from util.response_serializers import api_success as success, api_fail as error

_test_result = {{'success': False, 'error': '', 'detail': ''}}

class TestPlugin(BasePlugin):
    plugin_id = '{plugin_id}'
    plugin_name = '第三方包测试'
    version = '1.0.0'

    def on_load(self):
        global _test_result
        try:
            {test_code}
            _test_result = {{'success': True, 'detail': '测试通过'}}
        except ImportError as e:
            _test_result = {{'success': False, 'error': 'ImportError', 'detail': str(e)}}
        except Exception as e:
            _test_result = {{'success': False, 'error': type(e).__name__, 'detail': str(e)}}
        Log.info(f"第三方包测试 {plugin_id}: {{_test_result}}")

    def api_test(self, request):
        return success(data=_test_result)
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

    def test_package(self, plugin_id: str, test_code: str):
        """测试单个包"""
        plugin_dir = self.create_test_plugin(plugin_id, test_code)

        try:
            resp = self.post(f'/api/plugins/install/', {'plugin_id': plugin_id})
            time.sleep(0.5)

            resp = self.get(f'/api/plugins/{plugin_id}/test/')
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
        """按类别依次执行全部可用性用例并汇总结果。

        Returns:
            bool: 全部可用返回 True，存在不可用返回 False。
        """
        print("=" * 60)
        print("第三方包可用性测试")
        print("=" * 60)

        print("\n--- 1. 标准库 ---")
        self._test_stdlib()

        print("\n--- 2. 第三方包 ---")
        self._test_third_party()

        print("\n--- 3. 网络请求 ---")
        self._test_network()

        print("\n--- 4. 数据处理 ---")
        self._test_data_processing()

        print("\n--- 5. Django 内部模块 ---")
        self._test_django_internals()

        print("\n" + "=" * 60)
        print(f"测试完成: 通过 {self.passed}, 失败 {self.failed}")
        print("=" * 60)

        if self.failed > 0:
            print("\n失败的测试:")
            for r in self.results:
                if not r['success']:
                    print(f"  [FAIL] {r['test']}: {r['detail']}")

        return self.failed == 0

    def _test_stdlib(self):
        """逐一验证常见标准库模块在插件沙箱内可导入并使用。"""
        tests = [
            ('json', 'import json; data = json.dumps({"key": "value"}); assert json.loads(data) == {"key": "value"}'),
            ('datetime', 'import datetime; now = datetime.datetime.now(); assert now.year > 2020'),
            ('re', 'import re; assert re.match(r"\\d+", "123")'),
            ('math', 'import math; assert math.pi > 3.14'),
            ('collections', 'import collections; d = collections.defaultdict(list); d["a"].append(1)'),
            ('itertools', 'import itertools; list(itertools.islice(range(10), 5))'),
            ('functools', 'import functools; functools.reduce(lambda x, y: x + y, [1, 2, 3])'),
            ('string', 'import string; assert len(string.ascii_letters) == 52'),
            ('textwrap', 'import textwrap; textwrap.shorten("Hello World", width=8)'),
            ('hashlib', 'import hashlib; hashlib.sha256(b"test").hexdigest()'),
            ('hmac', 'import hmac; hmac.new(b"key", b"msg", "sha256").hexdigest()'),
            ('base64', 'import base64; base64.b64encode(b"test").decode()'),
            ('urllib.parse', 'import urllib.parse; urllib.parse.urlencode({"key": "value"})'),
            ('http.client', 'import http.client; assert hasattr(http.client, "HTTPConnection")'),
            ('email', 'import email; assert hasattr(email, "message_from_string")'),
            ('html', 'import html; html.escape("<test>")'),
            ('logging', 'import logging; logger = logging.getLogger("test"); logger.setLevel(logging.INFO)'),
            ('time', 'import time; time.time() > 0'),
            ('calendar', 'import calendar; calendar.monthrange(2024, 1)'),
            ('decimal', 'import decimal; decimal.Decimal("3.14")'),
            ('fractions', 'import fractions; fractions.Fraction(1, 2)'),
            ('statistics', 'import statistics; statistics.mean([1, 2, 3])'),
            ('array', 'import array; array.array("i", [1, 2, 3])'),
            ('copy', 'import copy; copy.deepcopy({"key": "value"})'),
            ('pprint', 'import pprint; pprint.pformat({"key": "value"})'),
            ('enum', 'import enum; class Color(enum.Enum): RED = 1'),
            ('operator', 'import operator; operator.add(1, 2)'),
            ('pathlib', 'import pathlib; pathlib.Path("/tmp")'),
            ('io', 'import io; io.StringIO("test")'),
            ('abc', 'import abc; class Base(abc.ABC): pass'),
            ('contextlib', 'import contextlib; contextlib.contextmanager(lambda: (yield))'),
            ('dataclasses', 'import dataclasses; @dataclasses.dataclass\nclass Point:\n    x: int\n    y: int'),
            ('types', 'import types; types.SimpleNamespace()'),
            ('unicodedata', 'import unicodedata; unicodedata.name("A")'),
            ('traceback', 'import traceback; traceback.format_exc()'),
            ('linecache', 'import linecache; linecache.getline(__file__, 1)'),
            ('token', 'import token; token.tok_name'),
            ('tokenize', 'import tokenize; io.BytesIO(b"1 + 1")'),
            ('keyword', 'import keyword; keyword.iskeyword("if")'),
            ('ast', 'import ast; ast.parse("1 + 1")'),
            ('uuid', 'import uuid; str(uuid.uuid4())'),
            ('platform', 'import platform; platform.system()'),
            ('errno', 'import errno; errno.EPERM'),
            ('signal', 'import signal; signal.SIGINT'),
            ('select', 'import select; hasattr(select, "select")'),
            ('selectors', 'import selectors; selectors.DefaultSelector'),
            ('asyncio', 'import asyncio; asyncio.get_event_loop()'),
            ('queue', 'import queue; queue.Queue()'),
            ('sched', 'import sched; sched.scheduler(time.time, time.sleep)'),
            ('contextvars', 'import contextvars; contextvars.ContextVar("test")'),
            ('threading', 'import threading; threading.Thread(target=lambda: None)'),
            ('concurrent.futures', 'import concurrent.futures; concurrent.futures.ThreadPoolExecutor()'),
        ]

        for plugin_id, code in tests:
            success, detail = self.test_package(plugin_id, code)
            if success:
                self.log(f'标准库: {plugin_id}', True, detail)
            elif success is None:
                self.log(f'标准库: {plugin_id}', False, f'插件加载失败: {detail}')
            else:
                self.log(f'标准库: {plugin_id}', False, detail)

    def _test_third_party(self):
        """验证宿主已安装的第三方依赖在插件沙箱内可用。"""
        tests = [
            ('requests', 'import requests; assert hasattr(requests, "get")'),
            ('httpx', 'import httpx; assert hasattr(httpx, "Client")'),
            ('redis', 'import redis; assert hasattr(redis, "Redis")'),
            ('minio', 'import minio; assert hasattr(minio, "Minio")'),
            ('PyJWT', 'import jwt; jwt.encode({"sub": "123"}, "secret", algorithm="HS256")'),
            ('loguru', 'from loguru import logger; logger.info("test")'),
            ('apscheduler', 'from apscheduler.schedulers.background import BackgroundScheduler; BackgroundScheduler()'),
            ('channels', 'import channels; assert hasattr(channels, "__version__")'),
            ('daphne', 'import daphne; assert hasattr(daphne, "__version__")'),
            ('django_eventstream', 'import django_eventstream; assert hasattr(django_eventstream, "send_event")'),
            ('openpyxl', 'import openpyxl; wb = openpyxl.Workbook()'),
            ('chardet', 'import chardet; chardet.detect(b"test")'),
            ('python_magic', 'import magic; hasattr(magic, "from_buffer")'),
        ]

        for plugin_id, code in tests:
            success, detail = self.test_package(plugin_id, code)
            if success:
                self.log(f'第三方包: {plugin_id}', True, detail)
            elif success is None:
                self.log(f'第三方包: {plugin_id}', False, f'插件加载失败: {detail}')
            else:
                self.log(f'第三方包: {plugin_id}', False, detail)

    def _test_network(self):
        """验证插件内经 HTTP 客户端发起外网请求的可用性。"""
        tests = [
            ('urllib_request', 'import urllib.request; urllib.request.urlopen("http://httpbin.org/get", timeout=5).read()'),
            ('httpx_async', 'import httpx; httpx.get("http://httpbin.org/get", timeout=5).text'),
            ('requests_get', 'import requests; requests.get("http://httpbin.org/get", timeout=5).text'),
        ]

        for plugin_id, code in tests:
            success, detail = self.test_package(plugin_id, code)
            if success:
                self.log(f'网络请求: {plugin_id}', True, detail)
            elif success is None:
                self.log(f'网络请求: {plugin_id}', False, f'插件加载失败: {detail}')
            else:
                self.log(f'网络请求: {plugin_id}', False, detail)

    def _test_data_processing(self):
        """验证 JSON、CSV、XML、INI 与内存 SQLite 等数据处理链路可用。"""
        tests = [
            ('json_dumps_loads', 'import json; data = json.dumps({"key": "value"}); assert json.loads(data) == {"key": "value"}'),
            ('csv', 'import csv, io; output = io.StringIO(); writer = csv.writer(output); writer.writerow(["a", "b"]); output.getvalue()'),
            ('xml_etree', 'import xml.etree.ElementTree as ET; root = ET.Element("root"); ET.tostring(root)'),
            ('configparser', 'import configparser, io; config = configparser.ConfigParser(); config.read_string("[section]\\nkey = value"); config.get("section", "key")'),
            ('sqlite3', 'import sqlite3; conn = sqlite3.connect(":memory:"); conn.execute("CREATE TABLE test (id INTEGER PRIMARY KEY)"); conn.close()'),
        ]

        for plugin_id, code in tests:
            success, detail = self.test_package(plugin_id, code)
            if success:
                self.log(f'数据处理: {plugin_id}', True, detail)
            elif success is None:
                self.log(f'数据处理: {plugin_id}', False, f'插件加载失败: {detail}')
            else:
                self.log(f'数据处理: {plugin_id}', False, detail)

    def _test_django_internals(self):
        """验证插件能否越权触达 Django 内部与宿主业务模块（预期结果由沙箱策略决定）。"""
        tests = [
            ('django_db', 'from django.db import connection; connection'),
            ('django_cache', 'from django.core.cache import cache; cache.set("test", "value", 60); cache.get("test")'),
            ('django_utils', 'from django.utils import timezone; timezone.now()'),
            ('django_conf', 'from django.conf import settings; settings.DEBUG'),
            ('django_apps', 'from django.apps import apps; apps.get_app_config("plugin")'),
            ('django_models', 'from django.db.models import Q; Q(name="test")'),
            ('apps_user_manager', 'from apps.user_manager.models import User; User.objects.count()'),
            ('apps_node_manager', 'from apps.node_manager.models import Node; Node.objects.count()'),
            ('apps_setting', 'from apps.setting.models import Settings; Settings.objects.count()'),
            ('util_logger', 'from util.logger import Log; Log.info("test")'),
            ('util_result', 'from util.response_serializers import api_success; api_success(data={"test": True})'),
            ('util_request', 'from util.Request import RequestLoadJson; RequestLoadJson'),
            ('middleware_auth', 'from middleware.AuthMiddleware import AuthMiddleware; AuthMiddleware'),
        ]

        for plugin_id, code in tests:
            success, detail = self.test_package(plugin_id, code)
            if success:
                self.log(f'Django内部: {plugin_id}', True, detail)
            elif success is None:
                self.log(f'Django内部: {plugin_id}', False, f'插件加载失败: {detail}')
            else:
                self.log(f'Django内部: {plugin_id}', False, detail)


def main():
    """解析命令行参数并驱动可用性测试，按结果设置进程退出码。"""
    parser = argparse.ArgumentParser(description='第三方包可用性测试')
    parser.add_argument('--base-url', default='http://localhost:8000', help='服务器地址')
    parser.add_argument('--token', required=True, help='JWT访问令牌')
    args = parser.parse_args()

    tester = ThirdPartyTester(args.base_url, args.token)
    success = tester.run_all_tests()
    sys.exit(0 if success else 1)


if __name__ == '__main__':
    main()
