#!/usr/bin/env python3
"""
插件系统完整测试脚本
包含正向测试和反向测试，覆盖所有插件系统功能。

用法:
    python test_plugin_system.py --base-url http://localhost:8000 --token YOUR_JWT_TOKEN
"""

import argparse
import json
import sys
import time
import os
import requests


class PluginTestRunner:
    """基于真实 HTTP 接口的插件系统端到端测试执行器。"""

    def __init__(self, base_url: str, token: str):
        """绑定服务地址与访问令牌，并初始化结果统计。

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
        self.skipped = 0

    def log(self, category: str, test_name: str, status: str, detail: str = ''):
        """记录一条用例结果并累计通过、失败与跳过计数。

        Args:
            category: 用例所属类别。
            test_name: 用例名称。
            status: 结果状态，取 ``PASS`` / ``FAIL`` / ``SKIP``。
            detail: 结果明细，失败时用于定位原因。
        """
        entry = {
            'category': category,
            'test': test_name,
            'status': status,
            'detail': detail,
            'timestamp': time.time(),
        }
        self.results.append(entry)
        if status == 'PASS':
            self.passed += 1
            print(f"  [PASS] {test_name}")
        elif status == 'FAIL':
            self.failed += 1
            print(f"  [FAIL] {test_name}: {detail}")
        elif status == 'SKIP':
            self.skipped += 1
            print(f"  [SKIP] {test_name}: {detail}")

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

    def assert_status(self, resp, expected=200, msg=''):
        """断言响应的 HTTP 状态码符合预期。

        Args:
            resp: 待校验的响应对象。
            expected: 期望的状态码。
            msg: 附加说明，保留用于扩展错误提示。

        Raises:
            AssertionError: 状态码与期望不一致。
        """
        if resp.status_code != expected:
            raise AssertionError(f"HTTP状态码不匹配: 期望 {expected}, 实际 {resp.status_code}, 响应: {resp.text[:200]}")

    def assert_json_field(self, resp, field, expected_value=None, msg=''):
        """断言响应 JSON 含指定字段，并可选校验其取值。

        Args:
            resp: 待校验的响应对象。
            field: 字段名。
            expected_value: 期望取值；为 None 时只校验字段存在。
            msg: 附加说明，保留用于扩展错误提示。

        Returns:
            dict: 响应的完整 JSON 数据。

        Raises:
            AssertionError: 字段缺失或取值与期望不一致。
        """
        data = resp.json()
        if field not in data:
            raise AssertionError(f"响应缺少字段: {field}")
        if expected_value is not None and data[field] != expected_value:
            raise AssertionError(f"字段值不匹配: {field}, 期望 {expected_value}, 实际 {data[field]}")
        return data

    def test_plugin_list(self):
        """测试插件列表接口"""
        resp = self.get('/api/plugins/')
        self.assert_status(resp)
        data = resp.json()
        if data.get('status') == 1:
            self.log('lifecycle', '插件列表', 'PASS', f'共 {len(data.get("data", []))} 个插件')
        else:
            self.log('lifecycle', '插件列表', 'FAIL', data.get('msg', ''))

    def test_plugin_detail(self):
        """测试插件详情接口"""
        resp = self.get('/api/plugins/test_plugin/')
        self.assert_status(resp)
        data = resp.json()
        if data.get('status') == 1:
            self.log('lifecycle', '插件详情', 'PASS', f'名称: {data["data"].get("name")}')
        else:
            self.log('lifecycle', '插件详情', 'FAIL', data.get('msg', ''))

    def test_plugin_enable(self):
        """测试启用插件"""
        resp = self.post('/api/plugins/test_plugin/enable/')
        self.assert_status(resp)
        data = resp.json()
        if data.get('status') == 1:
            self.log('lifecycle', '启用插件', 'PASS')
        else:
            self.log('lifecycle', '启用插件', 'FAIL', data.get('msg', ''))

    def test_plugin_disable(self):
        """测试禁用插件"""
        resp = self.post('/api/plugins/test_plugin/disable/')
        self.assert_status(resp)
        data = resp.json()
        if data.get('status') == 1:
            self.log('lifecycle', '禁用插件', 'PASS')
        else:
            self.log('lifecycle', '禁用插件', 'FAIL', data.get('msg', ''))

    def test_plugin_reload(self):
        """测试重载插件"""
        resp = self.post('/api/plugins/test_plugin/reload/')
        self.assert_status(resp)
        data = resp.json()
        if data.get('status') == 1:
            self.log('lifecycle', '重载插件', 'PASS')
        else:
            self.log('lifecycle', '重载插件', 'FAIL', data.get('msg', ''))

    def test_plugin_nonexistent_enable(self):
        """反向测试：启用不存在的插件"""
        resp = self.post('/api/plugins/nonexistent_plugin/enable/')
        data = resp.json()
        if data.get('status') == 0:
            self.log('lifecycle', '启用不存在插件(反向)', 'PASS', '正确返回错误')
        else:
            self.log('lifecycle', '启用不存在插件(反向)', 'FAIL', '应该返回错误')

    def test_plugin_nonexistent_detail(self):
        """反向测试：获取不存在的插件详情"""
        resp = self.get('/api/plugins/nonexistent_plugin/')
        data = resp.json()
        if data.get('status') == 0:
            self.log('lifecycle', '不存在插件详情(反向)', 'PASS', '正确返回错误')
        else:
            self.log('lifecycle', '不存在插件详情(反向)', 'FAIL', '应该返回错误')

    def test_lifecycle_api(self):
        """测试生命周期API"""
        resp = self.get('/api/plugins/test_plugin/test/lifecycle/')
        self.assert_status(resp)
        data = resp.json()
        if data.get('status') == 1:
            result_data = data.get('data', {})
            load_count = result_data.get('load_count', 0)
            self.log('lifecycle', '生命周期API', 'PASS', f'加载次数: {load_count}')
        else:
            self.log('lifecycle', '生命周期API', 'FAIL', data.get('msg', ''))

    def test_lifecycle_status(self):
        """测试插件状态API"""
        resp = self.get('/api/plugins/test_plugin/test/status/')
        self.assert_status(resp)
        data = resp.json()
        if data.get('status') == 1:
            status_data = data.get('data', {})
            self.log('lifecycle', '插件状态API', 'PASS', f'版本: {status_data.get("version")}')
        else:
            self.log('lifecycle', '插件状态API', 'FAIL', data.get('msg', ''))

    def test_event_publish_success(self):
        """测试发布成功事件"""
        resp = self.post('/api/plugins/test_plugin/test/events/', {'test': 'publish_success'})
        self.assert_status(resp)
        data = resp.json()
        if data.get('status') == 1:
            self.log('events', '发布成功事件', 'PASS')
        else:
            self.log('events', '发布成功事件', 'FAIL', data.get('msg', ''))

    def test_event_publish_error(self):
        """测试发布错误事件（处理器会抛出异常）"""
        resp = self.post('/api/plugins/test_plugin/test/events/', {'test': 'publish_error'})
        self.assert_status(resp)
        data = resp.json()
        if data.get('status') == 1:
            self.log('events', '发布错误事件(隔离)', 'PASS', '错误被正确隔离，主程序未崩溃')
        else:
            self.log('events', '发布错误事件(隔离)', 'FAIL', data.get('msg', ''))

    def test_event_publish_slow(self):
        """测试发布慢事件"""
        resp = self.post('/api/plugins/test_plugin/test/events/', {'test': 'publish_slow'})
        self.assert_status(resp)
        data = resp.json()
        if data.get('status') == 1:
            self.log('events', '发布慢事件', 'PASS')
        else:
            self.log('events', '发布慢事件', 'FAIL', data.get('msg', ''))

    def test_event_publish_data(self):
        """测试发布数据事件"""
        resp = self.post('/api/plugins/test_plugin/test/events/', {'test': 'publish_data'})
        self.assert_status(resp)
        data = resp.json()
        if data.get('status') == 1:
            self.log('events', '发布数据事件', 'PASS')
        else:
            self.log('events', '发布数据事件', 'FAIL', data.get('msg', ''))

    def test_event_publish_builtin(self):
        """测试发布内置事件"""
        resp = self.post('/api/plugins/test_plugin/test/events/', {'test': 'publish_builtin'})
        self.assert_status(resp)
        data = resp.json()
        if data.get('status') == 1:
            self.log('events', '发布内置事件', 'PASS')
        else:
            self.log('events', '发布内置事件', 'FAIL', data.get('msg', ''))

    def test_event_get_log(self):
        """测试获取事件日志"""
        resp = self.post('/api/plugins/test_plugin/test/events/', {'test': 'get_log'})
        self.assert_status(resp)
        data = resp.json()
        if data.get('status') == 1:
            log_data = data.get('data', {})
            event_count = log_data.get('event_count', 0)
            self.log('events', '获取事件日志', 'PASS', f'共 {event_count} 条记录')
        else:
            self.log('events', '获取事件日志', 'FAIL', data.get('msg', ''))

    def test_events_list(self):
        """测试获取所有可用事件列表"""
        resp = self.get('/api/plugins/events/')
        self.assert_status(resp)
        data = resp.json()
        if data.get('status') == 1:
            events = data.get('data', [])
            self.log('events', '可用事件列表', 'PASS', f'共 {len(events)} 个事件')
        else:
            self.log('events', '可用事件列表', 'FAIL', data.get('msg', ''))

    def test_sandbox_file_write(self):
        """测试沙箱文件写入"""
        resp = self.post('/api/plugins/test_plugin/test/sandbox/', {'test': 'file_write'})
        self.assert_status(resp)
        data = resp.json()
        if data.get('status') == 1:
            self.log('sandbox', '文件写入', 'PASS')
        else:
            self.log('sandbox', '文件写入', 'FAIL', data.get('msg', ''))

    def test_sandbox_cache(self):
        """测试沙箱缓存访问"""
        resp = self.post('/api/plugins/test_plugin/test/sandbox/', {'test': 'cache_test'})
        self.assert_status(resp)
        data = resp.json()
        if data.get('status') == 1:
            self.log('sandbox', '缓存访问', 'PASS')
        else:
            self.log('sandbox', '缓存访问', 'FAIL', data.get('msg', ''))

    def test_sandbox_db_read(self):
        """测试沙箱数据库读取"""
        resp = self.post('/api/plugins/test_plugin/test/sandbox/', {'test': 'db_read'})
        self.assert_status(resp)
        data = resp.json()
        if data.get('status') == 1:
            self.log('sandbox', '数据库读取', 'PASS')
        else:
            self.log('sandbox', '数据库读取', 'FAIL', data.get('msg', ''))

    def test_sandbox_import_blocked(self):
        """反向测试：沙箱导入被禁止的模块"""
        resp = self.post('/api/plugins/test_plugin/test/sandbox/', {'test': 'import_blocked'})
        self.assert_status(resp)
        data = resp.json()
        if data.get('status') == 1 and data.get('data', {}).get('blocked'):
            self.log('sandbox', '导入限制(反向)', 'PASS', 'subprocess 被正确阻止')
        else:
            self.log('sandbox', '导入限制(反向)', 'FAIL', '应该阻止导入 subprocess')

    def test_sandbox_file_read_outside(self):
        """反向测试：沙箱目录外文件读取被阻止"""
        resp = self.post('/api/plugins/test_plugin/test/sandbox/', {'test': 'file_read_outside'})
        self.assert_status(resp)
        data = resp.json()
        if data.get('status') == 1 and data.get('data', {}).get('blocked'):
            self.log('sandbox', '目录外文件读取(反向)', 'PASS', '插件目录外文件读取被正确阻止')
        else:
            self.log('sandbox', '目录外文件读取(反向)', 'FAIL', '应该阻止读取插件目录外的文件')

    def test_permissions_check(self):
        """测试权限检查"""
        resp = self.get('/api/plugins/test_plugin/test/permissions/')
        self.assert_status(resp)
        data = resp.json()
        if data.get('status') == 1:
            perm_data = data.get('data', {})
            self.log('permissions', '权限检查', 'PASS', f'权限数: {len(perm_data.get("granted_permissions", []))}')
        else:
            self.log('permissions', '权限检查', 'FAIL', data.get('msg', ''))

    def test_permissions_info(self):
        """测试获取权限信息"""
        resp = self.get('/api/plugins/permissions/')
        self.assert_status(resp)
        data = resp.json()
        if data.get('status') == 1:
            perm_info = data.get('data', {})
            self.log('permissions', '权限信息', 'PASS', f'共 {len(perm_info)} 个权限定义')
        else:
            self.log('permissions', '权限信息', 'FAIL', data.get('msg', ''))

    def test_frontend_components(self):
        """测试前端组件列表"""
        resp = self.get('/api/plugins/components/')
        self.assert_status(resp)
        data = resp.json()
        if data.get('status') == 1:
            components = data.get('data', [])
            self.log('frontend', '前端组件列表', 'PASS', f'共 {len(components)} 个组件')
        else:
            self.log('frontend', '前端组件列表', 'FAIL', data.get('msg', ''))

    def test_plugin_frontend(self):
        """测试插件前端组件"""
        resp = self.get('/api/plugins/test_plugin/frontend/')
        self.assert_status(resp)
        data = resp.json()
        if data.get('status') == 1:
            components = data.get('data', [])
            self.log('frontend', '插件前端组件', 'PASS', f'共 {len(components)} 个组件')
        else:
            self.log('frontend', '插件前端组件', 'FAIL', data.get('msg', ''))

    def test_hot_reload_cycle(self):
        """测试热加载/卸载循环"""
        results = []

        # 禁用
        resp = self.post('/api/plugins/test_plugin/disable/')
        results.append(('disable', resp.json().get('status') == 1))

        # 启用
        resp = self.post('/api/plugins/test_plugin/enable/')
        results.append(('enable', resp.json().get('status') == 1))

        # 重载
        resp = self.post('/api/plugins/test_plugin/reload/')
        results.append(('reload', resp.json().get('status') == 1))

        # 检查加载次数
        resp = self.get('/api/plugins/test_plugin/test/lifecycle/')
        data = resp.json()
        load_count = data.get('data', {}).get('load_count', 0)
        results.append(('load_count', load_count >= 2))

        all_pass = all(r[1] for r in results)
        detail = ', '.join([f'{r[0]}: {"OK" if r[1] else "FAIL"}' for r in results])
        self.log('hotreload', '热加载/卸载循环', 'PASS' if all_pass else 'FAIL', detail)

    def test_data_store(self):
        """测试数据存储"""
        resp = self.post('/api/plugins/test_plugin/test/data/', {
            'action': 'set_result',
            'key': 'test_key',
            'value': {'nested': {'data': 'test_value'}}
        })
        self.assert_status(resp)

        resp = self.post('/api/plugins/test_plugin/test/data/', {
            'action': 'get_result',
            'key': 'test_key'
        })
        data = resp.json()
        if data.get('status') == 1:
            self.log('data', '数据存储', 'PASS')
        else:
            self.log('data', '数据存储', 'FAIL', data.get('msg', ''))

    def test_data_reset(self):
        """测试数据重置"""
        resp = self.post('/api/plugins/test_plugin/test/data/', {'action': 'reset'})
        self.assert_status(resp)
        data = resp.json()
        if data.get('status') == 1:
            self.log('data', '数据重置', 'PASS')
        else:
            self.log('data', '数据重置', 'FAIL', data.get('msg', ''))

    def test_data_get_all(self):
        """测试获取全部数据"""
        self.post('/api/plugins/test_plugin/test/data/', {
            'action': 'set_result',
            'key': 'get_all_key',
            'value': {'v': 1}
        })
        resp = self.post('/api/plugins/test_plugin/test/data/', {'action': 'get_all'})
        self.assert_status(resp)
        data = resp.json()
        if data.get('status') == 1 and 'get_all_key' in data.get('data', {}):
            self.log('data', '获取全部', 'PASS')
        else:
            self.log('data', '获取全部', 'FAIL', data.get('msg', ''))

    def test_unauthenticated_access(self):
        """反向测试：未认证访问"""
        resp = requests.get(f"{self.base_url}/api/plugins/", timeout=10)
        if resp.status_code == 403:
            self.log('auth', '未认证访问拒绝(反向)', 'PASS', '正确返回403')
        else:
            self.log('auth', '未认证访问拒绝(反向)', 'FAIL', f'应该返回403, 实际 {resp.status_code}')

    def run_all(self):
        """按类别依次执行全部用例并汇总结果。

        Returns:
            bool: 无失败用例返回 True，否则返回 False。
        """
        print("=" * 60)
        print("插件系统完整测试")
        print("=" * 60)

        print("\n--- 1. 插件加载/卸载测试 ---")
        self.test_plugin_list()
        self.test_plugin_detail()
        self.test_plugin_nonexistent_detail()
        self.test_plugin_nonexistent_enable()

        print("\n--- 2. 生命周期测试 ---")
        self.test_plugin_enable()
        self.test_plugin_disable()
        self.test_plugin_reload()
        self.test_lifecycle_api()
        self.test_lifecycle_status()

        print("\n--- 3. 事件系统测试 ---")
        self.test_events_list()
        self.test_event_publish_success()
        self.test_event_publish_error()
        self.test_event_publish_slow()
        self.test_event_publish_data()
        self.test_event_publish_builtin()
        self.test_event_get_log()

        print("\n--- 4. 沙箱测试 ---")
        self.test_sandbox_file_write()
        self.test_sandbox_cache()
        self.test_sandbox_db_read()
        self.test_sandbox_import_blocked()
        self.test_sandbox_file_read_outside()

        print("\n--- 5. 权限测试 ---")
        self.test_permissions_check()
        self.test_permissions_info()

        print("\n--- 6. 前端组件测试 ---")
        self.test_frontend_components()
        self.test_plugin_frontend()

        print("\n--- 7. 热加载/热卸载测试 ---")
        self.test_hot_reload_cycle()

        print("\n--- 8. 数据持久化测试 ---")
        self.test_data_store()
        self.test_data_reset()
        self.test_data_get_all()

        print("\n--- 9. 认证测试 ---")
        self.test_unauthenticated_access()

        print("\n" + "=" * 60)
        print(f"测试完成: 通过 {self.passed}, 失败 {self.failed}, 跳过 {self.skipped}")
        print("=" * 60)

        if self.failed > 0:
            print("\n失败的测试:")
            for r in self.results:
                if r['status'] == 'FAIL':
                    print(f"  [{r['category']}] {r['test']}: {r['detail']}")

        return self.failed == 0


def main():
    """解析命令行参数并驱动测试执行器，按结果设置进程退出码。"""
    parser = argparse.ArgumentParser(description='插件系统完整测试脚本')
    parser.add_argument('--base-url', default='http://localhost:8000', help='服务器地址')
    parser.add_argument('--token', required=True, help='JWT访问令牌')
    args = parser.parse_args()

    runner = PluginTestRunner(args.base_url, args.token)
    success = runner.run_all()
    sys.exit(0 if success else 1)


if __name__ == '__main__':
    main()
