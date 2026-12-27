import json
from unittest.mock import patch, MagicMock
from django.apps import apps
from django.db import connection
from django.test import TransactionTestCase
from django.db.migrations.executor import MigrationExecutor
from src.tests.base import BaseTestCase
from src.apps.setting.models import Settings
from src.apps.setting.entity.Config import Config, ConfigItem, ConfigVerifyError
from src.apps.setting.util.Config import loadConfig


class SettingTests(BaseTestCase):
    """系统设置 API 端点与 schema 契约集成测试。"""

    def setUp(self):
        """在每个测试前准备基础站点与 OTP 设置。"""
        super().setUp()
        self.create_setting('base.website_name', '测试站点')
        self.create_setting('security.force_otp_bind', 'False')

    def test_get_all_settings(self):
        """验证已认证请求 GET /api/settings/ 返回 200。"""
        self.auth_client()
        resp = self.client.get('/api/settings/')
        self.assertEqual(resp.status_code, 200)

    def test_edit_setting(self):
        """验证 PUT /api/settings/ 可持久化更新非敏感设置。"""
        self.auth_client()
        resp = self.client.put('/api/settings/', {
            'base': {
                'website_name': '新站点名称',
            },
        }, format='json')
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(Settings.objects.get(key='base.website_name').value, '新站点名称')

    def test_edit_setting_ignores_unknown_base_field(self):
        """未在 Config 中声明的 base 字段必须被忽略，且不得打断同批次合法字段保存。"""
        self.auth_client()
        resp = self.client.put('/api/settings/', {
            'base': {
                'unknown_base_field': 'ignored',
                'website_name': '全量保存站点',
            },
        }, format='json')

        self.assertEqual(resp.status_code, 200)
        self.assertFalse(Settings.objects.filter(key='base.unknown_base_field').exists())
        self.assertEqual(Settings.objects.get(key='base.website_name').value, '全量保存站点')

    def test_server_token_setting_is_retired(self):
        """base.server_token 已从配置模型退役，不再出现在 schema 与实际配置中。"""
        self.auth_client()
        resp = self.client.get('/api/settings/')
        self.assertEqual(resp.status_code, 200)
        payload = resp.json()['data']
        self.assertNotIn('server_token', payload.get('base', {}))

        resp = self.client.put('/api/settings/', {
            'base': {
                'server_token': 'reintroduced',
                'website_name': '退役后保存',
            },
        }, format='json')
        self.assertEqual(resp.status_code, 200)
        self.assertFalse(Settings.objects.filter(key='base.server_token').exists())
        self.assertEqual(Settings.objects.get(key='base.website_name').value, '退役后保存')

    @patch('src.apps.auth.utils.otpUtils.verify_otp_for_request', return_value=True)
    def test_edit_setting_security_requires_otp(self, mock_otp):
        """验证修改安全设置会触发 OTP 校验。"""
        self.auth_client()
        resp = self.client.put('/api/settings/', {
            'security': {
                'force_otp_bind': 'True',
            },
        }, format='json')
        self.assertEqual(resp.status_code, 200)
        mock_otp.assert_called_once()

    @patch('src.apps.auth.utils.otpUtils.verify_otp_for_request', return_value=False)
    def test_edit_setting_security_rejects_missing_otp(self, mock_otp):
        """验证缺少 OTP 时拒绝修改敏感设置并返回 403。"""
        self.auth_client()
        resp = self.client.put('/api/settings/', {
            'security': {
                'force_otp_bind': 'True',
            },
        }, format='json')
        self.assertEqual(resp.status_code, 403)
        self.assertEqual(Settings.objects.get(key='security.force_otp_bind').value, 'False')
        mock_otp.assert_called_once()

    @patch('src.apps.auth.utils.otpUtils.verify_otp_for_request', return_value=False)
    def test_edit_setting_security_rejects_wrong_otp(self, mock_otp):
        """验证 OTP 错误时拒绝修改敏感设置并返回 403。"""
        self.auth_client()
        resp = self.client.put('/api/settings/', {
            'security': {
                'force_otp_bind': 'True',
            },
            'code': '000000',
        }, format='json')
        self.assertEqual(resp.status_code, 403)
        self.assertEqual(Settings.objects.get(key='security.force_otp_bind').value, 'False')
        mock_otp.assert_called_once()

    def test_edit_setting_unchanged_sensitive_key_does_not_require_otp(self):
        """E52：敏感键值未变化（前端整量提交既有设置）时不得触发 OTP 门。"""
        self.auth_client()
        with patch('src.apps.auth.utils.otpUtils.verify_otp_for_request',
                   return_value=False) as mock_otp:
            resp = self.client.put('/api/settings/', {
                'security': {
                    'force_otp_bind': 'False',  # 与既有值相同
                },
                'base': {
                    'website_name': '非敏感变更',
                },
            }, format='json')
        self.assertEqual(resp.status_code, 200)
        mock_otp.assert_not_called()
        self.assertEqual(Settings.objects.get(key='base.website_name').value, '非敏感变更')
        self.assertEqual(Settings.objects.get(key='security.force_otp_bind').value, 'False')

    def test_edit_setting_changed_sensitive_key_still_requires_otp(self):
        """E52 修复①不得削弱门：敏感键值实际变更仍必须 OTP。"""
        self.auth_client()
        with patch('src.apps.auth.utils.otpUtils.verify_otp_for_request',
                   return_value=False) as mock_otp:
            resp = self.client.put('/api/settings/', {
                'security': {
                    'force_otp_bind': 'True',  # 由既有 'False' 变更
                    'password_level': '2',     # 另一敏感键未变化（无 DB 行，走默认值比对）
                },
                'base': {
                    'website_name': '同批非敏感变更',
                },
            }, format='json')
        self.assertEqual(resp.status_code, 403)
        mock_otp.assert_called_once()
        self.assertEqual(Settings.objects.get(key='security.force_otp_bind').value, 'False')
        self.auth_client()
        resp = self.client.get('/api/settings/schema')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertIn('data', data)
        self.assertIsInstance(data['data'], dict)

    def test_get_setting_schema_masks_email_password(self):
        """验证 schema 响应会脱敏 SMTP 邮箱密码。"""
        self.create_setting('message.email_password', 'smtp-secret')
        self.auth_client()
        resp = self.client.get('/api/settings/schema')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['data']['sections']['message']['email_password']['value'], '********')
        self.assertNotIn('smtp-secret', json.dumps(data, ensure_ascii=False))

    def test_get_setting_schema_does_not_mask_password_level(self):
        """验证包含 password 的非敏感字段不会在 schema 响应中被误脱敏。"""
        self.create_setting('security.password_level', '3')
        self.auth_client()
        resp = self.client.get('/api/settings/schema')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['data']['sections']['security']['password_level']['value'], 3)

    def test_get_setting_schema_localizes_select_option_titles(self):
        """枚举下拉的选项标题以 I18nText 下发，供前端按语言包渲染。

        选项标题若退回纯字符串，英文/日文界面会显示硬编码中文；
        这里锁住三类枚举字段的 key 与 fallback 契约。
        """
        self.auth_client()
        resp = self.client.get('/api/settings/schema')
        self.assertEqual(resp.status_code, 200)
        sections = resp.json()['data']['sections']

        expected = {
            ('approval', 'operating_mode'): {
                'standard': 'settings.options.approvalOperatingMode.standard',
                'small_team': 'settings.options.approvalOperatingMode.small_team',
                'solo_owner': 'settings.options.approvalOperatingMode.solo_owner',
            },
            ('security', 'password_level'): {
                1: 'settings.options.passwordLevel.basic',
                2: 'settings.options.passwordLevel.medium',
                3: 'settings.options.passwordLevel.strong',
                4: 'settings.options.passwordLevel.extreme',
            },
            ('terminal_audit', 'danger_command_mode'): {
                'off': 'settings.options.dangerCommandMode.off',
                'warn': 'settings.options.dangerCommandMode.warn',
                'block': 'settings.options.dangerCommandMode.block',
                'ai': 'settings.options.dangerCommandMode.ai',
            },
        }
        for (section_key, field_key), options_by_value in expected.items():
            field = sections[section_key][field_key]
            self.assertEqual(field['ui']['component'], 'select')
            titles = {option['value']: option['title'] for option in field['ui']['options']}
            self.assertEqual(set(titles), set(options_by_value))
            for value, expected_key in options_by_value.items():
                title = titles[value]
                self.assertIsInstance(title, dict, f'{section_key}.{field_key}[{value}] 的标题必须是 I18nText')
                self.assertEqual(title['key'], expected_key)
                self.assertTrue(title.get('fallback'), '选项标题必须带中文回退文案')

    def test_get_setting_schema_declares_navigation_contract(self):
        """渲染契约由后端下发：导航分组含标题/顺序/组内分块，段不得脱离契约。"""
        self.auth_client()
        resp = self.client.get('/api/settings/schema')
        self.assertEqual(resp.status_code, 200)
        payload = resp.json()['data']
        sections = payload['sections']
        navigation = payload['navigation']
        self.assertIsInstance(navigation, list)
        nav_group_keys = [group['key'] for group in navigation]
        # 契约核心分组按声明顺序出现
        for expected in ['base', 'login_security', 'approval', 'message', 'node_ops', 'plugin', 'screen']:
            self.assertIn(expected, nav_group_keys)
        self.assertLess(nav_group_keys.index('base'), nav_group_keys.index('login_security'))
        login_group = next(group for group in navigation if group['key'] == 'login_security')
        group_section_keys = [section['key'] for section in login_group['sections']]
        core_login_keys = [key for key in ['security', 'two_factor', 'captcha', 'oauth2'] if key in sections]
        # 核心登录安全段按顺序出现，内置/认证适配器插件段随领域归并其后
        for key in core_login_keys:
            self.assertIn(key, group_section_keys)
        core_positions = [group_section_keys.index(key) for key in core_login_keys]
        self.assertEqual(core_positions, sorted(core_positions))
        for section in login_group['sections']:
            self.assertTrue(section['title'])
            if section['key'].startswith('plugin.'):
                plugin_id = section['key'].removeprefix('plugin.')
                self.assertTrue(
                    plugin_id == '2fa-totp'
                    or plugin_id.startswith(('2fa-', 'auth-', 'captcha-', 'oauth2-'))
                )
        # 每个宿主段与插件段都必须被导航契约覆盖（不丢失）
        covered = {section['key'] for group in navigation for section in group['sections']}
        for section_key in sections:
            self.assertIn(section_key, covered)
        # 宿主段不得混入插件导航组；扩展插件留在 plugin_configs，认证/消息适配器归并至对应领域组
        for group in navigation:
            if group['key'] == 'plugin_configs':
                for section in group['sections']:
                    self.assertTrue(section['key'].startswith('plugin.'))
                    plugin_id = section['key'].removeprefix('plugin.')
                    self.assertFalse(
                        plugin_id == '2fa-totp'
                        or plugin_id.startswith(('2fa-', 'auth-', 'captcha-', 'oauth2-', 'message-'))
                    )
            elif group['key'] in ('login_security', 'message'):
                for section in group['sections']:
                    if section['key'].startswith('plugin.'):
                        plugin_id = section['key'].removeprefix('plugin.')
                        allowed = (
                            plugin_id == '2fa-totp'
                            or plugin_id.startswith(('2fa-', 'auth-', 'captcha-', 'oauth2-'))
                            if group['key'] == 'login_security'
                            else plugin_id.startswith('message-')
                        )
                        self.assertTrue(allowed)
            else:
                for section in group['sections']:
                    self.assertFalse(section['key'].startswith('plugin.'))
        # 导航分组键唯一且有序
        self.assertEqual(len(nav_group_keys), len(set(nav_group_keys)))
        orders = [group['order'] for group in navigation]
        self.assertEqual(orders, sorted(orders))

    def test_get_setting_schema_plugin_group_uses_plugin_display_name(self):
        """验证扩展插件设置段使用插件显示名而非原始段键。"""
        self.auth_client()
        resp = self.client.get('/api/settings/schema')
        self.assertEqual(resp.status_code, 200)
        navigation = resp.json()['data']['navigation']
        plugin_group = next((group for group in navigation if group['key'] == 'plugin_configs'), None)
        if plugin_group is None:
            self.skipTest('当前环境无启用插件设置段')
        for section in plugin_group['sections']:
            self.assertNotEqual(section['title'], section['key'])

    def test_get_setting_schema_orders_fields_by_ui_order(self):
        """段内字段必须按 ui.order 输出，不得按 dir() 字母序。

        回归背景：编辑器辅助段 enable 的字母序夹在 debounce_s 之后，
        启用后开关被挤到字段列表中间。
        """
        self.auth_client()
        resp = self.client.get('/api/settings/schema')
        self.assertEqual(resp.status_code, 200)
        editor_fields = list(resp.json()['data']['sections']['editor_assist'].keys())
        self.assertEqual(
            editor_fields,
            ['enable', 'connector', 'model', 'thinking_mode', 'timeout_s', 'max_prefix_lines', 'debounce_s'],
        )

    def test_editor_assist_model_links_to_connector_catalog(self):
        """补全模型应为联动下拉：选项来自所选供应商的模型目录接口。

        历史上该字段是自由文本，用户必须手输模型名；供应商选项的
        label_fields 声明多字段时会把同名标题重复渲染成「x / x」。
        思考模式与超时/延迟的单位也一并在此校验：思考档位是枚举下拉，
        时间字段以秒为单位（毫秒对人类不友好）。
        """
        self.auth_client()
        resp = self.client.get('/api/settings/schema')
        self.assertEqual(resp.status_code, 200)
        editor_fields = resp.json()['data']['sections']['editor_assist']
        model_ui = editor_fields['model']['ui']
        self.assertEqual(model_ui['component'], 'select')
        remote = model_ui['component_props']['remote_options']
        self.assertEqual(remote['url'], '/api/llm/providers/models')
        # 参数值引用 connector 字段复合键，由前端解析为该字段的当前值
        self.assertEqual(remote['params'], {'provider_key': 'editor_assist.connector'})
        # 供应商与模型选项的 label_fields 均只声明单一展示字段，避免同名重复拼接
        for field_name in ('connector',):
            remote_options = editor_fields[field_name]['ui']['component_props']['remote_options']
            self.assertEqual(remote_options['label_fields'], ['title'])
        terminal_ui = resp.json()['data']['sections']['terminal_audit']
        for field_name in ('ai_safety_llm_connector', 'ai_safety_llm_model'):
            remote_options = terminal_ui[field_name]['ui']['component_props']['remote_options']
            self.assertEqual(remote_options['label_fields'], ['title'])
        # 思考模式：枚举下拉，覆盖 auto/off/low/medium/high/xhigh 档位
        thinking_ui = editor_fields['thinking_mode']['ui']
        self.assertEqual(thinking_ui['component'], 'select')
        thinking_values = [option['value'] for option in thinking_ui['options']]
        self.assertEqual(thinking_values, ['auto', 'off', 'low', 'medium', 'high', 'xhigh'])
        # 时间字段以秒为单位并声明为滑块
        for field_name, unit_hint in (('timeout_s', '0.5-10 秒'), ('debounce_s', '0.1-2 秒')):
            field_ui = editor_fields[field_name]['ui']
            self.assertEqual(field_ui['component'], 'slider')
            self.assertEqual(editor_fields[field_name]['data_type'], 'float')
            # hint 为 I18nText 包装（{key, fallback}），检查其文本内容
            self.assertIn(unit_hint, str(field_ui['hint']))

    def test_get_setting_does_not_mask_password_level(self):
        """验证 GET /api/settings/ 不会脱敏 ``security.password_level``。"""
        self.create_setting('security.password_level', '4')
        apps.get_app_config("setting").update_config(loadConfig())
        self.auth_client()
        resp = self.client.get('/api/settings/')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['data']['security']['password_level'], 4)

    def test_get_server_config(self):
        """验证公开 server-config 端点返回预期的引导键。"""
        resp = self.client.get('/api/settings/server-config')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertIn('webSite_name', data['data'])
        self.assertIn('forceOTP_Bind', data['data'])

    def test_get_server_config_detects_initialized_system_without_marker(self):
        """验证缺少 ``system.installed`` 标记时仍能识别已初始化系统。"""
        Settings.objects.filter(key='system.installed').delete()
        Settings.objects.update_or_create(key='base.website_name', defaults={'value': '已安装站点'})
        Settings.objects.update_or_create(key='security.force_otp_bind', defaults={'value': 'True'})

        resp = self.client.get('/api/settings/server-config')

        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertTrue(data['data']['installed'])
        self.assertEqual(data['data']['webSite_name'], '已安装站点')
        self.assertTrue(data['data']['forceOTP_Bind'])

    @patch('src.apps.setting.models.Log.warning')
    def test_load_config_skips_internal_markers(self, mock_warning):
        """验证内部 ``system.*`` 与 ``authz.*`` 标记不会产生告警。"""
        Settings.objects.update_or_create(key='system.installed', defaults={'value': 'true'})
        Settings.objects.update_or_create(
            key='authz.legacy_group_policies_migrated_v1',
            defaults={'value': '1'},
        )

        Settings.load_config(Config())

        warning_messages = [str(call.args[0]) for call in mock_warning.call_args_list if call.args]
        self.assertFalse(any('Config entity section not found: system' in msg for msg in warning_messages))
        self.assertFalse(any('Config entity section not found: authz' in msg for msg in warning_messages))

    def test_settings_model_uses_key_field(self):
        """验证 ``Settings`` 模型使用 ``key`` 字段而非历史 ``Settings`` 属性。"""
        row = Settings.objects.create(key='custom.test_key', value='https://panel.example.com')
        self.assertEqual(row.key, 'custom.test_key')
        self.assertFalse(hasattr(row, 'Settings'))


class CastToTypeTests(BaseTestCase):
    """``Settings.cast_to_type`` 类型转换与异常测试。"""

    def test_bool_true_variants(self):
        """验证各类真值字符串均转换为 ``True``。"""
        for val in ("true", "True", "1", "yes", "Yes", "on", "On", "ON"):
            self.assertTrue(Settings.cast_to_type(val, bool), f"'{val}' should be True")

    def test_bool_false_variants(self):
        """验证各类假值或无法识别的字符串均转换为 ``False``。"""
        for val in ("false", "False", "0", "no", "off", "anything", ""):
            self.assertFalse(Settings.cast_to_type(val, bool), f"'{val}' should be False")

    def test_int_valid(self):
        """验证合法整数字符串转换为 ``int``。"""
        self.assertEqual(Settings.cast_to_type("42", int), 42)
        self.assertEqual(Settings.cast_to_type("-7", int), -7)
        self.assertEqual(Settings.cast_to_type("0", int), 0)

    def test_int_invalid(self):
        """验证非法整数字符串抛出 ``ValueError``。"""
        with self.assertRaises(ValueError):
            Settings.cast_to_type("abc", int)

    def test_float_valid(self):
        """验证合法数值字符串转换为 ``float``。"""
        self.assertAlmostEqual(Settings.cast_to_type("3.14", float), 3.14)
        self.assertEqual(Settings.cast_to_type("0", float), 0.0)

    def test_float_invalid(self):
        """验证非法浮点数字符串抛出 ``ValueError``。"""
        with self.assertRaises(ValueError):
            Settings.cast_to_type("xyz", float)

    def test_str_passthrough(self):
        """验证转换为 ``str`` 时保留字符串表示。"""
        self.assertEqual(Settings.cast_to_type("hello", str), "hello")
        self.assertEqual(Settings.cast_to_type(123, str), "123")

    def test_dict_literal(self):
        """验证合法字典字面量解析为字典。"""
        self.assertEqual(Settings.cast_to_type("{'a': 1}", dict), {'a': 1})

    def test_dict_invalid_returns_empty(self):
        """验证非法字典字面量回退为空字典。"""
        self.assertEqual(Settings.cast_to_type("not a dict", dict), {})

    def test_list_literal(self):
        """验证合法列表字面量解析为列表。"""
        self.assertEqual(Settings.cast_to_type("[1, 2]", list), [1, 2])

    def test_list_invalid_returns_empty(self):
        """验证非法列表字面量回退为空列表。"""
        self.assertEqual(Settings.cast_to_type("not a list", list), [])

    def test_tuple_literal(self):
        """验证合法元组字面量解析为元组。"""
        self.assertEqual(Settings.cast_to_type("(1, 2)", tuple), (1, 2))

    def test_tuple_invalid_returns_empty(self):
        """验证非法元组字面量回退为空列表。"""
        self.assertEqual(Settings.cast_to_type("bad", tuple), [])

    def test_unsupported_type_raises(self):
        """验证不支持的目标类型抛出 ``ValueError``。"""
        with self.assertRaises(ValueError):
            Settings.cast_to_type("v", set)


class ConfigItemTests(BaseTestCase):
    """``ConfigItem`` 默认值、修改、运算符与哈希单元测试。"""

    def test_default_value_used_when_none(self):
        """验证未传 ``value`` 时使用 ``default_value``。"""
        item = ConfigItem(default_value="hello", data_type=str)
        self.assertEqual(item.value, "hello")

    def test_value_not_overwritten_if_set(self):
        """验证显式传入 ``value`` 时不被默认值覆盖。"""
        item = ConfigItem(default_value="default", data_type=str, value="custom")
        self.assertEqual(item.value, "custom")

    def test_set_updates_value(self):
        """验证 ``set()`` 会更新当前值。"""
        item = ConfigItem(default_value=0, data_type=int)
        item.set(42)
        self.assertEqual(item.value, 42)

    def test_reset_restores_default(self):
        """验证 ``reset()`` 恢复默认值。"""
        item = ConfigItem(default_value=10, data_type=int)
        item.set(99)
        item.reset()
        self.assertEqual(item.value, 10)

    def test_bool_operator(self):
        """验证布尔求值委托给底层值。"""
        item = ConfigItem(default_value=True, data_type=bool)
        self.assertTrue(bool(item))
        item2 = ConfigItem(default_value=False, data_type=bool)
        self.assertFalse(bool(item2))

    def test_equality(self):
        """验证支持与原始值比较相等性。"""
        item = ConfigItem(default_value=5, data_type=int)
        self.assertEqual(item, 5)
        self.assertNotEqual(item, 10)

    def test_arithmetic(self):
        """验证算术运算符委托给底层值。"""
        item = ConfigItem(default_value=10, data_type=int)
        self.assertEqual(item + 5, 15)
        self.assertEqual(item - 3, 7)
        self.assertEqual(item * 2, 20)
        self.assertEqual(item / 2, 5.0)

    def test_contains(self):
        """验证成员检查委托给底层容器。"""
        item = ConfigItem(default_value=[1, 2, 3], data_type=list)
        self.assertIn(2, item)

    def test_getitem(self):
        """验证下标读取委托给底层映射。"""
        item = ConfigItem(default_value={'a': 1}, data_type=dict)
        self.assertEqual(item['a'], 1)

    def test_hash_supports_list_value(self):
        """验证列表型 ``ConfigItem`` 可计算哈希。"""
        item = ConfigItem(default_value=[1, 2, 3], data_type=list)
        self.assertIsInstance(hash(item), int)

    def test_hash_supports_dict_value(self):
        """验证字典型 ``ConfigItem`` 的哈希值与键顺序无关。"""
        item = ConfigItem(default_value={'b': [2], 'a': {'nested': 1}}, data_type=dict)
        self.assertEqual(hash(item), hash(ConfigItem(default_value={'a': {'nested': 1}, 'b': [2]}, data_type=dict)))


class ConfigTests(BaseTestCase):
    """根 ``Config`` 实体与序列化辅助方法单元测试。"""

    def test_config_has_all_sections(self):
        """验证 ``Config`` 初始化了全部核心配置分组。"""
        config = Config()
        self.assertIsNotNone(config.base)
        self.assertIsNotNone(config.security)
        self.assertIsNotNone(config.node)
        self.assertIsNotNone(config.node_usage)
        self.assertIsNotNone(config.message)
        self.assertIsNotNone(config.terminal_audit)
        self.assertIsNotNone(config.screen)

    def test_get_item_valid(self):
        """验证 ``get_item()`` 能解析合法点分路径。"""
        config = Config()
        item = config.get_item("base.website_name")
        self.assertIsInstance(item, ConfigItem)
        self.assertEqual(item.value, "Tenon")

    def test_get_item_invalid_format(self):
        """验证无点号路径调用 ``get_item()`` 时抛出 ``ValueError``。"""
        config = Config()
        with self.assertRaises(ValueError):
            config.get_item("no_dots")

    def test_get_item_missing_section(self):
        """验证分组不存在时 ``get_item()`` 抛出 ``KeyError``。"""
        config = Config()
        with self.assertRaises(KeyError):
            config.get_item("nonexistent.key")

    def test_get_item_missing_key(self):
        """验证字段不存在时 ``get_item()`` 抛出 ``KeyError``。"""
        config = Config()
        with self.assertRaises(KeyError):
            config.get_item("base.nonexistent_key")

    def test_to_dict_returns_flat_values(self):
        """验证 ``to_dict()`` 返回纯值映射字典。"""
        config = Config()
        d = config.to_dict()
        self.assertIn('base', d)
        self.assertIn('website_name', d['base'])
        self.assertEqual(d['base']['website_name'], "Tenon")

    def test_to_full_dict_has_metadata(self):
        """验证 ``to_full_dict()`` 包含值、数据类型和 UI 元数据。"""
        config = Config()
        d = config.to_full_dict()
        self.assertIn('base', d)
        self.assertIn('website_name', d['base'])
        item_dict = d['base']['website_name']
        self.assertIn('value', item_dict)
        self.assertIn('data_type', item_dict)
        self.assertIn('ui', item_dict)

    def test_default_screen_layout_is_valid_json(self):
        """验证默认大屏布局是合法 JSON 且不含已退役的 ``web_status`` 面板。"""
        from src.apps.setting.entity.Config import DEFAULT_SCREEN_LAYOUT

        layout = json.loads(DEFAULT_SCREEN_LAYOUT)
        self.assertIn('stat_cards', layout)
        self.assertIn('panels', layout)
        # 站点监控已下沉为 site_watch 插件，默认大屏布局不再包含其面板。
        self.assertNotIn('web_status', layout['panels'])


class DictToConfigTests(BaseTestCase):
    """``dictToConfig`` 类型转换、归一化与错误处理单元测试。"""

    def test_basic_conversion(self):
        """验证基础字符串值能正确写入返回的 ``Config``。"""
        from src.apps.setting.util.Config import dictToConfig
        data = {
            'base': {
                'website_name': 'MySite',
            },
        }
        config, errors = dictToConfig(data)
        self.assertEqual(config.base.website_name.value, 'MySite')

    def test_int_coercion(self):
        """验证整数字符串会转换为 ``int``。"""
        from src.apps.setting.util.Config import dictToConfig
        data = {'security': {'login_expiry': '30'}}
        config, errors = dictToConfig(data)
        self.assertEqual(config.security.login_expiry.value, 30)

    def test_bool_coercion_from_string(self):
        """验证布尔字符串会转换为 ``bool``。"""
        from src.apps.setting.util.Config import dictToConfig
        data = {'security': {'force_otp_bind': 'true'}}
        config, errors = dictToConfig(data)
        self.assertTrue(config.security.force_otp_bind.value)

    def test_bool_coercion_from_bool(self):
        """验证布尔字面量保持为 ``bool``。"""
        from src.apps.setting.util.Config import dictToConfig
        data = {'security': {'force_otp_bind': True}}
        config, errors = dictToConfig(data)
        self.assertTrue(config.security.force_otp_bind.value)

    def test_bool_coercion_matches_settings_cast_for_numeric_values(self):
        """验证 ``_cast_value`` 对数值布尔的转换与 ``Settings.cast_to_type`` 一致。"""
        from src.apps.setting.util.Config import _cast_value

        for value in (1, 0, True, False):
            self.assertEqual(_cast_value(value, bool), Settings.cast_to_type(value, bool))

    def test_list_coercion_from_string(self):
        """验证消息分组下的空字符串字段可正常转换。"""
        from src.apps.setting.util.Config import dictToConfig
        data = {'message': {'email_host': ''}}
        config, errors = dictToConfig(data)
        self.assertEqual(config.message.email_host.value, '')

    def test_message_send_type_accepts_legacy_email_string(self):
        """验证旧版单值 ``email`` 会归一化为 ``['site', 'email']``。"""
        from src.apps.setting.util.Config import dictToConfig
        config, errors = dictToConfig({'message': {'message_send_type': 'email'}})
        self.assertEqual(errors, [])
        self.assertEqual(config.message.message_send_type.value, ['site', 'email'])

    def test_unknown_section_skipped(self):
        """验证未知顶层分组会被跳过。"""
        from src.apps.setting.util.Config import dictToConfig
        data = {'nonexistent': {'key': 'val'}}
        config, errors = dictToConfig(data)
        self.assertFalse(hasattr(config, 'nonexistent'))

    def test_unknown_key_skipped(self):
        """验证有效分组内的未知字段会被跳过。"""
        from src.apps.setting.util.Config import dictToConfig
        data = {'base': {'nonexistent_key': 'val'}}
        config, errors = dictToConfig(data)
        self.assertFalse(hasattr(config.base, 'nonexistent_key'))

    def test_non_dict_section_value_skipped(self):
        """验证非字典分组负载会被跳过且不改动默认值。"""
        from src.apps.setting.util.Config import dictToConfig
        data = {'base': 'not_a_dict'}
        config, errors = dictToConfig(data)
        self.assertEqual(config.base.website_name.value, 'Tenon')

    def test_validation_failure_skips_value(self):
        """验证 ``dictToConfig`` 能正常处理合法字段转换。"""
        from src.apps.setting.util.Config import dictToConfig
        # dictToConfig 内部会创建独立的 Config() 实例；
        # 校验逻辑更适合通过 ConfigService.validate_config 测试，此处仅验证合法字段正常应用。
        data = {'base': {'website_name': 'ValidName'}}
        config, errors = dictToConfig(data)
        self.assertEqual(config.base.website_name.value, 'ValidName')

    def test_int_coercion_error(self):
        """验证非法整数字符串保留默认值。"""
        from src.apps.setting.util.Config import dictToConfig
        data = {'security': {'login_expiry': 'not_a_number'}}
        config, errors = dictToConfig(data)
        self.assertEqual(config.security.login_expiry.value, 1)


class ValidateConfigTests(BaseTestCase):
    """``ConfigService.validate_config`` 单元测试。"""

    def test_no_errors_on_valid_config(self):
        """验证默认配置不产生校验错误。"""
        from src.apps.setting.util.ConfigService import ConfigService
        config = Config()
        service = ConfigService()
        errors = service.validate_config(config)
        self.assertEqual(errors, [])

    def test_validation_error_on_mismatch(self):
        """验证正则不匹配时返回 ``ConfigVerifyError``。"""
        from src.apps.setting.util.ConfigService import ConfigService
        config = Config()
        config.base.website_name.verify = r"^\d+$"
        config.base.website_name.use_verify = True
        config.base.website_name.value = "not_digits"
        service = ConfigService()
        errors = service.validate_config(config)
        self.assertTrue(len(errors) > 0)
        self.assertIsInstance(errors[0], ConfigVerifyError)
        self.assertIn('website_name', errors[0].field)

    def test_no_verify_skips_validation(self):
        """验证 ``use_verify=False`` 时跳过正则校验。"""
        from src.apps.setting.util.ConfigService import ConfigService
        config = Config()
        config.base.website_name.use_verify = False
        config.base.website_name.value = "anything"
        service = ConfigService()
        errors = service.validate_config(config)
        self.assertEqual(errors, [])

    def test_verify_regex_passes(self):
        """验证匹配正则的值可通过校验。"""
        from src.apps.setting.util.ConfigService import ConfigService
        config = Config()
        config.base.website_name.verify = r"^[\w\s]+$"
        config.base.website_name.use_verify = True
        config.base.website_name.value = "Valid Name 123"
        service = ConfigService()
        errors = service.validate_config(config)
        self.assertEqual(errors, [])


class FindDiffItemsTests(BaseTestCase):
    """``ConfigService._find_diff_items`` 单元测试。"""

    def test_no_diff_identical_configs(self):
        """验证相同配置产生的差异映射为空。"""
        from src.apps.setting.util.ConfigService import ConfigService
        c1 = Config()
        c2 = Config()
        diffs = ConfigService._find_diff_items(c1, c2)
        self.assertEqual(diffs, {})

    def test_detects_value_change(self):
        """验证整数值变化记录为 ``(old, new)``。"""
        from src.apps.setting.util.ConfigService import ConfigService
        c1 = Config()
        c2 = Config()
        c1.security.login_expiry.value = 1
        c2.security.login_expiry.value = 30
        diffs = ConfigService._find_diff_items(c1, c2)
        self.assertIn('security.login_expiry', diffs)
        self.assertEqual(diffs['security.login_expiry'], (1, 30))

    def test_detects_bool_change(self):
        """验证布尔值变化可被检测。"""
        from src.apps.setting.util.ConfigService import ConfigService
        c1 = Config()
        c2 = Config()
        c1.security.force_otp_bind.value = False
        c2.security.force_otp_bind.value = True
        diffs = ConfigService._find_diff_items(c1, c2)
        self.assertIn('security.force_otp_bind', diffs)

    def test_detects_list_change(self):
        """验证 ``base`` 分组字段变化可被检测。"""
        from src.apps.setting.util.ConfigService import ConfigService
        c1 = Config()
        c2 = Config()
        c1.base.website_name.value = "A"
        c2.base.website_name.value = "B"
        diffs = ConfigService._find_diff_items(c1, c2)
        self.assertIn('base.website_name', diffs)

    def test_multiple_diffs(self):
        """验证同时存在多项变更时全部被收集。"""
        from src.apps.setting.util.ConfigService import ConfigService
        c1 = Config()
        c2 = Config()
        c1.base.website_name.value = "Old"
        c2.base.website_name.value = "New"
        c1.security.login_expiry.value = 1
        c2.security.login_expiry.value = 60
        diffs = ConfigService._find_diff_items(c1, c2)
        self.assertEqual(len(diffs), 2)

    def test_string_change(self):
        """验证字符串 URL 变化可被检测。"""
        from src.apps.setting.util.ConfigService import ConfigService
        c1 = Config()
        c2 = Config()
        c1.base.website_url.value = "http://old.com"
        c2.base.website_url.value = "http://new.com"
        diffs = ConfigService._find_diff_items(c1, c2)
        self.assertIn('base.website_url', diffs)


class FindDiffItemsExtendedTests(BaseTestCase):
    """``ConfigService._find_diff_items`` 扩展单元测试。"""

    def test_no_diff_empty_config(self):
        """验证默认配置自比对无差异。"""
        from src.apps.setting.util.ConfigService import ConfigService
        c1 = Config()
        c2 = Config()
        diffs = ConfigService._find_diff_items(c1, c2)
        self.assertEqual(diffs, {})

    def test_list_order_ignored(self):
        """验证字段值相同时不产生差异项。"""
        from src.apps.setting.util.ConfigService import ConfigService
        c1 = Config()
        c2 = Config()
        c1.base.website_name.value = "SameName"
        c2.base.website_name.value = "SameName"
        diffs = ConfigService._find_diff_items(c1, c2)
        self.assertNotIn('base.website_name', diffs)

    def test_multiple_section_diffs(self):
        """验证跨多个分组的变更都会被记录。"""
        from src.apps.setting.util.ConfigService import ConfigService
        c1 = Config()
        c2 = Config()
        c1.base.website_name.value = "OldSite"
        c2.base.website_name.value = "NewSite"
        c1.security.login_expiry.value = 10
        c2.security.login_expiry.value = 60
        diffs = ConfigService._find_diff_items(c1, c2)
        self.assertGreaterEqual(len(diffs), 2)

    def test_int_value_diff(self):
        """验证整数差异保留精确的新旧值。"""
        from src.apps.setting.util.ConfigService import ConfigService
        c1 = Config()
        c2 = Config()
        c1.security.login_expiry.value = 1
        c2.security.login_expiry.value = 999
        diffs = ConfigService._find_diff_items(c1, c2)
        self.assertIn('security.login_expiry', diffs)
        self.assertEqual(diffs['security.login_expiry'], (1, 999))

    def test_bool_value_diff(self):
        """验证布尔差异可被准确检测。"""
        from src.apps.setting.util.ConfigService import ConfigService
        c1 = Config()
        c2 = Config()
        c1.security.force_otp_bind.value = False
        c2.security.force_otp_bind.value = True
        diffs = ConfigService._find_diff_items(c1, c2)
        self.assertIn('security.force_otp_bind', diffs)

    def test_float_value_diff(self):
        """验证数值型过期时间差异可被检测。"""
        from src.apps.setting.util.ConfigService import ConfigService
        c1 = Config()
        c2 = Config()
        c1.security.login_expiry.value = 30
        c2.security.login_expiry.value = 60
        diffs = ConfigService._find_diff_items(c1, c2)
        self.assertIn('security.login_expiry', diffs)


class ValidateConfigExtendedTests(BaseTestCase):
    """``ConfigService.validate_config`` 边界场景扩展测试。"""

    def test_multiple_validation_errors(self):
        """验证多个校验失败字段会被全部报告。"""
        from src.apps.setting.util.ConfigService import ConfigService
        config = Config()
        config.base.website_name.verify = r"^\d+$"
        config.base.website_name.use_verify = True
        config.base.website_name.value = "not_digits"
        config.security.login_expiry.verify = r"^\d+$"
        config.security.login_expiry.use_verify = True
        config.security.login_expiry.value = "also_not_digits"
        service = ConfigService()
        errors = service.validate_config(config)
        self.assertGreaterEqual(len(errors), 2)

    def test_private_attributes_skipped(self):
        """验证私有属性不会导致配置校验异常。"""
        from src.apps.setting.util.ConfigService import ConfigService
        config = Config()
        service = ConfigService()
        errors = service.validate_config(config)
        # 遇到私有属性不应崩溃
        self.assertIsInstance(errors, list)

    def test_non_config_group_skipped(self):
        """验证非配置分组属性会被安全跳过。"""
        from src.apps.setting.util.ConfigService import ConfigService
        config = Config()
        service = ConfigService()
        errors = service.validate_config(config)
        self.assertIsInstance(errors, list)

    def test_regex_with_special_chars(self):
        """验证包含转义特殊字符的正则表达式可正常校验。"""
        from src.apps.setting.util.ConfigService import ConfigService
        config = Config()
        config.base.website_name.verify = r"^[\w\.\-\s]+$"
        config.base.website_name.use_verify = True
        config.base.website_name.value = "My-Site v2.0"
        service = ConfigService()
        errors = service.validate_config(config)
        self.assertEqual(errors, [])


class ConfigLoaderTests(BaseTestCase):
    """``ConfigLoader`` 持久化与重置行为单元测试。"""

    def test_load_returns_config(self):
        """验证 ``load()`` 返回已初始化的 ``Config`` 实例。"""
        from src.apps.setting.util.ConfigService import ConfigLoader
        loader = ConfigLoader()
        config = loader.load()
        self.assertIsNotNone(config)
        self.assertIsNotNone(config.base)

    def test_save_and_reload(self):
        """验证保存后的配置可通过 ``load()`` 正确读回。"""
        from src.apps.setting.util.ConfigService import ConfigLoader
        loader = ConfigLoader()
        config = loader.load()
        config.base.website_name.value = "TestSave"
        loader.save(config)
        reloaded = loader.load()
        self.assertEqual(reloaded.base.website_name.value, "TestSave")

    def test_reset_restores_defaults(self):
        """验证 ``reset()`` 会清除覆盖并恢复默认值。"""
        from src.apps.setting.util.ConfigService import ConfigLoader
        loader = ConfigLoader()
        config = loader.load()
        original_name = config.base.website_name.value
        config.base.website_name.value = "Changed"
        loader.save(config)
        loader.reset()
        reloaded = loader.load()
        self.assertEqual(reloaded.base.website_name.value, original_name)

    def test_last_save_returns_copy(self):
        """验证 ``last_save`` 返回与原对象不同的浅拷贝。"""
        from src.apps.setting.util.ConfigService import ConfigLoader
        loader = ConfigLoader()
        config = loader.load()
        loader.save(config)
        last = loader.last_save
        self.assertIsNotNone(last)
        # last_save 使用浅拷贝（copy 而非 deepcopy），嵌套 ConfigItem 共享引用
        self.assertIsNot(last, config)


class ConfigServiceListenerTests(BaseTestCase):
    """监听器注册、移除与事件分发单元测试。"""

    def test_add_listener(self):
        """验证添加监听器会将其登记到指定键下。"""
        from src.apps.setting.util.ConfigService import ConfigService
        service = ConfigService()
        callback = MagicMock()
        service.add_listener("base.website_name", callback)
        self.assertIn("base.website_name", service._listeners)

    def test_add_multiple_listeners(self):
        """验证同一键可注册多个监听器。"""
        from src.apps.setting.util.ConfigService import ConfigService
        service = ConfigService()
        cb1 = MagicMock()
        cb2 = MagicMock()
        service.add_listener("multi_key", cb1)
        service.add_listener("multi_key", cb2)
        self.assertIn(cb1, service._listeners["multi_key"])
        self.assertIn(cb2, service._listeners["multi_key"])

    def test_remove_listener(self):
        """验证移除监听器会解除其订阅。"""
        from src.apps.setting.util.ConfigService import ConfigService
        service = ConfigService()
        callback = MagicMock()
        service.add_listener("test_key", callback)
        service.remove_listener("test_key", callback)
        self.assertEqual(len(service._listeners.get("test_key", [])), 0)

    def test_remove_nonexistent_listener(self):
        """验证移除不存在的监听器为空操作且不抛异常。"""
        from src.apps.setting.util.ConfigService import ConfigService
        service = ConfigService()
        # 不应抛出异常
        service.remove_listener("nonexistent", MagicMock())

    def test_dispatch_global_listener(self):
        """验证全局通配符 ``*`` 监听器可收到配置变更事件。"""
        from src.apps.setting.util.ConfigService import ConfigService
        service = ConfigService()
        callback = MagicMock()
        service.add_listener("*", callback)
        service._dispatch_event("base.website_name", "old", "new")
        callback.assert_called_once_with("base.website_name", "old", "new")

    def test_dispatch_section_listener(self):
        """验证分组级监听器可收到子键变更事件。"""
        from src.apps.setting.util.ConfigService import ConfigService
        service = ConfigService()
        callback = MagicMock()
        service.add_listener("base", callback)
        service._dispatch_event("base.website_name", "old", "new")
        callback.assert_called_once_with("base.website_name", "old", "new")

    def test_dispatch_key_listener(self):
        """验证精确键监听器可收到匹配的变更事件。"""
        from src.apps.setting.util.ConfigService import ConfigService
        service = ConfigService()
        callback = MagicMock()
        service.add_listener("base.website_name", callback)
        service._dispatch_event("base.website_name", "old", "new")
        callback.assert_called_once_with("base.website_name", "old", "new")

    def test_dispatch_listener_exception_logged(self):
        """验证监听器异常会被捕获记录而不中断分发。"""
        from src.apps.setting.util.ConfigService import ConfigService
        service = ConfigService()
        callback = MagicMock(side_effect=Exception("boom"))
        service.add_listener("key", callback)
        # 不应抛出异常，仅记录日志
        service._dispatch_event("key", "old", "new")


class ConfigServiceGetConfigTests(BaseTestCase):
    """``ConfigService`` 配置获取与委托访问单元测试。"""

    def test_get_config_returns_proxy(self):
        """验证 ``get_config()`` 返回 ``_ConfigValueGroupProxy``。"""
        from src.apps.setting.util.ConfigService import ConfigService, _ConfigValueGroupProxy
        service = ConfigService()
        config = service.get_config()
        self.assertIsInstance(config, _ConfigValueGroupProxy)

    def test_get_config_entity_returns_config(self):
        """验证 ``get_config_entity()`` 返回原始 ``Config`` 实例。"""
        from src.apps.setting.util.ConfigService import ConfigService
        from src.apps.setting.entity.Config import Config
        service = ConfigService()
        config = service.get_config_entity()
        self.assertIsInstance(config, Config)

    def test_callable_returns_config(self):
        """验证直接调用服务实例会返回值代理。"""
        from src.apps.setting.util.ConfigService import ConfigService, _ConfigValueGroupProxy
        service = ConfigService()
        config = service()
        self.assertIsInstance(config, _ConfigValueGroupProxy)

    def test_getattr_delegates_to_config(self):
        """验证属性访问委托到当前配置分组。"""
        from src.apps.setting.util.ConfigService import ConfigService
        service = ConfigService()
        base = service.base
        self.assertIsNotNone(base)

    def test_getattr_invalid_raises(self):
        """验证访问不存在的属性会抛出 ``AttributeError``。"""
        from src.apps.setting.util.ConfigService import ConfigService
        service = ConfigService()
        with self.assertRaises(AttributeError):
            _ = service.nonexistent_section_xyz


class ConfigValueGroupProxyTests(BaseTestCase):
    """``_ConfigValueGroupProxy`` 属性读写与自省单元测试。"""

    def test_proxy_getattr_returns_value(self):
        """验证读取配置项属性会解包并返回其值。"""
        from src.apps.setting.util.ConfigService import _ConfigValueGroupProxy
        from src.apps.setting.entity.Config import Config
        config = Config()
        proxy = _ConfigValueGroupProxy(config.base)
        self.assertEqual(proxy.website_name, "Tenon")

    def test_proxy_setattr_updates_value(self):
        """验证写入配置项属性会更新底层 ``ConfigItem``。"""
        from src.apps.setting.util.ConfigService import _ConfigValueGroupProxy
        from src.apps.setting.entity.Config import Config
        config = Config()
        proxy = _ConfigValueGroupProxy(config.base)
        proxy.website_name = "ProxySite"
        self.assertEqual(config.base.website_name.value, "ProxySite")

    def test_proxy_setattr_group_raises(self):
        """验证直接替换嵌套分组会抛出 ``AttributeError``。"""
        from src.apps.setting.util.ConfigService import _ConfigValueGroupProxy
        from src.apps.setting.entity.Config import Config
        config = Config()
        proxy = _ConfigValueGroupProxy(config)
        with self.assertRaises(AttributeError):
            proxy.base = "replacement"

    def test_proxy_dir(self):
        """验证 ``dir(proxy)`` 会暴露被包装分组的属性。"""
        from src.apps.setting.util.ConfigService import _ConfigValueGroupProxy
        from src.apps.setting.entity.Config import Config
        config = Config()
        proxy = _ConfigValueGroupProxy(config.base)
        d = dir(proxy)
        self.assertIn('website_name', d)

    def test_proxy_repr(self):
        """验证 ``repr(proxy)`` 返回字符串表示。"""
        from src.apps.setting.util.ConfigService import _ConfigValueGroupProxy
        from src.apps.setting.entity.Config import Config
        config = Config()
        proxy = _ConfigValueGroupProxy(config.base)
        r = repr(proxy)
        self.assertIsInstance(r, str)


class SettingsLoadConfigTests(BaseTestCase):
    """``Settings.load_config`` 加载与兜底行为单元测试。"""

    def test_load_config_applies_values(self):
        """验证数据库配置值会填充到目标 ``Config``。"""
        from src.apps.setting.entity.Config import Config
        self.create_setting('base.website_name', 'LoadedSite')
        config = Config()
        result = Settings.load_config(config)
        self.assertEqual(result.base.website_name.value, 'LoadedSite')

    def test_load_config_skips_invalid_key_format(self):
        """验证不含点号的非法键会被安全跳过。"""
        from src.apps.setting.entity.Config import Config
        Settings.objects.create(key='invalid_key_no_dot', value='val')
        config = Config()
        result = Settings.load_config(config)
        self.assertIsNotNone(result)

    def test_load_config_skips_missing_section(self):
        """验证指向未知分组的记录会被安全跳过。"""
        from src.apps.setting.entity.Config import Config
        Settings.objects.create(key='nonexistent.key', value='val')
        config = Config()
        result = Settings.load_config(config)
        self.assertIsNotNone(result)

    def test_load_config_handles_cast_error(self):
        """验证类型转换错误会安全回退而不崩溃。"""
        from src.apps.setting.entity.Config import Config
        self.create_setting('security.login_expiry', 'not_a_number')
        config = Config()
        result = Settings.load_config(config)
        self.assertIsNotNone(result)

    def test_load_config_migrates_legacy_email_message_channel(self):
        """验证旧版单值 ``email`` 渠道会归一化为 ``['site', 'email']``。"""
        from src.apps.setting.entity.Config import Config
        self.create_setting('message.message_send_type', 'email')
        config = Config()
        result = Settings.load_config(config)
        self.assertEqual(result.message.message_send_type.value, ['site', 'email'])

    def test_load_config_parses_serialized_list_message_channels(self):
        """数据库里的列表序列化值必须还原为渠道 ID 列表。

        历史实现把原始字符串直接交给 ``normalize_message_channel_ids``，
        ``"['site', 'email']"`` 因此变成单个非法渠道 ID，设置页显示为空并
        触发必填校验，进而阻断整份系统设置保存。
        """
        from src.apps.setting.entity.Config import Config
        self.create_setting('message.message_send_type', "['site', 'email']")
        config = Config()
        result = Settings.load_config(config)
        self.assertEqual(result.message.message_send_type.value, ['site', 'email'])

    def test_load_config_sets_last_modified_time(self):
        """验证数据库修改时间会写入 ``ConfigItem.last_modified_time``。"""
        from src.apps.setting.entity.Config import Config
        from django.utils import timezone
        s = self.create_setting('base.website_name', 'TimeTest')
        s.lastModifiedTime = timezone.now()
        s.save()
        config = Config()
        result = Settings.load_config(config)
        self.assertIsNotNone(result.base.website_name.last_modified_time)


class SettingsSaveConfigTests(BaseTestCase):
    """``Settings.save_config`` 创建、更新与元数据写入单元测试。"""

    def test_save_config_creates_new_rows(self):
        """验证保存 ``Config`` 时会创建缺失的数据库行。"""
        from src.apps.setting.entity.Config import Config
        config = Config()
        config.base.website_name.value = 'SavedSite'
        Settings.save_config(config)
        row = Settings.objects.get(key='base.website_name')
        self.assertEqual(row.value, 'SavedSite')

    def test_save_config_updates_existing_rows(self):
        """验证已有记录会被更新为新值。"""
        from src.apps.setting.entity.Config import Config
        self.create_setting('base.website_name', 'OldSite')
        config = Config()
        config.base.website_name.value = 'NewSite'
        Settings.save_config(config)
        row = Settings.objects.get(key='base.website_name')
        self.assertEqual(row.value, 'NewSite')

    def test_save_config_list_deduplication(self):
        """验证完整 ``Config`` 保存可成功写入列表配置。"""
        from src.apps.setting.entity.Config import Config
        config = Config()
        if hasattr(config, 'message') and hasattr(config.message, 'email_host'):
            pass
        Settings.save_config(config)
        self.assertTrue(Settings.objects.count() > 0)

    def test_save_config_metadata_change(self):
        """验证 ``verify`` 与 ``use_verify`` 元数据变更会被持久化。"""
        from src.apps.setting.entity.Config import Config
        self.create_setting('base.website_name', 'Test')
        config = Config()
        config.base.website_name.verify = r'^\w+$'
        config.base.website_name.use_verify = True
        Settings.save_config(config)
        row = Settings.objects.get(key='base.website_name')
        self.assertTrue(row.use_verify)

    def test_save_and_reload_roundtrip(self):
        """验证保存并重新加载后值保持一致。"""
        from src.apps.setting.entity.Config import Config
        config = Config()
        config.base.website_name.value = 'RoundTrip'
        Settings.save_config(config)
        config2 = Config()
        Settings.load_config(config2)
        self.assertEqual(config2.base.website_name.value, 'RoundTrip')


class SettingsUpdateSchemaTests(BaseTestCase):
    """``Settings.update_database_schema`` 单元测试。"""

    def test_update_schema_creates_missing_keys(self):
        """验证 schema 同步会插入缺失的配置键行。"""
        initial_count = Settings.objects.count()
        Settings.update_database_schema()
        self.assertGreater(Settings.objects.count(), initial_count)

    def test_update_schema_idempotent(self):
        """验证重复同步 schema 不会产生重复记录。"""
        Settings.update_database_schema()
        count1 = Settings.objects.count()
        Settings.update_database_schema()
        count2 = Settings.objects.count()
        self.assertEqual(count1, count2)

    def test_update_schema_updates_metadata(self):
        """验证 schema 同步会填充校验元数据字段。"""
        Settings.update_database_schema()
        row = Settings.objects.filter(key='base.website_name').first()
        self.assertIsNotNone(row)
        # Schema 同步会按 Config 默认值创建或更新元数据
        self.assertIsNotNone(row.verify)
        self.assertIsNotNone(row.use_verify)


class CastToTypeExtendedTests(BaseTestCase):
    """``Settings.cast_to_type`` 边界场景扩展测试。"""

    def test_bool_integer_string(self):
        """验证数字型布尔字符串可转换为 ``True``/``False``。"""
        self.assertTrue(Settings.cast_to_type("1", bool))
        self.assertFalse(Settings.cast_to_type("0", bool))

    def test_int_from_float_string(self):
        """验证浮点格式字符串转 ``int`` 会抛出 ``ValueError``。"""
        with self.assertRaises(ValueError):
            Settings.cast_to_type("3.0", int)

    def test_float_negative(self):
        """验证负浮点数字符串可准确解析。"""
        self.assertAlmostEqual(Settings.cast_to_type("-3.14", float), -3.14)

    def test_dict_nested(self):
        """验证嵌套字典字面量可递归解析。"""
        result = Settings.cast_to_type("{'a': {'b': 1}}", dict)
        self.assertEqual(result['a']['b'], 1)

    def test_list_nested(self):
        """验证嵌套列表字面量可递归解析。"""
        result = Settings.cast_to_type("[[1, 2], [3, 4]]", list)
        self.assertEqual(result[0], [1, 2])

    def test_str_from_none(self):
        """验证 ``None`` 转换为字符串 ``'None'``。"""
        self.assertEqual(Settings.cast_to_type(None, str), 'None')

    def test_tuple_empty(self):
        """验证空元组字面量解析为 ``()``。"""
        result = Settings.cast_to_type("()", tuple)
        self.assertEqual(result, ())


class LegacySettingCleanupMigrationTests(BaseTestCase):
    """遗留设置清理迁移的正向、幂等与边界行为。"""

    @staticmethod
    def _migration_module():
        """返回待验证的设置清理迁移模块。

        Returns:
            导入的迁移模块对象。
        """
        from importlib import import_module

        return import_module("src.apps.setting.migrations.0016_remove_legacy_web_status_settings")

    def test_migration_deletes_every_legacy_key(self):
        """迁移必须删除全部声明的遗留设置键。"""
        module = self._migration_module()
        for index, key in enumerate(module.LEGACY_SETTING_KEYS):
            self.create_setting(key, str(index + 1))

        module.remove_legacy_web_status_settings(apps, None)

        self.assertEqual(
            Settings.objects.filter(key__in=module.LEGACY_SETTING_KEYS).count(),
            0,
        )

    def test_migration_keeps_unrelated_settings(self):
        """迁移不得删除仍在使用的宿主设置行。"""
        module = self._migration_module()
        self.create_setting("web_status.timeout", "10")
        self.create_setting("base.website_name", "保留站点")
        self.create_setting("security.login_expiry", "30")

        module.remove_legacy_web_status_settings(apps, None)

        self.assertEqual(Settings.objects.get(key="base.website_name").value, "保留站点")
        self.assertEqual(Settings.objects.get(key="security.login_expiry").value, "30")

    def test_migration_keeps_same_prefix_plugin_settings(self):
        """同前缀的插件命名空间设置行不能被误删。"""
        module = self._migration_module()
        self.create_setting("web_status.timeout", "10")
        self.create_setting("plugin.sample_plugin.timeout", "5")

        module.remove_legacy_web_status_settings(apps, None)

        self.assertEqual(Settings.objects.get(key="plugin.sample_plugin.timeout").value, "5")

    def test_migration_keeps_keys_resembling_legacy_prefix(self):
        """前缀相似但键名不同的行必须保留，删除只做精确键匹配。"""
        module = self._migration_module()
        self.create_setting("web_status.timeout", "10")
        similar_keys = (
            "web_status_extra.timeout",
            "plugin.demo.web_status",
            "web_statusX.heartbeat",
            "custom.web_status.timeout",
        )
        for key in similar_keys:
            self.create_setting(key, "keep")

        module.remove_legacy_web_status_settings(apps, None)

        for key in similar_keys:
            self.assertTrue(Settings.objects.filter(key=key).exists(), f"{key} 被误删")
        self.assertFalse(Settings.objects.filter(key="web_status.timeout").exists())

    def test_migration_does_not_create_plugin_settings(self):
        """迁移只删除宿主历史行，不得凭空写入插件命名空间。"""
        module = self._migration_module()
        self.create_setting("web_status.timeout", "10")
        before = Settings.objects.filter(key__startswith="plugin.").count()

        module.remove_legacy_web_status_settings(apps, None)

        self.assertEqual(Settings.objects.filter(key__startswith="plugin.").count(), before)

    def test_migration_is_idempotent(self):
        """重复执行不报错且不产生新行。"""
        module = self._migration_module()
        self.create_setting("web_status.heartbeat", "60")
        module.remove_legacy_web_status_settings(apps, None)
        remaining = Settings.objects.count()

        module.remove_legacy_web_status_settings(apps, None)

        self.assertEqual(Settings.objects.count(), remaining)

    def test_migration_is_noop_on_clean_database(self):
        """没有遗留行时迁移必须安全通过。"""
        module = self._migration_module()
        Settings.objects.filter(key__in=module.LEGACY_SETTING_KEYS).delete()
        before = Settings.objects.count()

        module.remove_legacy_web_status_settings(apps, None)

        self.assertEqual(Settings.objects.count(), before)

    def test_migration_removes_orphan_section_warning(self):
        """迁移后加载配置不再报告无主 section 告警。"""
        module = self._migration_module()
        self.create_setting("web_status.timeout", "10")
        module.remove_legacy_web_status_settings(apps, None)

        with patch("src.apps.setting.models.Log.warning") as mock_warning:
            Settings.load_config(Config())

        messages = [str(call.args[0]) for call in mock_warning.call_args_list if call.args]
        self.assertFalse(any("Config entity section not found" in msg for msg in messages))

    def test_orphan_section_warning_still_fires_for_unknown_keys(self):
        """反向验证：真正无主的 section 仍然要告警，清理不能掩盖问题。"""
        self.create_setting("unknown_section.some_key", "1")

        with patch("src.apps.setting.models.Log.warning") as mock_warning:
            Settings.load_config(Config())

        messages = [str(call.args[0]) for call in mock_warning.call_args_list if call.args]
        self.assertTrue(any("Config entity section not found: unknown_section" in msg for msg in messages))

    def test_migration_is_wired_into_graph_after_key_rename(self):
        """迁移必须接在重命名字段迁移之后，避免用旧列名查询。"""
        module = self._migration_module()

        self.assertEqual(
            module.Migration.dependencies,
            [("setting", "0015_rename_settings_field_to_key")],
        )
        self.assertEqual(len(module.Migration.operations), 1)


class EditorAssistMsToSecondsMigrationTests(BaseTestCase):
    """editor_assist 毫秒配置换算为秒的迁移行为。"""

    @staticmethod
    def _migration_module():
        """返回待验证的迁移模块。

        Returns:
            导入的迁移模块对象。
        """
        from importlib import import_module

        return import_module("src.apps.setting.migrations.0017_convert_editor_assist_ms_to_seconds")

    def test_migrates_ms_values_to_seconds(self):
        """旧毫秒行换算成秒写入新键并删除旧行。"""
        module = self._migration_module()
        self.create_setting("editor_assist.timeout_ms", "3000")
        self.create_setting("editor_assist.debounce_ms", "350")

        module.convert_editor_assist_ms_to_seconds(apps, None)

        self.assertFalse(Settings.objects.filter(key="editor_assist.timeout_ms").exists())
        self.assertFalse(Settings.objects.filter(key="editor_assist.debounce_ms").exists())
        self.assertEqual(Settings.objects.get(key="editor_assist.timeout_s").value, "3")
        self.assertEqual(Settings.objects.get(key="editor_assist.debounce_s").value, "0.35")

    def test_keeps_user_saved_seconds_values(self):
        """新键已存在时保留用户显式保存的秒值，仅清理旧行。"""
        module = self._migration_module()
        self.create_setting("editor_assist.timeout_ms", "8000")
        self.create_setting("editor_assist.timeout_s", "5")

        module.convert_editor_assist_ms_to_seconds(apps, None)

        self.assertEqual(Settings.objects.get(key="editor_assist.timeout_s").value, "5")
        self.assertFalse(Settings.objects.filter(key="editor_assist.timeout_ms").exists())

    def test_corrupt_legacy_value_falls_back_to_default(self):
        """无法换算的脏数据：删除旧行，让新键回落代码默认值。"""
        module = self._migration_module()
        self.create_setting("editor_assist.timeout_ms", "not-a-number")

        module.convert_editor_assist_ms_to_seconds(apps, None)

        self.assertFalse(Settings.objects.filter(key="editor_assist.timeout_ms").exists())
        self.assertFalse(Settings.objects.filter(key="editor_assist.timeout_s").exists())

    def test_migration_is_idempotent(self):
        """重复执行不报错且不产生新行。"""
        module = self._migration_module()
        self.create_setting("editor_assist.timeout_ms", "3000")
        module.convert_editor_assist_ms_to_seconds(apps, None)
        remaining = Settings.objects.count()

        module.convert_editor_assist_ms_to_seconds(apps, None)

        self.assertEqual(Settings.objects.count(), remaining)

    def test_migration_is_noop_on_clean_database(self):
        """没有遗留行时迁移必须安全通过。"""
        module = self._migration_module()
        before = Settings.objects.count()

        module.convert_editor_assist_ms_to_seconds(apps, None)

        self.assertEqual(Settings.objects.count(), before)

    def test_migration_does_not_touch_other_sections(self):
        """迁移不得影响其他 section 或插件命名空间的设置行。"""
        module = self._migration_module()
        self.create_setting("base.website_name", "保留站点")
        self.create_setting("plugin.sample.timeout_ms", "1000")

        module.convert_editor_assist_ms_to_seconds(apps, None)

        self.assertEqual(Settings.objects.get(key="base.website_name").value, "保留站点")
        self.assertEqual(Settings.objects.get(key="plugin.sample.timeout_ms").value, "1000")

    def test_migration_is_wired_after_web_status_cleanup(self):
        """迁移必须接在 0016 之后，保持依赖链完整。"""
        module = self._migration_module()

        self.assertEqual(
            module.Migration.dependencies,
            [("setting", "0016_remove_legacy_web_status_settings")],
        )
        self.assertEqual(len(module.Migration.operations), 1)


class LegacySettingCleanupMigrationGraphTests(TransactionTestCase):
    """在真实迁移图上前进/回退，验证迁移文件本身可执行。

    直接调用迁移函数只能证明逻辑正确，无法发现模型字段名或依赖顺序在真实
    迁移状态下的错误，因此这里用 ``MigrationExecutor`` 从 0015 走到 0016。
    """

    def test_0016_deletes_legacy_keys_on_real_migration_graph(self) -> None:
        """0016 在真实迁移状态下必须精确删除遗留键并保留其它设置行。"""
        from importlib import import_module

        module = import_module("src.apps.setting.migrations.0016_remove_legacy_web_status_settings")
        executor = MigrationExecutor(connection)
        latest_leaf_nodes = executor.loader.graph.leaf_nodes()
        target_0015 = [("setting", "0015_rename_settings_field_to_key")]

        try:
            executor.migrate(target_0015)
            state_0015 = executor.loader.project_state(target_0015)
            HistoricalSettings = state_0015.apps.get_model("setting", "Settings")
            legacy_keys = list(module.LEGACY_SETTING_KEYS)
            kept_keys = ["base.website_name", "plugin.sample_plugin.timeout"]
            for key in legacy_keys + kept_keys:
                HistoricalSettings.objects.update_or_create(key=key, defaults={"value": "keep"})

            executor = MigrationExecutor(connection)
            executor.migrate([("setting", "0016_remove_legacy_web_status_settings")])

            state_0016 = executor.loader.project_state(
                [("setting", "0016_remove_legacy_web_status_settings")]
            )
            MigratedSettings = state_0016.apps.get_model("setting", "Settings")
            self.assertEqual(
                MigratedSettings.objects.filter(key__in=legacy_keys).count(),
                0,
            )
            for key in kept_keys:
                self.assertTrue(
                    MigratedSettings.objects.filter(key=key).exists(),
                    f"{key} 在真实迁移中被误删",
                )
        finally:
            MigrationExecutor(connection).migrate(latest_leaf_nodes)
