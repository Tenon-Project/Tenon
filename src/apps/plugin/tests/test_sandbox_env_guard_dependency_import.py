"""沙箱环境变量守卫对第三方依赖 import 期副作用的豁免（E38 回归）。

E38：插件注册 worker handler 期间首次 import numpy，numpy 模块体在导入时
写 ``OPENBLAS_MAIN_FREE`` 环境变量，撞 env 守卫的 PermissionError，导致
training-core 整段注册中断、12 个 handler 静默丢失（调度/治理/HPO 全失效）。

守卫契约：插件自身代码（``plugins.*`` 模块帧）修改环境变量必须被拒绝；
处于已授权第三方依赖的模块导入执行栈时的写入/删除归属于依赖的导入执行，
必须放行——否则任何带 import 期副作用的授权依赖都会打断插件加载。
"""
from __future__ import annotations

import os
import types

from src.apps.plugin.core import sandbox as sbx

_PLUGIN_ID = 'env-guard-dep-test'
_ENV_KEY = 'SM_E38_TEST_ENV_KEY'


def _dependency_module() -> types.ModuleType:
    """构造模拟第三方依赖模块导入执行的模块帧。"""
    return types.ModuleType('testdep._core')


def _plugin_module() -> types.ModuleType:
    """构造模拟插件自身代码的模块帧。"""
    return types.ModuleType(f'plugins.{_PLUGIN_ID}.backend')


class TestSandboxEnvGuardDependencyImport:
    """env 守卫：放行授权依赖 import 期写入，拒绝插件自身代码写入。"""

    def setup_method(self):
        self._delegate = self._install_guard()
        self._delegate.pop(_ENV_KEY, None)

    def teardown_method(self):
        self._delegate.pop(_ENV_KEY, None)

    def _install_guard(self) -> dict:
        """确保 ``os.environ`` 已由守卫补丁包上代理（单层），返回底层真实 dict。

        补丁安装全局幂等：重复安装不会二次包装（二次包装会让内层代理的
        调用方帧变成沙箱自身帧而被 fail-closed 拒绝）。安装后 ``os.environ``
        为单层代理，插件上下文之外完全透明，与生产 worker/panel 进程状态
        一致，无需还原。
        """
        sbx._install_runtime_guard_patches()
        assert isinstance(os.environ, sbx._RuntimeGuardEnvironment)
        return os.environ._delegate

    def teardown(self):
        if getattr(self, '_restore_environ', None) is not None:
            os.environ = self._restore_environ

    def _plugin_context(self):
        return sbx.enter_plugin_context(
            _PLUGIN_ID,
            permissions=['package.import'],
            plugin_dir='/tmp',
        )

    def test_dependency_module_env_write_allowed(self):
        """授权第三方依赖模块体内写环境变量必须放行（numpy OPENBLAS 场景）。"""
        with sbx.runtime_guard():
            token = self._plugin_context()
            try:
                module = _dependency_module()
                exec(f"import os\nos.environ['{_ENV_KEY}'] = '1'", module.__dict__)
                assert self._delegate[_ENV_KEY] == '1'
            finally:
                sbx.exit_plugin_context(token)

    def test_dependency_module_env_delete_allowed(self):
        """授权第三方依赖模块体内删环境变量必须放行。"""
        self._delegate[_ENV_KEY] = '1'
        with sbx.runtime_guard():
            token = self._plugin_context()
            try:
                module = _dependency_module()
                exec(f"import os\ndel os.environ['{_ENV_KEY}']", module.__dict__)
                assert _ENV_KEY not in self._delegate
            finally:
                sbx.exit_plugin_context(token)

    def test_plugin_code_env_write_denied(self):
        """插件自身模块帧写环境变量仍必须被拒绝。"""
        with sbx.runtime_guard():
            token = self._plugin_context()
            try:
                module = _plugin_module()
                try:
                    exec(f"import os\nos.environ['{_ENV_KEY}'] = '1'", module.__dict__)
                    raise AssertionError('插件自身代码写环境变量未被拒绝')
                except PermissionError:
                    pass
                assert _ENV_KEY not in self._delegate
            finally:
                sbx.exit_plugin_context(token)

    def test_plugin_code_env_delete_denied(self):
        """插件自身模块帧删环境变量仍必须被拒绝。"""
        self._delegate[_ENV_KEY] = '1'
        with sbx.runtime_guard():
            token = self._plugin_context()
            try:
                module = _plugin_module()
                try:
                    exec(f"import os\ndel os.environ['{_ENV_KEY}']", module.__dict__)
                    raise AssertionError('插件自身代码删环境变量未被拒绝')
                except PermissionError:
                    pass
                assert self._delegate[_ENV_KEY] == '1'
            finally:
                sbx.exit_plugin_context(token)

    def test_env_write_without_plugin_context_is_transparent(self):
        """插件上下文之外守卫完全透明，宿主代码读写环境不受影响。"""
        os.environ[_ENV_KEY] = '1'
        assert self._delegate[_ENV_KEY] == '1'
        del os.environ[_ENV_KEY]
        assert _ENV_KEY not in self._delegate

    def test_env_write_without_package_import_permission_denied(self):
        """无 package.import 权限的插件上下文内，依赖帧写入同样被拒绝。"""
        with sbx.runtime_guard():
            token = sbx.enter_plugin_context(_PLUGIN_ID, permissions=[])
            try:
                module = _dependency_module()
                try:
                    exec(f"import os\nos.environ['{_ENV_KEY}'] = '1'", module.__dict__)
                    raise AssertionError('无 import 权限时依赖帧写环境变量未被拒绝')
                except PermissionError:
                    pass
                assert _ENV_KEY not in self._delegate
            finally:
                sbx.exit_plugin_context(token)
