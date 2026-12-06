"""scm-gitea 插件测试包。

多个测试模块用相对导入共享同一份密钥与控制面夹具
（``from .test_deploy_key_control_plane import ...``），因此本目录必须是
真正的包，不能退化为命名空间目录——否则 pytest 在合并运行多个插件测试时
会把 ``tests/`` 当作命名空间根，相对导入失去父包。
"""
