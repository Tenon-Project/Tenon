"""插件 SDK 服务接口包。

提供给插件调用的稳定核心服务接口。新插件使用
``from src.plugin_sdk.services import approval, llm, captcha, oauth2, two_factor`` 调用，
不再使用 ``call_plugin_api('approval-core', ...)`` 或
``call_plugin_api('llm-core', ...)``。旧插件可以通过
（旧 ``pluginsdk.services`` 已移除，迁移工具会自动重写为本路径。）
"""
from src.plugin_sdk.services import approval, captcha, llm, oauth2, two_factor  # noqa: E402

__all__ = ["approval", "captcha", "llm", "oauth2", "two_factor"]
