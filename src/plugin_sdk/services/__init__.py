"""插件 SDK 服务接口包。

提供给插件调用的稳定核心服务接口。新插件使用
``from src.plugin_sdk.services import llm, captcha, oauth2, two_factor`` 调用。
审批改为 Guard：插件委托使用 ``ctx.approval_execution``，插件自有业务审批
使用 ``ctx.business_approval``（``plugin:<id>/<kind>`` Guard 类型）。
"""
from src.plugin_sdk.services import (  # noqa: E402
    business_approval,
    captcha,
    llm,
    oauth2,
    two_factor,
)

__all__ = ["business_approval", "captcha", "llm", "oauth2", "two_factor"]
