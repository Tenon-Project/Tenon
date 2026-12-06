from django.apps import AppConfig


class ApprovalAppConfig(AppConfig):
    """核心审批模块。

    ready() 中触发 worker handler 注册（通过导入 tasks 模块）。
    """

    name = "src.apps.core.approval"
    label = "core_approval"
    verbose_name = "审批工作流"

    def ready(self) -> None:
        # 触发 task_handler 装饰器注册 worker handler
        from src.apps.core.approval import tasks  # noqa: F401
