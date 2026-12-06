"""LLM 模块的 Django App 配置。

`apps/core/llm` 同时承载两件事：
- 连接器注册表（`registry`，内存态，无 ORM 模型）
- 供应商配置（`models`，宿主级 ORM 模型）

label 显式设为 ``core_llm``，避免与其它名为 ``llm`` 的 app 冲突，
也让迁移文件落在本模块自己的 migrations 目录下。
"""
from django.apps import AppConfig


class LLMAppConfig(AppConfig):
    """LLM 连接器与供应商配置。"""

    default_auto_field = "django.db.models.BigAutoField"
    name = "src.apps.core.llm"
    label = "core_llm"
    verbose_name = "LLM 连接器与供应商"
