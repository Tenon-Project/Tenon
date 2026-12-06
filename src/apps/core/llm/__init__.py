"""LLM 连接器核心模块。

将原 plugins/llm-core 迁移为系统平台能力。
- registry: 连接器注册表（内存态，无 ORM 模型）
- views: DRF 视图（connectors, models 端点）
- manifest: ModuleManifest
"""
