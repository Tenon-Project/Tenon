"""LLM 供应商的宿主级 ORM 模型。

把供应商（模型服务端点）从插件私有配置上提为宿主的全局能力：
- 一个供应商 = 一个端点 + 一份加密凭据 + 一组模型目录条目
- 补全、终端审计、Agent 对话等所有 LLM 调用方共用同一份配置
- 凭据只以加密值 + 引用形式存在，任何序列化路径都不返回明文

表名前缀 core_llm_，使用标准 Django 迁移管理。
"""
from __future__ import annotations

import uuid as _uuid

from django.db import models
from django.utils import timezone


class LLMProvider(models.Model):
    """一个模型服务供应商实例。

    与「连接器」的区别：连接器（`ConnectorRegistry` 里注册的
    `openai-compatible` / `openai-responses` / `anthropic-compatible`）描述
    **协议能力**，由插件声明；本模型描述**具体的一份部署配置**，即协议 +
    端点 + 凭据 + 模型清单。多个供应商可以共用同一种协议。
    """

    id = models.UUIDField(primary_key=True, default=_uuid.uuid4, editable=False)
    provider_key = models.CharField("供应商标识", max_length=100, unique=True)
    display_name = models.CharField("显示名称", max_length=200, default="")
    #: 协议连接器 id（对应 ConnectorRegistry 里的 connector id），
    #: 例如 openai-compatible / openai-responses / anthropic-compatible。
    connector_id = models.CharField("协议连接器", max_length=100)
    base_url = models.CharField("API 地址", max_length=500, default="")
    #: 指向 LLMProviderSecret 的引用键；空表示尚未配置凭据。
    secret_key = models.CharField("凭据键", max_length=160, default="")
    is_default = models.BooleanField("设为默认", default=False)
    enabled = models.BooleanField("启用", default=True)
    #: 模型目录：[{id,name,display_name,context_window,max_output_tokens,
    #: input_types,supports_tools,enabled}]，顺序即展示顺序。
    #: 注意：字段名不能叫 ``models``——它会遮蔽 django.db 的 models 模块。
    model_catalog = models.JSONField("模型目录", default=list, blank=True)
    #: 其它非敏感配置（限流上限、超时覆盖、备注等）。
    limits = models.JSONField("运行限制", default=dict, blank=True)
    version = models.PositiveIntegerField("版本", default=1)
    idempotency_key = models.CharField("幂等键", max_length=128, null=True, blank=True, unique=True)
    created_at = models.DateTimeField("创建时间", auto_now_add=True)
    updated_at = models.DateTimeField("更新时间", auto_now=True)

    class Meta:
        db_table = "core_llm_provider"
        db_table_comment = "LLM 供应商（宿主级模型服务配置）"
        ordering = ["id"]
        constraints = [
            # 同一时刻只允许一个默认供应商：部分唯一索引 + 应用层事务内切换。
            models.UniqueConstraint(
                fields=["is_default"],
                condition=models.Q(is_default=True),
                name="uniq_core_llm_provider_single_default",
            ),
        ]

    def __str__(self) -> str:
        """返回供应商的可读字符串（显示名或标识 + 协议连接器）。"""
        return f"{self.display_name or self.provider_key} ({self.connector_id})"

    @property
    def has_secret(self) -> bool:
        """是否已配置凭据（只表达存在性，不泄露内容）。"""
        return bool(self.secret_key)

    def enabled_models(self) -> list[dict]:
        """返回已启用的模型目录条目，顺序保持不变。"""
        return [
            item for item in (self.model_catalog or [])
            if isinstance(item, dict) and item.get("enabled", True)
        ]

    def model_entry(self, name: str) -> dict | None:
        """按模型名查找目录条目。"""
        target = str(name or "").strip()
        if not target:
            return None
        for item in self.model_catalog or []:
            if isinstance(item, dict) and str(item.get("name") or "").strip() == target:
                return item
        return None

    def default_model_name(self) -> str:
        """供应商未显式指定模型时使用的模型名：目录首个启用项。"""
        for item in self.enabled_models():
            name = str(item.get("name") or "").strip()
            if name:
                return name
        return ""

    def touch_version(self) -> None:
        """递增版本号并刷新更新时间（乐观并发用）。"""
        self.version = int(self.version or 0) + 1
        self.updated_at = timezone.now()


class LLMProviderSecret(models.Model):
    """供应商凭据。

    独立成表而不是复用 `PluginSecret`：后者强制绑定某个插件，而供应商是
    宿主级能力，不属于任何插件。加密沿用同一套 SecretService，因此密钥
    轮换、指纹校验、审计脱敏的行为与插件密钥一致。
    """

    id = models.UUIDField(primary_key=True, default=_uuid.uuid4, editable=False)
    provider_key = models.CharField("供应商标识", max_length=100, unique=True)
    encrypted_value = models.TextField("加密值")
    key_version = models.PositiveIntegerField("密钥版本", default=0)
    value_fingerprint = models.CharField("明文指纹", max_length=64, blank=True, default="")
    created_by = models.ForeignKey(
        "user_manager.User",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="+",
        db_column="created_by_id",
        verbose_name="创建人",
    )
    updated_by = models.ForeignKey(
        "user_manager.User",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="+",
        db_column="updated_by_id",
        verbose_name="更新人",
    )
    created_at = models.DateTimeField("创建时间", auto_now_add=True)
    updated_at = models.DateTimeField("更新时间", auto_now=True)

    class Meta:
        db_table = "core_llm_provider_secret"
        db_table_comment = "LLM 供应商凭据（宿主级加密存储）"
        ordering = ["id"]

    def __str__(self) -> str:
        """返回凭据的可读字符串（不泄露内容）。"""
        return f"secret:{self.provider_key}"


class LLMModelGrant(models.Model):
    """角色 ↔ 供应商/模型的使用授权。

    空表时全部授权用户可用全部模型（升级兼容）；一旦存在任何授权记录，
    未被授权覆盖的「角色 + 供应商/模型」组合即拒绝。``model_name`` 为空串
    表示授权该供应商下的全部模型。超管不受限制。
    """

    id = models.BigAutoField(primary_key=True)
    role = models.ForeignKey(
        "permission_manager.PermissionGroup",
        on_delete=models.CASCADE,
        related_name="llm_model_grants",
        verbose_name="角色",
    )
    provider_key = models.CharField("供应商标识", max_length=100)
    model_name = models.CharField("模型名（空表示整个供应商）", max_length=200, blank=True, default="")
    created_by = models.ForeignKey(
        "user_manager.User",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="+",
        db_column="created_by_id",
        verbose_name="创建人",
    )
    created_at = models.DateTimeField("创建时间", auto_now_add=True)

    class Meta:
        db_table = "core_llm_model_grant"
        db_table_comment = "角色使用供应商/模型的授权"
        ordering = ["id"]
        constraints = [
            models.UniqueConstraint(
                fields=["role", "provider_key", "model_name"],
                name="uniq_llm_model_grant_scope",
            ),
        ]

    def __str__(self) -> str:
        """返回授权的可读字符串（角色 + 供应商 + 模型）。"""
        return f"grant:{self.role_id}:{self.provider_key}:{self.model_name or '*'}"
