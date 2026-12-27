"""外部 API 凭据与高危工具授权模型。

表前缀 ``api_key_``，Django 迁移管理。

安全口径（发布阻断项）：
- 明文 Key 只在创建/轮换响应中一次性返回；数据库只存 SHA-256 哈希与展示
  前缀，任何 API / 审计 / 日志路径不得输出明文。
- ``ToolGrant`` 是短效（TTL）授权凭据：``consumed_at`` 非空即失效（单次
  用途），``expires_at`` 过期即失效；工具体校验路径必须两者都查（失败
  关闭）。
- 吊销（``is_active=False``）通过 ``version`` 递增使凭据缓存实时失效：
  缓存命中后必须复核 version，防止 60s 缓存窗内已吊销 Key 继续可用。
"""
from __future__ import annotations

import uuid as _uuid
from datetime import datetime
from typing import ClassVar

from django.db import models
from django.utils import timezone


class _RiskMax:
    """API Key 可授权的最高工具风险档。

    与 ``apps.agent.tools.base.RiskLevel`` 同档但独立：凭据层不 import
    agent 域（依赖方向是 mcp/agent → core.api_key）。
    """

    READ = "read"
    WRITE = "write"
    DANGER = "danger"
    SYSTEM = "system"

    ALL: ClassVar[tuple[str, ...]] = (READ, WRITE, DANGER, SYSTEM)
    ORDER: ClassVar[tuple[str, ...]] = (READ, WRITE, DANGER, SYSTEM)

    CHOICES = (
        (READ, "只读"),
        (WRITE, "读写"),
        (DANGER, "危险（需 Step-up / 2FA）"),
        (SYSTEM, "系统级（需 Step-up / 2FA + TOTP）"),
    )

    @classmethod
    def level(cls, value: str) -> int:
        """档位序号（越大越危险）；未知值失败关闭为最低档。"""
        try:
            return cls.ORDER.index(str(value).strip().lower())
        except ValueError:
            return -1


class _GrantKind:
    """授权凭据签发方式。MCP 通道只能消费 step_up，其他通道只能消费
    two_factor；跨通道混用在工具体校验时被拒绝。"""

    STEP_UP = "step_up"
    TWO_FACTOR = "two_factor"

    ALL: ClassVar[tuple[str, ...]] = (STEP_UP, TWO_FACTOR)
    CHOICES = (
        (STEP_UP, "MCP Step-up 授权（OAuth consent + 2FA）"),
        (TWO_FACTOR, "2FA 码授权（管理 / CLI 通道）"),
    )


#: Grant 有效期（秒）。短效是有意的：step-up token 与 two_factor grant
#: 都只覆盖一次工具执行窗口，过期即重新走 consent / 重新输 2FA 码。
GRANT_TTL_SECONDS: ClassVar[int] = 10 * 60


class ApiKey(models.Model):
    """外部 API 凭据（OAuth client 身份）。

    ``subject_user`` 是**执行主体**：凭据签发的所有 token / grant / 工具
    执行都以该用户身份过滤数据与校验权限；其余用户字段一律来自服务端，
    不信任任何请求参数。
    """

    id = models.UUIDField(primary_key=True, default=_uuid.uuid4, editable=False)
    name = models.CharField("凭据名称", max_length=100)
    #: OAuth client_id：受控随机段，可展示、进日志与审计；不是秘密。
    client_id = models.CharField("Client ID", max_length=24, unique=True)
    #: 明文 Key 的 SHA-256（hex）；认证比对用 ``hmac.compare_digest``。
    key_hash = models.CharField("Key Hash(SHA-256)", max_length=64, unique=True)
    #: 展示前缀（如 ``sk_sm_a1b2``），用于列表展示与日志指代，不含秘密。
    key_prefix = models.CharField("Key 前缀", max_length=16)
    subject_user = models.ForeignKey(
        "user_manager.User",
        on_delete=models.CASCADE,
        related_name="api_keys",
        db_column="subject_user_id",
        verbose_name="执行主体用户",
    )
    creator_user = models.ForeignKey(
        "user_manager.User",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="created_api_keys",
        db_column="creator_user_id",
        verbose_name="创建者",
    )
    risk_max = models.CharField(
        "风险上限",
        max_length=16,
        choices=_RiskMax.CHOICES,
        default=_RiskMax.WRITE,
    )
    #: 可选资源作用域白名单：{"node_uuids": [...], "group_ids": [...], "tag_ids": [...]}；
    #: 留空表示继承主体用户全部资源范围；非空时与主体用户权限取最小交集。
    scope_restrictions = models.JSONField("资源作用域白名单", default=dict, blank=True)
    #: Step-up（authorization_code）授权完成后的回跳地址。step-up 票据签发
    #: 时走白名单：回环 host ∪ 请求同域 ∪ **本字段登记值（完整 URL 精确
    #: 匹配）**，登记值允许把回调指向非同域/非回环的受控地址；兑换时
    #: redirect_uri 必须与票据绑定值严格相等（防 code 注入任意地址）。
    #: http/https 均可。
    redirect_uri = models.CharField(
        "Step-up 回跳地址", max_length=512, default="", blank=True
    )
    rate_limit = models.PositiveIntegerField(
        "速率上限(次/窗口)", default=60
    )
    rate_window_seconds = models.PositiveIntegerField(
        "限流窗口(秒)", default=60
    )
    max_concurrent = models.PositiveIntegerField("并发上限", default=4)
    is_active = models.BooleanField("启用", default=True, db_index=True)
    #: 空 = 永久有效；创建时长期/永久需 2FA 确认。
    expires_at = models.DateTimeField("过期时间", null=True, blank=True)
    last_used_at = models.DateTimeField("最近使用", null=True, blank=True)
    #: 吊销/轮换时 +1；凭据缓存命中必须复核本字段（实时失效）。
    version = models.PositiveIntegerField("版本号", default=1)
    created_at = models.DateTimeField("创建时间", auto_now_add=True)
    updated_at = models.DateTimeField("更新时间", auto_now=True)

    class Meta:
        db_table = "api_key"
        db_table_comment = "外部 API 凭据（MCP/CLI 通道认证）"
        ordering = ("-created_at",)
        indexes = [
            models.Index(fields=["subject_user", "is_active"], name="api_key_subject_idx"),
            models.Index(fields=["client_id"], name="api_key_client_idx"),
        ]

    def __str__(self) -> str:
        """凭据的字符串表示（client_id 与展示前缀）。"""
        return f"api_key:{self.client_id}:{self.key_prefix}"

    @property
    def is_expired(self) -> bool:
        """按当前时间惰性判定过期（不维护独立状态字段）。"""
        return self.expires_at is not None and self.expires_at <= timezone.now()

    @property
    def is_usable(self) -> bool:
        """凭据是否可用于签发 / 认证（启用且未过期）。"""
        return bool(self.is_active) and not self.is_expired


class ToolGrant(models.Model):
    """高危工具授权凭据（单次用途 + 短效 TTL）。

    工具体（MCP 或 CLI/管理通道）执行 DANGER/SYSTEM 等需要人工验证的
    工具前，必须持有一条未消费且未过期、且 ``kind`` 与调用通道匹配的
    ``ToolGrant``：

    - ``step_up``：仅 MCP 通道；OAuth consent（登录 + TOTP 验证）签发；
    - ``two_factor``：MCP 之外的一切通道；请求体携带 TOTP 码校验通过签发。

    ``args_hash`` 绑定工具名 + 规范化参数摘要：参数被改动后 grant 不再
    匹配（失败关闭），防止"批准了 A 参数、执行了 B 参数"。
    """

    id = models.UUIDField(primary_key=True, default=_uuid.uuid4, editable=False)
    kind = models.CharField("签发方式", max_length=16, choices=_GrantKind.CHOICES)
    api_key = models.ForeignKey(
        ApiKey,
        on_delete=models.CASCADE,
        related_name="grants",
        db_column="api_key_id",
        verbose_name="关联凭据",
        null=True,
        blank=True,
    )
    #: 凭据 client_id 冗余列：MCP 请求的 token 里带 client_id，工具体按
    #: (client_id, subject) 查 grant 不必回表；two_factor 无凭据时为空。
    client_id = models.CharField("Client ID", max_length=24, default="", blank=True)
    subject_user = models.ForeignKey(
        "user_manager.User",
        on_delete=models.CASCADE,
        related_name="tool_grants",
        db_column="subject_user_id",
        verbose_name="授权主体用户",
    )
    #: 授权覆盖的 scope（空格分隔，如 ``mcp:read mcp:write mcp:danger``）。
    scope = models.CharField("Scope", max_length=128)
    #: 绑定的工具名；空 = 整个 scope 段（一次 consent 覆盖该档位下多次调用
    #: 需在 TTL 内，且每条 grant 只能消费一次——见 ``consume``）。
    tool_name = models.CharField("工具名", max_length=100, default="", blank=True)
    args_hash = models.CharField("参数摘要(SHA-256)", max_length=64, default="", blank=True)
    #: 凭据唯一标识（审计 / 事件关联用）。
    jti = models.CharField("JTI", max_length=64, unique=True)
    issued_at = models.DateTimeField("签发时间", auto_now_add=True)
    expires_at = models.DateTimeField("过期时间", db_index=True)
    #: 消费时间非空 = 已使用（单次用途）；``consume()`` 用条件 UPDATE 原子
    #: 抢占，天然拒绝并发双重消费。
    consumed_at = models.DateTimeField("消费时间", null=True, blank=True)
    #: 签发时的附注（如引用 consent 会话、发起端 IP），全部已脱敏。
    metadata = models.JSONField("元数据", default=dict, blank=True)

    class Meta:
        db_table = "api_key_tool_grant"
        db_table_comment = "高危工具授权凭据（step-up / 2FA，单次用途短效）"
        ordering = ("-issued_at",)
        indexes = [
            models.Index(fields=["subject_user", "kind", "consumed_at"], name="grant_subject_kind_idx"),
            models.Index(fields=["client_id", "consumed_at"], name="grant_client_idx"),
            models.Index(fields=["expires_at"], name="grant_expires_idx"),
        ]

    def __str__(self) -> str:
        """授权凭据的字符串表示（jti、签发方式与工具名/scope）。"""
        return f"grant:{self.jti}:{self.kind}:{self.tool_name or 'scope'}"

    @property
    def is_consumed(self) -> bool:
        """是否已被消费（消费即单次用途失效）。"""
        return self.consumed_at is not None

    def is_expired_at(self, now: datetime | None = None) -> bool:
        """按给定时间（默认当前）过期判定。"""
        instant = now or timezone.now()
        return self.expires_at is not None and self.expires_at <= instant

    @classmethod
    def consume(cls, grant_id: _uuid.UUID) -> bool:
        """原子消费 grant；返回是否由本次调用完成消费。

        条件 UPDATE（``consumed_at IS NULL``）保证并发下只有一方成功；
        过期凭据一并拒收。
        """
        updated = cls.objects.filter(
            pk=grant_id,
            consumed_at__isnull=True,
            expires_at__gt=timezone.now(),
        ).update(consumed_at=timezone.now())
        return updated > 0
