"""LP 权限系统与资源作用域授权的数据模型定义。"""
from __future__ import annotations

import hashlib
import json
import uuid
from collections.abc import Mapping
from datetime import datetime, time as dt_time, timezone as dt_timezone

from django.db import models
from django.db.models.functions import Lower


def canonicalize_contexts(contexts: Mapping[str, object] | None) -> dict[str, str]:
    """将上下文映射归一化为按键排序的 ``dict[str, str]``。

    Args:
        contexts: 原始上下文映射，或 None。

    Returns:
        仅含非空去除首尾空白字符串键值对的有序字典。
    """
    if not contexts:
        return {}
    normalized: dict[str, str] = {}
    for key in sorted(contexts.keys(), key=lambda item: str(item).strip()):
        clean_key = str(key or "").strip()
        clean_val = str(contexts[key] if contexts[key] is not None else "").strip()
        if clean_key and clean_val:
            normalized[clean_key] = clean_val
    return normalized


def compute_context_hash(contexts: Mapping[str, object] | None) -> str:
    """计算规范化上下文的稳定 SHA-256 哈希，用于数据库唯一约束。

    Args:
        contexts: 原始上下文映射，或 None。

    Returns:
        空上下文返回 ``"global"``，否则返回 SHA-256 摘要前 40 位十六进制字符。
    """
    normalized = canonicalize_contexts(contexts)
    if not normalized:
        return "global"
    payload = json.dumps(normalized, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:40]


class PermissionCode(models.Model):
    """权限目录节点。核心模块由 manifest 声明同步，插件由 plugin.yaml 同步。"""

    code = models.CharField("权限编码", max_length=160, unique=True)
    module_id = models.CharField("所属模块", max_length=120)
    category_id = models.CharField("权限分类", max_length=120, blank=True, default="")
    label_key = models.CharField("显示名称i18n键", max_length=256, blank=True, default="")
    description_key = models.CharField("描述i18n键", max_length=256, blank=True, default="")
    label_i18n = models.JSONField("显示名称多语言字典", default=dict, blank=True)
    description_i18n = models.JSONField("描述多语言字典", default=dict, blank=True)
    risk_level = models.CharField("风险等级", max_length=20, default="read")
    scopes = models.JSONField("支持的作用域列表", default=list, blank=True)
    default_resource_roles = models.JSONField("默认归属资源角色模板", default=list, blank=True)
    active = models.BooleanField("是否启用", default=True)
    created_at = models.DateTimeField("创建时间", auto_now_add=True)
    updated_at = models.DateTimeField("更新时间", auto_now=True)

    class Meta:
        """``PermissionCode`` 模型元数据配置。"""

        db_table = "permission_code"
        db_table_comment = "LP权限目录节点"
        constraints = [
            models.UniqueConstraint(Lower("code"), name="uniq_permission_code_lower"),
        ]
        indexes = [
            models.Index(fields=["module_id"], name="perm_code_module_idx"),
            models.Index(fields=["category_id"], name="perm_code_category_idx"),
            models.Index(fields=["active"], name="perm_code_active_idx"),
        ]

    def __str__(self) -> str:
        """返回权限编码字符串。

        Returns:
            唯一权限编码。
        """
        return self.code


class PermissionGroup(models.Model):
    """LP 权限组。支持权重优先级、多父组继承、三态节点与通配符。"""

    key = models.CharField("权限组键", max_length=120, unique=True)
    name = models.CharField("权限组名称", max_length=120, unique=True)
    name_key = models.CharField("权限组名称i18n键", max_length=256, blank=True, default="")
    description = models.CharField("权限组描述", max_length=500, blank=True, default="")
    weight = models.IntegerField("权重", default=0, db_index=True)
    badge_color = models.CharField("徽章颜色", max_length=32, blank=True, default="")
    creator = models.ForeignKey(
        "user_manager.User",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="created_permission_groups",
    )
    disable = models.BooleanField("是否禁用", default=False)
    builtin = models.BooleanField("是否内置", default=False)
    revision = models.BigIntegerField("修订号", default=1)
    created_at = models.DateTimeField("创建时间", auto_now_add=True)
    updated_at = models.DateTimeField("更新时间", auto_now=True)

    class Meta:
        """``PermissionGroup`` 模型元数据配置。"""

        db_table = "perm_group"
        db_table_comment = "LP权限组"
        constraints = [
            models.UniqueConstraint(Lower("key"), name="uniq_perm_group_key_lower"),
            models.UniqueConstraint(Lower("name"), name="uniq_perm_group_name_lower"),
        ]
        indexes = [
            models.Index(fields=["disable"], name="perm_group_disable_idx"),
            models.Index(fields=["-weight", "id"], name="perm_group_weight_idx"),
        ]

    def __str__(self) -> str:
        """返回包含组键与权重的可读摘要。

        Returns:
            形如 ``"<key> (w=<weight>)"`` 的字符串。
        """
        return f"{self.key} (w={self.weight})"


class GroupInheritance(models.Model):
    """权限组继承关系（DAG：child 继承 parent 的权限节点）。"""

    child = models.ForeignKey(
        PermissionGroup,
        on_delete=models.CASCADE,
        related_name="parent_links",
    )
    parent = models.ForeignKey(
        PermissionGroup,
        on_delete=models.CASCADE,
        related_name="child_links",
    )
    contexts = models.JSONField("生效上下文", default=dict, blank=True)
    context_hash = models.CharField("上下文哈希", max_length=64, default="global", db_index=True)
    expires_at = models.DateTimeField("过期时间", null=True, blank=True, db_index=True)
    created_by = models.ForeignKey(
        "user_manager.User",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="+",
    )
    created_at = models.DateTimeField("创建时间", auto_now_add=True)

    class Meta:
        """``GroupInheritance`` 模型元数据配置。"""

        db_table = "perm_group_inheritance"
        db_table_comment = "LP权限组继承关系"
        constraints = [
            models.UniqueConstraint(
                fields=["child", "parent", "context_hash"],
                name="uniq_group_inheritance_ctx",
            ),
        ]

    def save(self, *args, **kwargs):
        """保存前归一化上下文并重新计算 ``context_hash``。

        Args:
            *args: 转发给 ``Model.save`` 的位置参数。
            **kwargs: 转发给 ``Model.save`` 的关键字参数。
        """
        self.contexts = canonicalize_contexts(self.contexts)
        self.context_hash = compute_context_hash(self.contexts)
        super().save(*args, **kwargs)


class GroupPermissionNode(models.Model):
    """权限组持有的 LP 权限节点（支持精确码、通配符、允许/拒绝、上下文与过期时间）。"""

    group = models.ForeignKey(
        PermissionGroup,
        on_delete=models.CASCADE,
        related_name="permission_nodes",
    )
    node = models.CharField("权限节点表达式", max_length=180, db_index=True)
    value = models.BooleanField("是否允许", default=True)
    contexts = models.JSONField("生效上下文", default=dict, blank=True)
    context_hash = models.CharField("上下文哈希", max_length=64, default="global", db_index=True)
    expires_at = models.DateTimeField("过期时间", null=True, blank=True, db_index=True)
    remark = models.CharField("备注", max_length=255, blank=True, default="")
    created_by = models.ForeignKey(
        "user_manager.User",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="+",
    )
    created_at = models.DateTimeField("创建时间", auto_now_add=True)
    updated_at = models.DateTimeField("更新时间", auto_now=True)

    class Meta:
        """``GroupPermissionNode`` 模型元数据配置。"""

        db_table = "perm_group_node"
        db_table_comment = "LP权限组节点"
        constraints = [
            models.UniqueConstraint(
                fields=["group", "node", "context_hash"],
                name="uniq_group_perm_node_ctx",
            ),
        ]
        indexes = [
            models.Index(fields=["group", "node"], name="perm_gnode_group_node_idx"),
        ]

    def save(self, *args, **kwargs):
        """保存前清理节点空白、归一化上下文并重新计算 ``context_hash``。

        Args:
            *args: 转发给 ``Model.save`` 的位置参数。
            **kwargs: 转发给 ``Model.save`` 的关键字参数。
        """
        self.node = str(self.node or "").strip()
        self.contexts = canonicalize_contexts(self.contexts)
        self.context_hash = compute_context_hash(self.contexts)
        super().save(*args, **kwargs)


class UserGroupMembership(models.Model):
    """用户所属权限组（支持多组、上下文限定与临时入组）。"""

    user = models.ForeignKey(
        "user_manager.User",
        on_delete=models.CASCADE,
        related_name="group_memberships",
    )
    group = models.ForeignKey(
        PermissionGroup,
        on_delete=models.CASCADE,
        related_name="user_memberships",
    )
    contexts = models.JSONField("生效上下文", default=dict, blank=True)
    context_hash = models.CharField("上下文哈希", max_length=64, default="global", db_index=True)
    expires_at = models.DateTimeField("过期时间", null=True, blank=True, db_index=True)
    created_by = models.ForeignKey(
        "user_manager.User",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="+",
    )
    created_at = models.DateTimeField("创建时间", auto_now_add=True)

    class Meta:
        """``UserGroupMembership`` 模型元数据配置。"""

        db_table = "perm_user_group"
        db_table_comment = "LP用户权限组成员关系"
        constraints = [
            models.UniqueConstraint(
                fields=["user", "group", "context_hash"],
                name="uniq_user_group_membership_ctx",
            ),
        ]
        indexes = [
            models.Index(fields=["user", "expires_at"], name="perm_ugm_user_exp_idx"),
        ]

    def save(self, *args, **kwargs):
        """保存前归一化上下文并重新计算 ``context_hash``。

        Args:
            *args: 转发给 ``Model.save`` 的位置参数。
            **kwargs: 转发给 ``Model.save`` 的关键字参数。
        """
        self.contexts = canonicalize_contexts(self.contexts)
        self.context_hash = compute_context_hash(self.contexts)
        super().save(*args, **kwargs)


class UserPermissionNode(models.Model):
    """用户直授权限节点（个人覆写，优先级高于继承自权限组的节点）。"""

    user = models.ForeignKey(
        "user_manager.User",
        on_delete=models.CASCADE,
        related_name="permission_nodes",
    )
    node = models.CharField("权限节点表达式", max_length=180, db_index=True)
    value = models.BooleanField("是否允许", default=True)
    contexts = models.JSONField("生效上下文", default=dict, blank=True)
    context_hash = models.CharField("上下文哈希", max_length=64, default="global", db_index=True)
    expires_at = models.DateTimeField("过期时间", null=True, blank=True, db_index=True)
    remark = models.CharField("备注", max_length=255, blank=True, default="")
    created_by = models.ForeignKey(
        "user_manager.User",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="+",
    )
    created_at = models.DateTimeField("创建时间", auto_now_add=True)
    updated_at = models.DateTimeField("更新时间", auto_now=True)

    class Meta:
        """``UserPermissionNode`` 模型元数据配置。"""

        db_table = "perm_user_node"
        db_table_comment = "LP用户直授权限节点"
        constraints = [
            models.UniqueConstraint(
                fields=["user", "node", "context_hash"],
                name="uniq_user_perm_node_ctx",
            ),
        ]
        indexes = [
            models.Index(fields=["user", "node"], name="perm_unode_user_node_idx"),
        ]

    def save(self, *args, **kwargs):
        """保存前清理节点空白、归一化上下文并重新计算 ``context_hash``。

        Args:
            *args: 转发给 ``Model.save`` 的位置参数。
            **kwargs: 转发给 ``Model.save`` 的关键字参数。
        """
        self.node = str(self.node or "").strip()
        self.contexts = canonicalize_contexts(self.contexts)
        self.context_hash = compute_context_hash(self.contexts)
        super().save(*args, **kwargs)


class PermissionTrack(models.Model):
    """LP 晋升轨道（如 user -> operator -> admin -> super_admin）。"""

    key = models.CharField("轨道键", max_length=120, unique=True)
    name = models.CharField("轨道名称", max_length=120, unique=True)
    name_key = models.CharField("轨道名称i18n键", max_length=256, blank=True, default="")
    description = models.CharField("轨道描述", max_length=500, blank=True, default="")
    builtin = models.BooleanField("是否内置", default=False)
    creator = models.ForeignKey(
        "user_manager.User",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="+",
    )
    created_at = models.DateTimeField("创建时间", auto_now_add=True)
    updated_at = models.DateTimeField("更新时间", auto_now=True)

    class Meta:
        """``PermissionTrack`` 模型元数据配置。"""

        db_table = "perm_track"
        db_table_comment = "LP晋升轨道"
        constraints = [
            models.UniqueConstraint(Lower("key"), name="uniq_perm_track_key_lower"),
            models.UniqueConstraint(Lower("name"), name="uniq_perm_track_name_lower"),
        ]

    def __str__(self) -> str:
        """返回唯一轨道键。

        Returns:
            轨道键字符串。
        """
        return self.key


class PermissionTrackStep(models.Model):
    """晋升轨道中的有序权限组步骤。"""

    track = models.ForeignKey(
        PermissionTrack,
        on_delete=models.CASCADE,
        related_name="steps",
    )
    group = models.ForeignKey(
        PermissionGroup,
        on_delete=models.CASCADE,
        related_name="track_steps",
    )
    order = models.PositiveIntegerField("顺序")

    class Meta:
        """``PermissionTrackStep`` 模型元数据配置。"""

        db_table = "perm_track_step"
        db_table_comment = "LP晋升轨道步骤"
        ordering = ["order", "id"]
        constraints = [
            models.UniqueConstraint(fields=["track", "group"], name="uniq_track_step_group"),
            models.UniqueConstraint(fields=["track", "order"], name="uniq_track_step_order"),
        ]


class ResourceRoleTemplate(models.Model):
    """节点/集群资源角色模板（内置 + 管理员自定义 + 自动聚合插件作用域权限）。"""

    SCOPE_KIND_CHOICES = [
        ("node", "节点角色"),
        ("node_group", "集群角色"),
    ]

    key = models.CharField("模板键", max_length=80, unique=True)
    name = models.CharField("模板名称", max_length=120)
    name_key = models.CharField("模板名称i18n键", max_length=256, blank=True, default="")
    description = models.CharField("模板描述", max_length=500, blank=True, default="")
    scope_kind = models.CharField("适用范围类型", max_length=24, choices=SCOPE_KIND_CHOICES, default="node")
    permission_codes = models.JSONField("包含权限码列表", default=list, blank=True)
    implied_node_role_key = models.CharField(
        "隐含成员节点角色键",
        max_length=80,
        blank=True,
        default="",
        help_text="仅集群角色模板使用：向下继承给集群内成员节点的默认节点角色模板键（可留空表示仅授予集群本身权限）",
    )
    include_plugin_role_hooks = models.BooleanField("自动聚合插件角色权限", default=True)
    builtin = models.BooleanField("是否内置", default=False)
    created_by = models.ForeignKey(
        "user_manager.User",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="+",
    )
    created_at = models.DateTimeField("创建时间", auto_now_add=True)
    updated_at = models.DateTimeField("更新时间", auto_now=True)

    class Meta:
        """``ResourceRoleTemplate`` 模型元数据配置。"""

        db_table = "perm_resource_role_template"
        db_table_comment = "资源作用域角色模板"
        constraints = [
            models.UniqueConstraint(Lower("key"), name="uniq_res_role_tpl_key_lower"),
        ]
        indexes = [
            models.Index(fields=["scope_kind", "builtin"], name="res_role_tpl_kind_idx"),
        ]

    def __str__(self) -> str:
        """返回包含模板键与适用范围类型的可读摘要。

        Returns:
            形如 ``"<key> (<scope_kind>)"`` 的字符串。
        """
        return f"{self.key} ({self.scope_kind})"


class ResourceGrant(models.Model):
    """索引化资源作用域授权记录（独立于全局 LP 快照，支持海量节点 SQL 下推分页）。"""

    PRINCIPAL_TYPE_CHOICES = [
        ("user", "用户"),
        ("permission_group", "权限组"),
    ]
    SCOPE_TYPE_CHOICES = [
        ("node", "单节点"),
        ("node_group", "集群/节点组"),
        ("node_tag", "节点标签"),
    ]
    EFFECT_CHOICES = [
        ("allow", "允许"),
        ("deny", "显式拒绝"),
    ]

    id = models.UUIDField("授权ID", primary_key=True, default=uuid.uuid4, editable=False)
    principal_type = models.CharField("主体类型", max_length=24, choices=PRINCIPAL_TYPE_CHOICES)
    principal_id = models.PositiveBigIntegerField("主体ID")
    scope_type = models.CharField("作用域类型", max_length=24, choices=SCOPE_TYPE_CHOICES)
    scope_id = models.CharField("作用域资源ID", max_length=64)
    effect = models.CharField("授权效果", max_length=16, choices=EFFECT_CHOICES, default="allow")
    role_template = models.ForeignKey(
        ResourceRoleTemplate,
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name="grants",
    )
    permission_codes = models.JSONField("细粒度权限码列表", default=list, blank=True)
    # 可选本地时区星期+时间窗约束（weekdays 为 7 位 bitmask：周一=1<<0 ... 周日=1<<6，127=全周）
    schedule_enabled = models.BooleanField("启用时间窗限制", default=False)
    weekdays = models.PositiveSmallIntegerField("生效星期位掩码", default=127)
    start_time = models.TimeField("本地开始时间", null=True, blank=True)
    end_time = models.TimeField("本地结束时间", null=True, blank=True)
    expires_at = models.DateTimeField("绝对过期时间", null=True, blank=True, db_index=True)
    note = models.CharField("备注", max_length=256, blank=True, default="")
    dedupe_key = models.CharField("幂等去重键", max_length=64, null=True, blank=True, default=None, unique=True)
    created_by = models.ForeignKey(
        "user_manager.User",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="+",
    )
    created_at = models.DateTimeField("创建时间", auto_now_add=True)
    updated_at = models.DateTimeField("更新时间", auto_now=True)

    class Meta:
        """``ResourceGrant`` 模型元数据配置。"""

        db_table = "perm_resource_grant"
        db_table_comment = "资源作用域授权表"
        indexes = [
            models.Index(
                fields=["principal_type", "principal_id", "scope_type", "effect"],
                name="res_grant_principal_scope_idx",
            ),
            models.Index(
                fields=["scope_type", "scope_id", "effect"],
                name="res_grant_scope_idx",
            ),
            models.Index(
                fields=["principal_type", "principal_id", "scope_type", "scope_id"],
                name="res_grant_lookup_idx",
            ),
        ]

    def __str__(self) -> str:
        """返回主体、目标作用域与授权效果的可读摘要。

        Returns:
            格式化的授权描述字符串。
        """
        return f"{self.principal_type}:{self.principal_id} -> {self.scope_type}:{self.scope_id} ({self.effect})"

    @staticmethod
    def build_dedupe_key(
        *,
        principal_type: str,
        principal_id: int,
        scope_type: str,
        scope_id: str,
        effect: str,
        role_template_key: str,
        permission_codes: list[str],
        schedule_enabled: bool,
        weekdays: int,
        start_time: dt_time | None,
        end_time: dt_time | None,
        expires_at: datetime | None,
    ) -> str:
        """根据授权身份字段生成稳定去重键（不含 note，仅用于并发插入的唯一性约束）。

        Args:
            principal_type: 授权主体类型（``user`` 或 ``permission_group``）。
            principal_id: 主体主键 ID。
            scope_type: 资源作用域类型（``node``、``node_group`` 或 ``node_tag``）。
            scope_id: 规范化后的作用域资源 ID。
            effect: 授权效果（``allow`` 或 ``deny``）。
            role_template_key: 角色模板键或空串。
            permission_codes: 授权包含的细粒度权限码列表。
            schedule_enabled: 是否启用星期/时间窗限制。
            weekdays: 7 位星期位掩码。
            start_time: 可选的本地开始时间。
            end_time: 可选的本地结束时间。
            expires_at: 可选的绝对过期时间。

        Returns:
            SHA-256 十六进制摘要字符串。
        """

        def _norm_time(value: dt_time | None) -> str:
            """将可选时间对象格式化为 ``HH:MM:SS``。

            Args:
                value: 可选的时间对象。

            Returns:
                格式化后的时间字符串，为空时返回空串。
            """
            return value.strftime("%H:%M:%S") if value is not None else ""

        def _norm_dt(value: datetime | None) -> str:
            """将可选时间对象格式化为精确到秒的 UTC ISO-8601 字符串。

            Args:
                value: 可选的日期时间对象。

            Returns:
                UTC ISO-8601 字符串，为空时返回空串。
            """
            if value is None:
                return ""
            if value.tzinfo is None:
                return value.replace(microsecond=0).isoformat()
            return value.astimezone(dt_timezone.utc).replace(microsecond=0).isoformat()

        payload = {
            "principal_type": str(principal_type),
            "principal_id": int(principal_id),
            "scope_type": str(scope_type),
            "scope_id": str(scope_id),
            "effect": str(effect),
            "role_template_key": str(role_template_key or ""),
            "permission_codes": sorted(str(c) for c in (permission_codes or [])),
            "schedule_enabled": bool(schedule_enabled),
            "weekdays": int(weekdays),
            "start_time": _norm_time(start_time),
            "end_time": _norm_time(end_time),
            "expires_at": _norm_dt(expires_at),
        }
        return hashlib.sha256(json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")).hexdigest()


class PermissionCacheState(models.Model):
    """权限缓存降级状态（跨进程持久化，供缓存不可用期间的 fail-safe 回源与恢复后 flush）。"""

    key = models.CharField("状态键", max_length=64, unique=True, default="permission_snapshot")
    generation = models.CharField("记录时的全局代次", max_length=80, blank=True, default="")
    version = models.BigIntegerField("持久代次", default=1)
    dirty = models.BooleanField("存在未 flush 的失效", default=False)
    pending_user_ids = models.JSONField("待失效用户ID列表", default=list, blank=True)
    updated_at = models.DateTimeField("更新时间", auto_now=True)

    class Meta:
        """``PermissionCacheState`` 模型元数据配置。"""

        db_table = "perm_cache_state"
        db_table_comment = "权限缓存降级状态表"

    def __str__(self) -> str:
        """返回包含状态键、版本与脏标记的简明摘要。

        Returns:
            形如 ``"<key>:v<version>:dirty=<dirty>"`` 的字符串。
        """
        return f"{self.key}:v{self.version}:dirty={self.dirty}"


class UserPermissionRevision(models.Model):
    """单用户权限集合乐观锁修订号（跨组成员、直授节点与轨道变更单调递增）。"""

    user = models.OneToOneField(
        "user_manager.User",
        on_delete=models.CASCADE,
        primary_key=True,
        related_name="permission_revision",
    )
    revision = models.BigIntegerField("修订号", default=1)
    updated_at = models.DateTimeField("更新时间", auto_now=True)

    class Meta:
        """``UserPermissionRevision`` 模型元数据配置。"""

        db_table = "perm_user_revision"
        db_table_comment = "LP用户权限修订号表"

    def __str__(self) -> str:
        """返回用户 ID 与当前修订号的摘要。

        Returns:
            形如 ``"user=<user_id>:rev=<revision>"`` 的字符串。
        """
        return f"user={self.user_id}:rev={self.revision}"


class PermissionMigrationState(models.Model):
    """旧版权限迁移状态（保证 role/role_permission_assignment/user_role_assignment 只被消费一次）。"""

    key = models.CharField("迁移键", max_length=80, unique=True)
    source_digest = models.CharField("源数据摘要", max_length=64, blank=True, default="")
    summary = models.JSONField("迁移摘要", default=dict, blank=True)
    completed_at = models.DateTimeField("完成时间", auto_now_add=True)

    class Meta:
        """``PermissionMigrationState`` 模型元数据配置。"""

        db_table = "perm_migration_state"
        db_table_comment = "权限迁移状态表"

    def __str__(self) -> str:
        """返回迁移键与完成时间戳。

        Returns:
            形如 ``"<key>@<timestamp>"`` 的字符串。
        """
        return f"{self.key}@{self.completed_at:%Y-%m-%d %H:%M:%S}"
