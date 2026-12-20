"""pip 中央代理：源组、镜像、匹配规则与缓存策略的持久模型。

模块归属与注册（路由、权限、审计）在 ``manifest.py`` 声明；本文件只承载
pip 中央代理的配置域持久事实。镜像凭证只存 Secret 引用（加密值经
``utils/crypto.py`` 的 SymmetricCipher 加密），禁止明文落库或回显。
"""

from __future__ import annotations

import uuid

from django.db import models
from django.utils import timezone


class SourceGroup(models.Model):
    """获授权的 pip 源组：一组同信任域的镜像与下载地址集合。

    匹配解析顺序为「授权显式选择 > 清单登记映射 > 目标与包名规则 > 默认组」；
    每个作用域同时至多一个默认组，由数据库唯一约束保护。
    """

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    group_id = models.CharField("组标识", max_length=64, unique=True, db_index=True)
    name = models.CharField("显示名称", max_length=120)
    description = models.TextField("描述", blank=True, default="")
    enabled = models.BooleanField("启用", default=True)
    is_default = models.BooleanField(
        "默认组",
        default=False,
        help_text="同作用域同时至多一个默认组；默认组不可被规则显式降级",
    )
    # 授权域：索引域与文件域必须显式声明，网关按此校验跳转目标
    index_hosts = models.JSONField(
        "索引域白名单",
        default=list,
        help_text="上游索引 host 列表（scheme://host[:port] 形态，不含路径）",
    )
    file_hosts = models.JSONField(
        "文件域白名单",
        default=list,
        help_text="上游文件 host 列表；重定向目标也须在此集合内",
    )
    policy_revision = models.PositiveIntegerField(
        "配置版本",
        default=1,
        help_text="每次配置写入递增，供网关按版本隔离索引缓存",
    )
    created_at = models.DateTimeField("创建时间", auto_now_add=True)
    updated_at = models.DateTimeField("更新时间", auto_now=True)

    class Meta:
        verbose_name = "pip 源组"
        verbose_name_plural = verbose_name
        constraints = [
            # 全局同时至多一个默认组：保护「并发初始化 / 重复标记」竞态
            models.UniqueConstraint(
                fields=["is_default"],
                condition=models.Q(is_default=True),
                name="uniq_pip_source_group_single_default",
            ),
        ]

    def __str__(self) -> str:
        """管理后台展示。"""
        return f"{self.group_id}（{self.name}）"

    def bump_policy_revision(self) -> None:
        """配置写入时递增版本号（调用方负责在同一事务内保存）。"""
        self.policy_revision = models.F("policy_revision") + 1


class Mirror(models.Model):
    """源组内镜像：上游索引地址及其健康与凭证引用。

    组内镜像地址唯一；凭证只存加密密文，任何 API 响应不得回显。
    """

    PROTOCOL_SIMPLE = "simple"
    PROTOCOL_JSON = "json"
    PROTOCOL_CHOICES = (
        (PROTOCOL_SIMPLE, "Simple HTML"),
        (PROTOCOL_JSON, "Simple JSON"),
    )

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    group = models.ForeignKey(
        SourceGroup,
        on_delete=models.CASCADE,
        related_name="mirrors",
        verbose_name="所属源组",
    )
    index_url = models.URLField("索引地址", max_length=500)
    enabled = models.BooleanField("启用", default=True)
    # 健康事实由 T05 健康检测写入；这里只承载最近一次结论
    health_status = models.CharField(
        "健康状态",
        max_length=16,
        choices=(("unknown", "未知"), ("healthy", "健康"), ("degraded", "降级"), ("down", "不可用")),
        default="unknown",
    )
    health_checked_at = models.DateTimeField("最近检测时间", null=True, blank=True)
    health_note = models.CharField("检测备注", max_length=200, blank=True, default="")
    # 凭证引用：密文经 SymmetricCipher(domain="pip_mirror_credential") 加密
    encrypted_credentials = models.TextField(
        "加密凭证",
        blank=True,
        default="",
        help_text="用户名/密码或 token 的加密 JSON；只存密文，不回显",
    )
    has_credentials = models.BooleanField("配置了凭证", default=False)
    created_at = models.DateTimeField("创建时间", auto_now_add=True)
    updated_at = models.DateTimeField("更新时间", auto_now=True)

    class Meta:
        verbose_name = "pip 镜像"
        verbose_name_plural = verbose_name
        constraints = [
            models.UniqueConstraint(fields=["group", "index_url"], name="uniq_mirror_group_url"),
        ]

    def __str__(self) -> str:
        """管理后台展示。"""
        return f"{self.group.group_id}:{self.index_url}"


class SourceRule(models.Model):
    """源匹配规则：按目标环境与包名把解析请求路由到获准源组。

    规则不硬编码任何插件 ID 或具体包名进宿主逻辑；包名 pattern 仅是
    管理员显式登记的匹配事实。冲突时拒绝解析（不降级到公共源）。
    """

    MATCH_DEFAULT = "default_group"
    MATCH_TARGET = "target_rule"
    MATCH_PACKAGE = "package_rule"
    MATCH_KIND_CHOICES = (
        (MATCH_DEFAULT, "默认组"),
        (MATCH_TARGET, "目标环境规则"),
        (MATCH_PACKAGE, "包名规则"),
    )

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    group = models.ForeignKey(
        SourceGroup,
        on_delete=models.CASCADE,
        related_name="rules",
        verbose_name="目标源组",
    )
    rule_kind = models.CharField("规则类型", max_length=16, choices=MATCH_KIND_CHOICES)
    enabled = models.BooleanField("启用", default=True)
    priority = models.IntegerField(
        "匹配优先级",
        default=100,
        help_text="同类型规则数值小者优先；同优先级命中多条时冲突拒绝",
    )
    # 目标环境匹配（MATCH_TARGET 用）：Target 契约字段，空为不限制
    platform = models.CharField("平台", max_length=16, blank=True, default="")
    architecture = models.CharField("架构", max_length=16, blank=True, default="")
    python_version = models.CharField("Python 版本", max_length=16, blank=True, default="")
    # 包名匹配（MATCH_PACKAGE 用）：PEP 503 规范名，支持尾部 * 通配
    package_pattern = models.CharField(
        "包名匹配模式",
        max_length=200,
        blank=True,
        default="",
        help_text="规范名或规范名前缀加 *；如 torch、nvidia-*",
    )
    description = models.CharField("规则说明", max_length=200, blank=True, default="")
    created_at = models.DateTimeField("创建时间", auto_now_add=True)
    updated_at = models.DateTimeField("更新时间", auto_now=True)

    class Meta:
        verbose_name = "pip 源匹配规则"
        verbose_name_plural = verbose_name
        constraints = [
            # 同组内同类型同模式只登记一条
            models.UniqueConstraint(
                fields=["group", "rule_kind", "package_pattern"],
                name="uniq_source_rule_group_kind_pattern",
            ),
        ]

    def __str__(self) -> str:
        """管理后台展示。"""
        return f"{self.rule_kind}:{self.package_pattern or '*'} → {self.group.group_id}"


class AllowedFileOrigin(models.Model):
    """管理员单独登记的安装包直链下载地址。

    依赖清单中的直接链接由网关按此表校验来源并缓存指定文件；
    未知地址一律拒绝，重定向目标也须通过本表 host 校验。
    """

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    group = models.ForeignKey(
        SourceGroup,
        on_delete=models.CASCADE,
        related_name="allowed_origins",
        verbose_name="所属源组",
    )
    label = models.CharField("地址说明", max_length=120, blank=True, default="")
    url = models.URLField("下载地址", max_length=1000)
    sha256 = models.CharField(
        "可信摘要",
        max_length=64,
        blank=True,
        default="",
        help_text="登记时可选；为空时按受控来源临时去重，完成后计算并回填",
    )
    allowed_redirect_hosts = models.JSONField(
        "允许的重定向 host",
        default=list,
        help_text="该直链允许跳转到的 host 集合；空为禁止重定向",
    )
    enabled = models.BooleanField("启用", default=True)
    created_at = models.DateTimeField("创建时间", auto_now_add=True)
    updated_at = models.DateTimeField("更新时间", auto_now=True)

    class Meta:
        verbose_name = "pip 允许直链"
        verbose_name_plural = verbose_name
        constraints = [
            models.UniqueConstraint(fields=["group", "url"], name="uniq_allowed_origin_group_url"),
        ]

    def __str__(self) -> str:
        """管理后台展示。"""
        return self.url


class CachePolicy(models.Model):
    """缓存策略：容量、清理与降级行为的全局配置（单行表）。

    依据已确定的范围：容量上限时优先清理最久未使用文件；预热文件默认
    参与清理；自动清理后仍不足时在线安装继续回源下载不缓存，并通知
    管理员；预热任务明确报错空间不足。
    """

    id = models.PositiveSmallIntegerField(primary_key=True, default=1)
    # 容量与清理
    max_cache_bytes = models.PositiveBigIntegerField(
        "容量上限（字节）",
        default=20 * 1024 * 1024 * 1024,
        help_text="S3 侧缓存对象总字节上限；0 视为未配置（不启用自动清理）",
    )
    lru_eviction_enabled = models.BooleanField("启用 LRU 自动清理", default=True)
    preheat_evictable = models.BooleanField(
        "预热文件参与清理",
        default=True,
        help_text="关闭等价于把全部预热文件视为锁定",
    )
    # 降级行为
    online_fallback_on_full = models.BooleanField(
        "容量已满时在线继续回源",
        default=True,
        help_text="开启时不缓存新文件、照常安装并通知管理员；预热仍明确报错",
    )
    updated_at = models.DateTimeField("更新时间", auto_now=True)

    class Meta:
        verbose_name = "pip 缓存策略"
        verbose_name_plural = verbose_name

    @classmethod
    def load(cls) -> "CachePolicy":
        """取全局缓存策略单行；不存在时以默认值惰性创建。

        供 Worker/网关侧读取；写入经管理 API（T12）走乐观版本控制。
        """
        obj, _created = cls.objects.get_or_create(id=1)
        return obj


def touch_all_group_revisions() -> int:
    """触碰全部源组配置版本（健康探测等只读路径不调用）。

    供后续任务（T07/T11）的批量配置变更复用；返回触碰组数。
    """
    now = timezone.now()
    count = SourceGroup.objects.filter(enabled=True).update(updated_at=now)
    return count
