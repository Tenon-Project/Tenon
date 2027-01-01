"""pip 中央代理：源组、镜像、匹配规则与缓存策略的持久模型。

模块归属与注册（路由、权限、审计）在 ``manifest.py`` 声明；本文件只承载
pip 中央代理的配置域持久事实。镜像凭证只存 Secret 引用（加密值经
``utils/crypto.py`` 的 SymmetricCipher 加密），禁止明文落库或回显。
"""

from __future__ import annotations

import uuid

from django.db import models


class SourceGroup(models.Model):
    """获授权的 pip 源组：一组同信任域的镜像与下载地址集合。

    匹配解析顺序为「授权显式选择 > 清单登记映射 > 目标与包名规则 > 默认组」；
    全局至多一个默认组（条件唯一约束保护），冲突时拒绝不降级。
    """

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    group_id = models.CharField("组标识", max_length=64, unique=True, db_index=True)
    name = models.CharField("显示名称", max_length=120)
    description = models.TextField("描述", blank=True, default="")
    enabled = models.BooleanField("启用", default=True)
    is_default = models.BooleanField(
        "默认组",
        default=False,
        help_text="全局至多一个默认组；默认组不可被规则显式降级",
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
        """配置写入时递增版本号（调用方在同一事务内保存）。

        保存后本对象内存中的 ``policy_revision`` 仍是未求值的 ``F`` 表达式；
        需要读取或序列化前必须 ``refresh_from_db()``。
        """
        self.policy_revision = models.F("policy_revision") + 1


class CleanupExecution(models.Model):
    """一次缓存清理审批的执行记录（幂等锚点）。

    以审批 guard_id 为主键：同一审批只允许执行一次，执行结果写入
    ``result`` 供 guard 回报与重复触发时的幂等返回。
    """

    guard_id = models.CharField(max_length=128, primary_key=True)
    requested_by = models.CharField(max_length=64)
    target_free_bytes = models.PositiveBigIntegerField()
    created_at = models.DateTimeField(auto_now_add=True)
    result = models.JSONField(null=True)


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
    latency_ms = models.PositiveIntegerField(null=True, blank=True)
    download_bps = models.PositiveBigIntegerField(null=True, blank=True)
    retry_at = models.DateTimeField(null=True, blank=True)
    # 凭证引用：密文经 SymmetricCipher(domain="pip_mirror_credential") 加密
    encrypted_credentials = models.TextField(
        "加密凭证",
        blank=True,
        default="",
        help_text="用户名/密码或 token 的加密 JSON；只存密文，不回显",
    )
    has_credentials = models.BooleanField("配置了凭证", default=False)
    proxy_url = models.CharField("单源代理地址", max_length=500, blank=True, default="")
    encrypted_proxy_credentials = models.TextField(blank=True, default="", editable=False)
    has_proxy_credentials = models.BooleanField(default=False)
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
            # 同组同类型同包名模式只登记一条；MATCH_TARGET 规则
            # package_pattern 恒为空，不参与唯一键——同组允许
            # 按不同目标环境（平台/架构/版本）登记多条目标规则
            models.UniqueConstraint(
                fields=["group", "rule_kind", "package_pattern"],
                condition=models.Q(~models.Q(rule_kind="target_rule")),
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


class PipSession(models.Model):
    """pip 任务会话：短期授权的持久事实（T04）。

    Redis 只存有期限租约视图（``pip_session:lease:<digest>``）；本表是
    授权事实的持久层——绑定对象、操作范围、撤销态与总寿命上限。
    令牌本体不落库，只存 SHA-256 摘要；日志与审计排除凭证。
    """
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    actor_id = models.CharField("发起者", max_length=64, db_index=True)
    task_id = models.CharField("任务标识", max_length=128, db_index=True)
    group = models.ForeignKey(
        SourceGroup,
        on_delete=models.PROTECT,
        related_name="pip_sessions",
        verbose_name="绑定源组",
    )
    project_id = models.CharField("项目", max_length=64, blank=True, default="", db_index=True)
    node_id = models.CharField("节点", max_length=64, blank=True, default="", db_index=True)
    plugin_id = models.CharField("插件", max_length=64, blank=True, default="", db_index=True)
    operations = models.JSONField(
        "允许操作",
        default=list,
        help_text="index / files 等操作名集合；续租不扩权",
    )
    token_digest = models.CharField("令牌摘要", max_length=64, unique=True, db_index=True)
    expires_at = models.DateTimeField("总寿命上限", db_index=True)
    revoked_at = models.DateTimeField("撤销时间", null=True, blank=True)
    created_at = models.DateTimeField("创建时间", auto_now_add=True)
    updated_at = models.DateTimeField("更新时间", auto_now=True)

    class Meta:
        verbose_name = "pip 任务会话"
        verbose_name_plural = verbose_name
        constraints = [
            # 同任务同绑定对象的会话可多条（重试/新尝试），但令牌摘要全局唯一
            models.UniqueConstraint(fields=["token_digest"], name="uniq_pip_session_token_digest"),
        ]

    def __str__(self) -> str:
        """管理后台展示（不含令牌）。"""
        return f"pip-session:{self.task_id}({self.actor_id})"


class ProjectSnapshot(models.Model):
    """项目索引快照：一次上游项目页解析的结论（T07）。

    记录源组、规范包名、响应版本、ETag、刷新时间与候选引用；
    索引、元数据、压缩包分开记录在 Artifact，本表只承载项目级事实。
    错误页不入库（解析失败在写入前拒绝）。
    """

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    group = models.ForeignKey(
        SourceGroup,
        on_delete=models.CASCADE,
        related_name="project_snapshots",
        verbose_name="源组",
    )
    canonical_name = models.CharField("规范包名", max_length=200, db_index=True)
    upstream_version = models.CharField("上游响应版本", max_length=16, default="1.0")
    etag = models.CharField("ETag", max_length=200, blank=True, default="")
    refreshed_at = models.DateTimeField("刷新时间", auto_now=True)
    policy_revision = models.PositiveIntegerField(
        "解析时配置版本",
        default=1,
        help_text="索引缓存按授权域与策略版本隔离的依据",
    )

    class Meta:
        verbose_name = "pip 项目快照"
        verbose_name_plural = verbose_name
        constraints = [
            models.UniqueConstraint(
                fields=["group", "canonical_name"], name="uniq_pip_snapshot_group_name",
            ),
        ]

    def __str__(self) -> str:
        """管理后台展示。"""
        return f"{self.group.group_id}:{self.canonical_name}"


class Artifact(models.Model):
    """缓存文件事实：来源、身份、对象键、校验状态与生命周期（T07）。

    文件身份为（授权域、源组、规范项目名、原始文件名、可信摘要），
    不得用文件名作唯一键。状态机：
    ``missing → fetching → ready``；损坏转 ``invalid``；清理先标
    ``deleting``。无可信摘要时按受控来源与版本临时去重，完成后计算
    SHA-256 回填并转正式。
    """

    STATUS_MISSING = "missing"
    STATUS_FETCHING = "fetching"
    STATUS_READY = "ready"
    STATUS_INVALID = "invalid"
    STATUS_DELETING = "deleting"
    STATUS_CHOICES = (
        (STATUS_MISSING, "待下载"),
        (STATUS_FETCHING, "下载中"),
        (STATUS_READY, "已就绪"),
        (STATUS_INVALID, "损坏"),
        (STATUS_DELETING, "清理中"),
    )

    KIND_WHEEL = "wheel"
    KIND_SDIST = "sdist"
    KIND_METADATA = "metadata"
    KIND_CHOICES = ((KIND_WHEEL, "wheel"), (KIND_SDIST, "sdist"), (KIND_METADATA, "元数据"))

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    group = models.ForeignKey(
        SourceGroup,
        on_delete=models.PROTECT,
        related_name="artifacts",
        verbose_name="授权域源组",
    )
    snapshot = models.ForeignKey(
        ProjectSnapshot,
        on_delete=models.CASCADE,
        related_name="artifacts",
        verbose_name="项目快照",
    )
    kind = models.CharField("文件类别", max_length=16, choices=KIND_CHOICES)
    original_filename = models.CharField("原始文件名", max_length=400)
    source_url = models.URLField("来源地址", max_length=1000, blank=True, default="")
    source_mirror = models.ForeignKey(Mirror, null=True, blank=True, on_delete=models.SET_NULL)
    sha256 = models.CharField("SHA-256", max_length=64, blank=True, default="", db_index=True)
    size_bytes = models.PositiveBigIntegerField("大小（字节）", default=0)
    read_until = models.DateTimeField(null=True, blank=True)
    object_key = models.CharField("对象键", max_length=500, blank=True, default="")
    status = models.CharField("状态", max_length=16, choices=STATUS_CHOICES, default=STATUS_MISSING, db_index=True)
    # 下载代次：申领下载权时递增；条件更新发布当前代次，旧持有者不能覆盖新结果
    download_generation = models.PositiveIntegerField("下载代次", default=0)
    last_accessed_at = models.DateTimeField("最近访问时间", null=True, blank=True, db_index=True)
    created_at = models.DateTimeField("创建时间", auto_now_add=True)
    updated_at = models.DateTimeField("更新时间", auto_now=True)

    class Meta:
        verbose_name = "pip 缓存文件"
        verbose_name_plural = verbose_name
        constraints = [
            # 文件身份唯一键：授权域 + 快照 + 文件名（摘要可能为空，
            # 无可信摘要时按此键临时去重，完成后回填 sha256）
            models.UniqueConstraint(
                fields=["snapshot", "original_filename"],
                name="uniq_pip_artifact_snapshot_filename",
            ),
        ]

    def __str__(self) -> str:
        """管理后台展示。"""
        return f"{self.snapshot.canonical_name}/{self.original_filename}[{self.status}]"


class DownloadAttempt(models.Model):
    """一次下载尝试事实：谁申领、哪一代、结果如何（T07）。

    数据库短事务申领下载代次（乐观并发）；并发失败者复用已完成对象，
    租约丢失后靠代次条件更新防止重复发布。
    """

    RESULT_PENDING = "pending"
    RESULT_SUCCEEDED = "succeeded"
    RESULT_FAILED = "failed"
    RESULT_CHOICES = ((RESULT_PENDING, "进行中"), (RESULT_SUCCEEDED, "成功"), (RESULT_FAILED, "失败"))

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    artifact = models.ForeignKey(
        Artifact,
        on_delete=models.CASCADE,
        related_name="attempts",
        verbose_name="目标文件",
    )
    generation = models.PositiveIntegerField("申领代次")
    holder = models.CharField("持有者标识", max_length=128, blank=True, default="")
    result = models.CharField("结果", max_length=16, choices=RESULT_CHOICES, default=RESULT_PENDING)
    failure_reason = models.CharField("失败原因", max_length=300, blank=True, default="")
    heartbeat = models.DateTimeField(null=True, blank=True)
    available_bytes = models.PositiveBigIntegerField(default=0)
    reserved_bytes = models.PositiveBigIntegerField(default=0)
    cleaned_at = models.DateTimeField(null=True, blank=True)
    claimed_at = models.DateTimeField("申领时间", auto_now_add=True)
    finished_at = models.DateTimeField("结束时间", null=True, blank=True)

    class Meta:
        verbose_name = "pip 下载尝试"
        verbose_name_plural = verbose_name
        constraints = [
            # 同文件同代次只允许一条尝试记录（申领互斥的持久保障）
            models.UniqueConstraint(
                fields=["artifact", "generation"], name="uniq_pip_attempt_artifact_generation",
            ),
        ]

    def __str__(self) -> str:
        """管理后台展示。"""
        return f"attempt:{self.artifact_id}:{self.generation}"


class ArtifactLock(models.Model):
    """文件锁定：锁定期间免于自动清理（T07）。

    锁按主体与资源唯一；解除自己的锁不影响其他持有者。锁定展开的
    完整依赖集合由 T11 的清理任务负责复核。
    """

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    artifact = models.ForeignKey(
        Artifact,
        on_delete=models.CASCADE,
        related_name="locks",
        verbose_name="目标文件",
    )
    holder_kind = models.CharField("持有者类型", max_length=16, choices=(("admin", "管理员"), ("plugin", "插件"), ("preheat", "预热任务")))
    holder_id = models.CharField("持有者标识", max_length=128)
    created_at = models.DateTimeField("创建时间", auto_now_add=True)

    class Meta:
        verbose_name = "pip 文件锁"
        verbose_name_plural = verbose_name
        constraints = [
            models.UniqueConstraint(
                fields=["artifact", "holder_kind", "holder_id"],
                name="uniq_pip_lock_artifact_holder",
            ),
        ]

    def __str__(self) -> str:
        """管理后台展示。"""
        return f"lock:{self.artifact_id}:{self.holder_kind}:{self.holder_id}"


class PluginLockIntent(models.Model):
    plugin_id = models.CharField(max_length=100, db_index=True)
    holder_id = models.CharField(max_length=128, db_index=True)
    artifact = models.ForeignKey(Artifact, on_delete=models.PROTECT, related_name="plugin_lock_intents")
    sha256 = models.CharField(max_length=64)
    requested = models.BooleanField(default=False)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["artifact", "holder_id"], name="uniq_pip_plugin_lock_intent"),
        ]


class PreheatJob(models.Model):
    """预热任务：管理员/获授权插件为目标环境备齐安装文件（T09）。

    状态机：``queued → resolving → downloading → succeeded``；
    活动态可转 ``cancel_requested → cancelled`` / ``failed`` / ``partial``。
    partial 仅在有成功文件和失败项时使用；重试新建关联尝试，复用成功
    对象；终态不复活。同作用域同幂等键同载荷返回既有结果，不同载荷
    报冲突。
    """

    STATUS_QUEUED = "queued"
    STATUS_RESOLVING = "resolving"
    STATUS_DOWNLOADING = "downloading"
    STATUS_SUCCEEDED = "succeeded"
    STATUS_FAILED = "failed"
    STATUS_CANCEL_REQUESTED = "cancel_requested"
    STATUS_CANCELLED = "cancelled"
    STATUS_PARTIAL = "partial"
    STATUS_CHOICES = (
        (STATUS_QUEUED, "排队中"),
        (STATUS_RESOLVING, "解析中"),
        (STATUS_DOWNLOADING, "下载中"),
        (STATUS_SUCCEEDED, "完成"),
        (STATUS_FAILED, "失败"),
        (STATUS_CANCEL_REQUESTED, "取消请求中"),
        (STATUS_CANCELLED, "已取消"),
        (STATUS_PARTIAL, "部分完成"),
    )
    ACTIVE_STATUSES = (STATUS_QUEUED, STATUS_RESOLVING, STATUS_DOWNLOADING, STATUS_CANCEL_REQUESTED)

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    requested_by = models.CharField("申请人", max_length=64)
    plugin_id = models.CharField("插件", max_length=64, blank=True, default="")
    project_id = models.CharField("项目", max_length=64, blank=True, default="")
    group = models.ForeignKey(
        SourceGroup,
        on_delete=models.PROTECT,
        related_name="preheat_jobs",
        verbose_name="目标源组",
        null=True,
        blank=True,
    )
    target = models.JSONField(
        "目标环境",
        default=dict,
        help_text="Target 契约字段（platform/architecture/python_version 等）",
    )
    requirements_digest = models.CharField("请求摘要", max_length=64, db_index=True)
    requirements_text = models.TextField("依赖清单原文", blank=True, default="")
    idempotency_key = models.CharField("幂等键", max_length=200, db_index=True)
    status = models.CharField("状态", max_length=20, choices=STATUS_CHOICES, default=STATUS_QUEUED, db_index=True)
    failure_reason = models.CharField("失败原因", max_length=300, blank=True, default="")
    progress_json = models.JSONField("预热进度", default=dict, blank=True,
                                    db_default=models.Value({}, output_field=models.JSONField()))
    # 尝试代次：重试新建关联尝试；只传任务 ID 与尝试代次给 worker
    attempt_count = models.PositiveIntegerField("尝试代次", default=0)
    created_at = models.DateTimeField("创建时间", auto_now_add=True)
    updated_at = models.DateTimeField("更新时间", auto_now=True)
    finished_at = models.DateTimeField("结束时间", null=True, blank=True)

    class Meta:
        verbose_name = "pip 预热任务"
        verbose_name_plural = verbose_name
        constraints = [
            # 同作用域同幂等键唯一；同键不同载荷由服务层比对摘要报冲突
            models.UniqueConstraint(
                fields=["idempotency_key"],
                condition=models.Q(plugin_id="", project_id=""),
                name="uniq_preheat_job_admin_scope",
            ),
        ]

    def __str__(self) -> str:
        """管理后台展示。"""
        return f"preheat:{self.id}({self.status})"

    @property
    def is_active(self) -> bool:
        """是否仍处活动态（可取消/可推进）。"""
        return self.status in PreheatJob.ACTIVE_STATUSES

    @property
    def is_terminal(self) -> bool:
        """是否已终态（不可推进、不可复活）。"""
        return self.status in (
            PreheatJob.STATUS_SUCCEEDED,
            PreheatJob.STATUS_FAILED,
            PreheatJob.STATUS_CANCELLED,
            PreheatJob.STATUS_PARTIAL,
        )


class PreheatItem(models.Model):
    """预热任务的逐文件条目：解析结果与下载结论（T09）。

    重试只补缺失文件：成功条目跨尝试保留复用。
    """

    RESULT_PENDING = "pending"
    RESULT_SUCCEEDED = "succeeded"
    RESULT_FAILED = "failed"
    RESULT_SKIPPED = "skipped"
    RESULT_CHOICES = (
        (RESULT_PENDING, "待处理"),
        (RESULT_SUCCEEDED, "成功"),
        (RESULT_FAILED, "失败"),
        (RESULT_SKIPPED, "跳过（已缓存）"),
    )

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    job = models.ForeignKey(
        PreheatJob,
        on_delete=models.CASCADE,
        related_name="items",
        verbose_name="所属任务",
    )
    canonical_name = models.CharField("规范包名", max_length=200)
    filename = models.CharField("文件名", max_length=400, blank=True, default="")
    artifact = models.ForeignKey(
        Artifact,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="preheat_items",
        verbose_name="缓存文件",
    )
    result = models.CharField("结果", max_length=16, choices=RESULT_CHOICES, default=RESULT_PENDING, db_index=True)
    failure_reason = models.CharField("失败原因", max_length=300, blank=True, default="")
    created_at = models.DateTimeField("创建时间", auto_now_add=True)
    updated_at = models.DateTimeField("更新时间", auto_now=True)

    class Meta:
        verbose_name = "pip 预热条目"
        verbose_name_plural = verbose_name
        constraints = [
            models.UniqueConstraint(
                fields=["job", "canonical_name", "filename"],
                name="uniq_preheat_item_job_file",
            ),
        ]

    def __str__(self) -> str:
        """管理后台展示。"""
        return f"{self.job_id}:{self.canonical_name}/{self.filename}"
