import uuid

from django.db import models

from src.apps.node_manager.models import Node
from src.apps.user_manager.models import User


class DockerRegistryAccount(models.Model):
    """Docker 镜像仓库账户，用于存储外部仓库（Docker Hub、Harbor 等）的认证信息。

    支持 global（全局共享）和 node（节点专属）两种作用域。
    密码使用 AES-256-GCM 对称加密存储，API 响应中永远不返回明文。
    """

    SCOPE_CHOICES = [
        ('global', '全局'),
        ('node', '节点'),
    ]
    PROTOCOL_CHOICES = [
        ('https', 'HTTPS'),
        ('http', 'HTTP'),
    ]
    STATUS_CHOICES = [
        ('active', '正常'),
        ('failed', '验证失败'),
    ]

    id = models.BigAutoField("账户ID", primary_key=True)
    name = models.CharField("显示名称", max_length=128, unique=True)
    registry_url = models.CharField("仓库地址", max_length=512, help_text="仓库主机地址，如 docker.io、harbor.example.com:8443")
    protocol = models.CharField("协议", max_length=8, choices=PROTOCOL_CHOICES, default="https")
    username = models.CharField("认证用户名", max_length=256, blank=True, default="")
    encrypted_password = models.TextField("加密密码", blank=True, default="", help_text="AES-256-GCM 加密后的密码，API 响应中不返回")
    proxy_url = models.CharField("Docker Hub 专用代理", max_length=500, blank=True, default="", db_default="")
    encrypted_proxy_credentials = models.TextField(blank=True, default="", db_default="", editable=False)
    auth_enabled = models.BooleanField("需要认证", default=False, help_text="是否需要用户名/密码认证")
    is_default = models.BooleanField("默认仓库", default=False, help_text="是否为默认 Docker Hub 仓库账户")
    is_insecure = models.BooleanField("不安全仓库", default=False, help_text="是否为 HTTP 不安全仓库（需节点显式允许）")
    scope = models.CharField("作用域", max_length=16, choices=SCOPE_CHOICES, default="global")
    node = models.ForeignKey(
        Node, on_delete=models.CASCADE, null=True, blank=True,
        related_name="docker_registry_accounts", verbose_name="关联节点",
        help_text="scope=node 时关联的节点",
    )
    status = models.CharField("验证状态", max_length=16, choices=STATUS_CHOICES, default="active")
    status_message = models.TextField("状态信息", blank=True, default="", help_text="验证失败时的错误信息")
    last_verified_at = models.DateTimeField("最后验证时间", null=True, blank=True)
    creator = models.ForeignKey(
        User, on_delete=models.SET_NULL, null=True, blank=True,
        related_name="created_docker_registry_accounts", verbose_name="创建者",
    )
    created_at = models.DateTimeField("创建时间", auto_now_add=True)
    updated_at = models.DateTimeField("更新时间", auto_now=True)

    class Meta:
        """定义数据库表名、排序和唯一约束元数据。"""
        db_table = "docker_registry_account"
        db_table_comment = "Docker 镜像仓库账户"
        ordering = ["-is_default", "name"]
        constraints = [
            models.UniqueConstraint(
                fields=["registry_url", "scope"],
                condition=models.Q(node__isnull=True),
                name="uniq_registry_account_global",
            ),
            models.UniqueConstraint(
                fields=["registry_url", "scope", "node"],
                condition=models.Q(node__isnull=False),
                name="uniq_registry_account_node",
            ),
        ]

    def __str__(self) -> str:
        """返回包含名称、仓库地址和作用域的可读表示。

        Returns:
            仓库账户可读字符串。
        """
        scope_label = "全局" if self.scope == "global" else f"节点({self.node_id})"
        return f"{self.name} ({self.registry_url}, {scope_label})"


class ContainerImage(models.Model):
    """容器镜像元数据记录。"""

    STATUS_CHOICES = [
        ('draft', '待上传'),
        ('ready', '可分发'),
        ('disabled', '已禁用'),
    ]

    ARCH_CHOICES = [
        ('x86_64', 'X86_64'),
        ('arm64', 'ARM64'),
        ('loongarch64', 'LoongArch64'),
        ('multi', '多架构'),
        ('other', '其他'),
    ]

    SOURCE_CHOICES = [
        ('manual', '手动上传'),
        ('public_pull', '公网拉取'),
        ('docker_push', 'Docker Push'),
        ('docker_build', 'Docker Build'),
    ]

    SCAN_STATUS_CHOICES = [
        ('pending', '等待扫描'),
        ('running', '扫描中'),
        ('completed', '扫描完成'),
        ('failed', '扫描失败'),
        ('skipped', '跳过扫描'),
    ]

    id = models.UUIDField("镜像ID", primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField("镜像名称", max_length=255)
    repository = models.CharField("仓库地址", max_length=255)
    tag = models.CharField("标签", max_length=128)
    architecture = models.CharField("架构", max_length=32, choices=ARCH_CHOICES, default='x86_64')
    digest = models.CharField("镜像摘要", max_length=128, blank=True, default='')
    media_type = models.CharField("Manifest媒体类型", max_length=255, blank=True, default='')
    source_type = models.CharField("来源类型", max_length=32, choices=SOURCE_CHOICES, default='manual')
    source_reference = models.CharField("来源引用", max_length=512, blank=True, default='')
    registry_path = models.CharField("Registry存储路径", max_length=512, blank=True, default='')
    platforms = models.JSONField("平台列表", default=list, blank=True)
    description = models.TextField("描述", blank=True, default='')
    status = models.CharField("状态", max_length=20, choices=STATUS_CHOICES, default='draft')
    total_size = models.BigIntegerField("总大小", default=0)
    object_prefix = models.CharField("S3存储对象前缀", max_length=512, unique=True)
    manifest_object = models.CharField("Manifest对象", max_length=512, blank=True, default='')
    config_object = models.CharField("配置对象", max_length=512, blank=True, default='')
    immutable = models.BooleanField("不可变标签", default=False)
    scan_status = models.CharField("漏洞扫描状态", max_length=20, choices=SCAN_STATUS_CHOICES, default='pending')
    total_vulnerabilities = models.IntegerField("漏洞总数", default=0)
    critical_count = models.IntegerField("严重漏洞数", default=0)
    high_count = models.IntegerField("高危漏洞数", default=0)
    medium_count = models.IntegerField("中危漏洞数", default=0)
    low_count = models.IntegerField("低危漏洞数", default=0)
    scan_timestamp = models.DateTimeField("扫描时间", null=True, blank=True)
    created_at = models.DateTimeField("创建时间", auto_now_add=True)
    updated_at = models.DateTimeField("更新时间", auto_now=True)
    creator = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, related_name='container_images')

    class Meta:
        """定义容器镜像表名、唯一性及默认排序。"""
        db_table = 'container_image'
        db_table_comment = '容器镜像'
        unique_together = [('repository', 'tag', 'architecture')]
        ordering = ['-created_at']


class ContainerImageArtifact(models.Model):
    """容器镜像关联的制品对象记录。"""

    TYPE_CHOICES = [
        ('manifest', 'Manifest'),
        ('config', 'Config'),
        ('layer', 'Layer'),
        ('archive', '镜像归档'),
        ('other', '其他'),
    ]

    id = models.UUIDField("制品ID", primary_key=True, default=uuid.uuid4, editable=False)
    image = models.ForeignKey(ContainerImage, on_delete=models.CASCADE, related_name='artifacts')
    artifact_type = models.CharField("制品类型", max_length=20, choices=TYPE_CHOICES, default='layer')
    file_name = models.CharField("文件名", max_length=255)
    object_name = models.CharField("S3存储对象名", max_length=512)
    digest = models.CharField("摘要", max_length=128, blank=True, default='')
    media_type = models.CharField("媒体类型", max_length=255, blank=True, default='')
    size = models.BigIntegerField("大小", default=0)
    uploaded = models.BooleanField("是否已上传", default=False)
    created_at = models.DateTimeField("创建时间", auto_now_add=True)
    updated_at = models.DateTimeField("更新时间", auto_now=True)

    class Meta:
        """定义镜像制品表名、唯一性及默认排序。"""
        db_table = 'container_image_artifact'
        db_table_comment = '容器镜像制品'
        unique_together = [('image', 'file_name')]
        ordering = ['artifact_type', 'file_name']


class ContainerImageImportTask(models.Model):
    """从公网镜像仓库拉取导入容器镜像的任务记录。"""

    STATUS_CHOICES = [
        ('pending', '等待中'),
        ('running', '拉取中'),
        ('success', '已完成'),
        ('failed', '失败'),
    ]

    id = models.UUIDField("任务ID", primary_key=True, default=uuid.uuid4, editable=False)
    source_reference = models.CharField("公网镜像引用", max_length=512)
    target_repository = models.CharField("目标仓库", max_length=255)
    target_tag = models.CharField("目标标签", max_length=128, default='latest')
    architecture = models.CharField("目标架构", max_length=32, choices=ContainerImage.ARCH_CHOICES, default='multi')
    status = models.CharField("状态", max_length=20, choices=STATUS_CHOICES, default='pending')
    progress = models.JSONField("进度", default=dict, blank=True)
    error_message = models.TextField("错误信息", blank=True, default='')
    image = models.ForeignKey(ContainerImage, on_delete=models.SET_NULL, null=True, blank=True, related_name='import_tasks')
    registry_account = models.ForeignKey(
        DockerRegistryAccount, on_delete=models.SET_NULL, null=True, blank=True,
        related_name="import_tasks", verbose_name="仓库账户",
        help_text="导入时使用的仓库账户，为空则匿名拉取",
    )
    creator = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True, related_name='container_image_import_tasks')
    created_at = models.DateTimeField("创建时间", auto_now_add=True)
    started_at = models.DateTimeField("开始时间", null=True, blank=True)
    finished_at = models.DateTimeField("完成时间", null=True, blank=True)

    class Meta:
        """定义公网拉取任务表名及默认排序。"""
        db_table = 'container_image_import_task'
        db_table_comment = '容器镜像公网拉取任务'
        ordering = ['-created_at']


class ContainerImagePushSession(models.Model):
    """Docker Registry 临时 Push/Pull 认证会话记录。"""

    STATUS_CHOICES = [
        ('active', '有效'),
        ('revoked', '已撤销'),
        ('expired', '已过期'),
    ]
    PURPOSE_CHOICES = [
        ('push', 'Push'),
        ('pull', 'Pull'),
    ]

    id = models.UUIDField("会话ID", primary_key=True, default=uuid.uuid4, editable=False)
    repository = models.CharField("仓库地址", max_length=255)
    tag = models.CharField("标签", max_length=128, default='latest')
    architecture = models.CharField("架构", max_length=32, choices=ContainerImage.ARCH_CHOICES, default='multi')
    purpose = models.CharField("用途", max_length=16, choices=PURPOSE_CHOICES, default='push')
    username = models.CharField("临时用户名", max_length=96, unique=True)
    password_hash = models.CharField("密码哈希", max_length=128)
    password_salt = models.CharField("密码盐", max_length=64)
    status = models.CharField("状态", max_length=20, choices=STATUS_CHOICES, default='active')
    expires_at = models.DateTimeField("过期时间")
    last_used_at = models.DateTimeField("最后使用时间", null=True, blank=True)
    created_at = models.DateTimeField("创建时间", auto_now_add=True)
    creator = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True, related_name='container_image_push_sessions')
    auto_scope = models.BooleanField(default=False, db_default=False)
    pending_pushes = models.JSONField(default=dict, blank=True, db_default={})
    published_pushes = models.JSONField(default=dict, blank=True, db_default={})
    last_reconcile_at = models.DateTimeField(null=True, blank=True, db_default=None)

    class Meta:
        """定义 Push/Pull 临时会话表名及默认排序。"""
        db_table = 'container_image_push_session'
        db_table_comment = '容器镜像Push临时会话'
        ordering = ['-created_at']


class ContainerImageBuildTask(models.Model):
    """容器镜像 Docker Build 构建任务记录。"""

    STATUS_CHOICES = [
        ('pending', '等待中'),
        ('running', '构建中'),
        ('success', '已完成'),
        ('failed', '失败'),
        ('canceled', '已取消'),
    ]

    RUNNER_CHOICES = [
        ('panel', '面板服务器'),
        ('node', '指定节点'),
        ('cluster', '指定集群'),
    ]

    id = models.UUIDField("任务ID", primary_key=True, default=uuid.uuid4, editable=False)
    context_url = models.URLField("Build Context URL", max_length=2048, blank=True, default='')
    dockerfile = models.CharField("Dockerfile路径", max_length=255, default='Dockerfile')
    target_repository = models.CharField("目标仓库", max_length=255)
    target_tag = models.CharField("目标标签", max_length=128, default='latest')
    architecture = models.CharField("目标架构", max_length=32, choices=ContainerImage.ARCH_CHOICES, default='multi')
    runner = models.CharField("运行位置", max_length=16, choices=RUNNER_CHOICES, default='panel')
    node_uuid = models.CharField("节点UUID", max_length=64, blank=True, default='')
    group_id = models.IntegerField("集群ID", null=True, blank=True)
    status = models.CharField("状态", max_length=20, choices=STATUS_CHOICES, default='pending')
    cancel_requested = models.BooleanField("请求取消", default=False)
    progress = models.JSONField("进度", default=dict, blank=True)
    error_message = models.TextField("错误信息", blank=True, default='')
    created_at = models.DateTimeField("创建时间", auto_now_add=True)
    started_at = models.DateTimeField("开始时间", null=True, blank=True)
    finished_at = models.DateTimeField("完成时间", null=True, blank=True)
    image = models.ForeignKey(ContainerImage, on_delete=models.SET_NULL, null=True, blank=True, related_name='build_tasks')
    creator = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True, related_name='container_image_build_tasks')
    canceled_by = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True, related_name='canceled_container_image_build_tasks')
    build_context_version = models.ForeignKey(
        'ContainerImageBuildContextVersion',
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='build_tasks',
        verbose_name="Build Context版本",
    )

    class Meta:
        """定义构建任务表名及默认排序。"""
        db_table = 'container_image_build_task'
        db_table_comment = '容器镜像Docker Build任务'
        ordering = ['-created_at']


class ContainerImageBuildContext(models.Model):
    """容器镜像 Docker Build Context 仓库元信息。"""

    SOURCE_TYPE_CHOICES = [
        ('directory', '目录上传'),
        ('editor', '在线编辑'),
        ('git', 'Git仓库'),
    ]

    id = models.UUIDField("Build Context ID", primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField("名称", max_length=128)
    description = models.TextField("描述", blank=True, default='')
    default_branch = models.CharField("默认分支", max_length=128, default='main')
    default_dockerfile = models.CharField("默认Dockerfile路径", max_length=255, default='Dockerfile')
    source_type = models.CharField("来源类型", max_length=16, choices=SOURCE_TYPE_CHOICES, default='directory')
    repo_path = models.CharField("Git仓库路径", max_length=512, blank=True, default='')
    head_commit = models.CharField("当前提交", max_length=64, blank=True, default='')
    created_at = models.DateTimeField("创建时间", auto_now_add=True)
    updated_at = models.DateTimeField("更新时间", auto_now=True)
    creator = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True, related_name='container_image_build_contexts')
    latest_version = models.ForeignKey(
        'ContainerImageBuildContextVersion',
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='+',
        verbose_name="最新版本",
    )

    class Meta:
        """定义 Build Context 表名、排序及唯一约束。"""
        db_table = 'container_image_build_context'
        db_table_comment = '容器镜像Docker Build Context'
        ordering = ['name']
        constraints = [
            models.UniqueConstraint(fields=('name',), name='uniq_container_build_context_name'),
        ]


class ContainerImageBuildContextVersion(models.Model):
    """容器镜像 Docker Build Context 的不可变版本快照记录。"""

    SOURCE_TYPE_CHOICES = [
        ('directory', '目录上传'),
        ('editor', '在线编辑'),
        ('git', 'Git仓库'),
    ]
    STATUS_CHOICES = [
        ('pending', '等待中'),
        ('ready', '可用'),
        ('failed', '失败'),
    ]

    id = models.UUIDField("Build Context版本ID", primary_key=True, default=uuid.uuid4, editable=False)
    version = models.CharField("版本号", max_length=128)
    source_type = models.CharField("来源类型", max_length=16, choices=SOURCE_TYPE_CHOICES, default='directory')
    status = models.CharField("状态", max_length=20, choices=STATUS_CHOICES, default='pending')
    source_object_name = models.CharField("来源归档对象名", max_length=512, blank=True, default='')
    branch = models.CharField("分支", max_length=128, default='main')
    commit_sha = models.CharField("Git提交", max_length=64, blank=True, default='')
    commit_message = models.CharField("提交信息", max_length=255, blank=True, default='')
    object_name = models.CharField("归档对象名", max_length=512, blank=True, default='')
    content_sha256 = models.CharField("内容SHA256", max_length=64, blank=True, default='')
    size = models.BigIntegerField("大小", default=0)
    dockerfile = models.CharField("Dockerfile路径", max_length=255, default='Dockerfile')
    dockerfile_content = models.TextField("Dockerfile内容", blank=True, default='')
    manifest = models.JSONField("文件清单", default=dict, blank=True)
    error_message = models.TextField("错误信息", blank=True, default='')
    created_at = models.DateTimeField("创建时间", auto_now_add=True)
    updated_at = models.DateTimeField("更新时间", auto_now=True)
    context = models.ForeignKey(ContainerImageBuildContext, on_delete=models.CASCADE, related_name='versions')
    creator = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True, related_name='container_image_build_context_versions')

    class Meta:
        """定义 Build Context 版本表名、排序及唯一约束。"""
        db_table = 'container_image_build_context_version'
        db_table_comment = '容器镜像Docker Build Context版本'
        ordering = ['-created_at']
        constraints = [
            models.UniqueConstraint(fields=('context', 'version'), name='uniq_container_build_context_version'),
        ]
