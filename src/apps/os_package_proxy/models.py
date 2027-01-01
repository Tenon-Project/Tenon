"""系统软件包仓库、冻结代次、节点凭证与内容寻址缓存的持久事实。"""
from __future__ import annotations

import uuid
from django.db import models
from django.utils import timezone


class Identity(models.Model):
    """API 稳定标识。"""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)

    class Meta:
        abstract = True


class RepoGroup(Identity):
    """按节点系统匹配的一组受信仓库。"""

    group_id = models.SlugField(max_length=64, unique=True)
    name = models.CharField(max_length=128)
    os_family = models.CharField(max_length=16, choices=(("debian", "Debian"), ("rhel", "RPM"), ("alpine","Alpine"), ("openwrt","OpenWrt")))
    enabled = models.BooleanField(default=True)
    is_default_for_family = models.BooleanField(default=False)
    policy_revision = models.PositiveIntegerField(default=1)
    is_frozen = models.BooleanField(default=False)
    frozen_at = models.DateTimeField(null=True)
    frozen_by = models.CharField(max_length=64, blank=True)
    freeze_note = models.CharField(max_length=256, blank=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=("os_family",), condition=models.Q(is_default_for_family=True),
                                               name="osrepo_family_default")]


class Repository(Identity):
    """APT/YUM 上游代理或内部托管仓库的信任域。"""

    repo_slug = models.SlugField(unique=True, max_length=64)
    name = models.CharField(max_length=128)
    format = models.CharField(max_length=3, choices=(("apt", "APT"), ("yum", "YUM"), ("apk","APK")))
    apk_schema = models.CharField(max_length=4,default="auto")
    apk_layout = models.CharField(max_length=16,default="alpine")
    allowed_branches = models.JSONField(default=list)
    allowed_arches = models.JSONField(default=list)
    allowed_targets = models.JSONField(default=list)
    allowed_feeds = models.JSONField(default=list)
    allowed_kernels = models.JSONField(default=list)
    signing_key_algorithm = models.CharField(max_length=24,default="openpgp")
    signing_public_keys_json = models.JSONField(default=list)
    repo_mode = models.CharField(max_length=8, choices=(("proxy", "Proxy"), ("hosted", "Hosted")), default="proxy")
    suites = models.JSONField(default=list)
    components = models.JSONField(default=list)
    architectures = models.JSONField(default=list)
    repo_name = models.CharField(max_length=128, blank=True)
    gpgcheck = models.BooleanField(default=True)
    repo_gpgcheck = models.BooleanField(default=True)
    module_hotfixes = models.BooleanField(default=False)
    use_path_variables = models.BooleanField(default=False)
    allowed_releasevers = models.JSONField(default=list)
    allowed_basearches = models.JSONField(default=list)
    gpg_public_key = models.TextField(blank=True)
    encrypted_signing_key = models.TextField(blank=True, editable=False)
    metadata_hosts = models.JSONField(default=list)
    package_hosts = models.JSONField(default=list)
    metadata_ttl_seconds = models.PositiveIntegerField(default=300)


class RepoGroupMembership(Identity):
    """组对受信仓库及其各分区的冻结快照引用。"""

    group = models.ForeignKey(RepoGroup, on_delete=models.CASCADE, related_name="memberships")
    repository = models.ForeignKey(Repository, on_delete=models.PROTECT, related_name="memberships")
    priority = models.PositiveIntegerField(default=100)
    enabled = models.BooleanField(default=True)
    pinned_releases_json = models.JSONField(default=dict)

    class Meta:
        constraints = [models.UniqueConstraint(fields=("group", "repository"), name="osrepo_membership")]


class RepoMirror(Identity):
    """同一信任域内的上游与独立网络代理。"""

    repository = models.ForeignKey(Repository, on_delete=models.CASCADE, related_name="mirrors")
    base_url = models.CharField(max_length=700)
    priority = models.PositiveIntegerField(default=100)
    enabled = models.BooleanField(default=True)
    proxy_url = models.CharField(max_length=500, blank=True)
    encrypted_proxy_credentials = models.TextField(blank=True, editable=False)
    has_proxy_credentials = models.BooleanField(default=False)
    encrypted_credentials = models.TextField(blank=True, editable=False)
    has_credentials = models.BooleanField(default=False)
    health_status = models.CharField(max_length=12, default="unknown")
    health_checked_at = models.DateTimeField(null=True)
    retry_at = models.DateTimeField(null=True)
    latency_ms = models.PositiveIntegerField(null=True)
    download_bps = models.PositiveBigIntegerField(null=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=("repository", "base_url"), name="osrepo_mirror_url")]


class RepoGroupRule(Identity):
    """按受控字段匹配系统配置，数值小者优先。"""

    group = models.ForeignKey(RepoGroup, on_delete=models.CASCADE, related_name="rules")
    priority = models.PositiveIntegerField(default=100)
    enabled = models.BooleanField(default=True)
    package_manager = models.CharField(max_length=16, blank=True)
    linux_id = models.CharField(max_length=64, blank=True)
    version_pattern = models.CharField(max_length=64, blank=True)
    architecture = models.CharField(max_length=32, blank=True)


class CachePolicy(models.Model):
    """独立容量预算和快照保留策略。"""

    id = models.PositiveSmallIntegerField(primary_key=True, default=1)
    max_cache_bytes = models.PositiveBigIntegerField(default=50 * 1024**3)
    metadata_retention_generations = models.PositiveSmallIntegerField(default=2)
    stale_if_error_max_seconds = models.PositiveIntegerField(default=604800)
    unused_days_threshold = models.PositiveIntegerField(default=30)
    online_fallback_on_full = models.BooleanField(default=False)

    class Meta:
        constraints = [
            models.CheckConstraint(condition=models.Q(id=1), name="osrepo_policy_singleton"),
            models.CheckConstraint(condition=models.Q(metadata_retention_generations__gte=2), name="osrepo_min_generations"),
        ]


class CleanupExecution(models.Model):
    """按 Guard 授权单去重的清理执行记录。"""

    guard_id = models.CharField(max_length=128, primary_key=True)
    requested_by = models.CharField(max_length=64)
    target_free_bytes = models.PositiveBigIntegerField()
    result = models.JSONField(null=True)
    created_at = models.DateTimeField(auto_now_add=True)


class OsProxySession(Identity):
    """短时维护任务的凭证摘要与仓库授权范围。"""

    token_digest = models.CharField(max_length=64, unique=True)
    task_id = models.CharField(max_length=128, db_index=True)
    actor_id = models.CharField(max_length=64)
    node_id = models.CharField(max_length=64)
    plugin_id = models.CharField(max_length=128, blank=True)
    group = models.ForeignKey(RepoGroup, on_delete=models.PROTECT)
    allowed_repositories = models.JSONField(default=list)
    expires_at = models.DateTimeField(db_index=True)
    revoked_at = models.DateTimeField(null=True)


class NodeRepoBinding(Identity):
    """按节点轮换、即时撤销的长期托管授权。"""

    node = models.OneToOneField("node_manager.Node", on_delete=models.CASCADE)
    group = models.ForeignKey(RepoGroup, on_delete=models.PROTECT)
    assignment_mode = models.CharField(max_length=16, default="manual")
    token_digest = models.CharField(max_length=64, null=True, unique=True)
    credential_version = models.PositiveIntegerField(default=1)
    rotated_at = models.DateTimeField(null=True)
    revoked_at = models.DateTimeField(null=True)
    config_state = models.CharField(max_length=16, default="unmanaged")
    backup_snapshot_id = models.CharField(max_length=128, blank=True)
    last_applied_revision = models.PositiveIntegerField(default=0)
    last_error = models.CharField(max_length=256, blank=True)


class MetadataRelease(Identity):
    """单镜像上的已验证发布代次；旧代与冻结代同现行代并存。"""

    repository = models.ForeignKey(Repository, on_delete=models.CASCADE, related_name="releases")
    entry_key = models.CharField(max_length=256)
    upstream_mirror = models.ForeignKey(RepoMirror, null=True, on_delete=models.PROTECT)
    raw_objects = models.JSONField(default=dict)
    content_sha256 = models.CharField(max_length=64)
    etag = models.CharField(max_length=256, blank=True)
    last_modified = models.DateTimeField(null=True)
    fetched_at = models.DateTimeField(auto_now_add=True)
    replaced_at = models.DateTimeField(null=True)
    advisory_state = models.CharField(max_length=24,default="not_configured")
    advisory_digest = models.CharField(max_length=64,blank=True)
    expires_at = models.DateTimeField()
    is_current = models.BooleanField(default=False)
    is_pinned = models.BooleanField(default=False)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=("repository", "entry_key", "content_sha256"), name="osrepo_release_content"),
            models.UniqueConstraint(fields=("repository", "entry_key"), condition=models.Q(is_current=True), name="osrepo_current"),
        ]


class MetadataFileEntry(Identity):
    """由签名顶层清单授权的次级索引或辅助文件。"""

    release = models.ForeignKey(MetadataRelease, on_delete=models.CASCADE, related_name="files")
    relative_path = models.CharField(max_length=1024)
    expected_sha256 = models.CharField(max_length=64)
    size_bytes = models.PositiveBigIntegerField()
    index_kind = models.CharField(max_length=20)
    parse_status = models.CharField(max_length=12, default="none")

    class Meta:
        constraints = [models.UniqueConstraint(fields=("release", "relative_path"), name="osrepo_metadata_path")]


class PackageIndexEntry(Identity):
    """可复用的包描述；只通过某个获授权代次的关联对外可见。"""

    repository = models.ForeignKey(Repository, on_delete=models.CASCADE)
    releases = models.ManyToManyField(MetadataRelease, related_name="packages")
    release_partition = models.CharField(max_length=256)
    relative_path = models.CharField(max_length=1024)
    expected_sha256 = models.CharField(max_length=64,blank=True)
    digest_kind = models.CharField(max_length=24,default="file_sha256")
    source_package = models.CharField(max_length=255,blank=True)
    expected_index_digest = models.CharField(max_length=128,blank=True)
    size_bytes = models.PositiveBigIntegerField()
    package_name = models.CharField(max_length=255, db_index=True)
    epoch_version_release = models.CharField(max_length=255)
    architecture = models.CharField(max_length=32)
    depends_json = models.JSONField(default=list)
    provides_json = models.JSONField(default=list)
    is_security_update = models.BooleanField(default=False)

    class Meta:
        constraints = [models.UniqueConstraint(fields=("repository", "release_partition", "relative_path", "expected_index_digest"),
                                               name="osrepo_package_index_id")]

    def save(self,*args,**kwargs):
        if self.digest_kind=="file_sha256" and not self.expected_index_digest:
            self.expected_index_digest=self.expected_sha256
        super().save(*args,**kwargs)


class ApkTransferReservation(Identity):
    """在原始 APK 全包摘要可知前，有界、单飞、可回收的隔离验证空间。"""
    package=models.OneToOneField(PackageIndexEntry,on_delete=models.CASCADE)
    size_bytes=models.PositiveBigIntegerField()
    expires_at=models.DateTimeField(db_index=True)


class OsArtifact(Identity):
    """按仓库和摘要寻址、由代次独占写入的 S3 制品。"""

    repository = models.ForeignKey(Repository, on_delete=models.CASCADE)
    expected_sha256 = models.CharField(max_length=64)
    size_bytes = models.PositiveBigIntegerField()
    status = models.CharField(max_length=12, default="missing", db_index=True)
    download_generation = models.PositiveIntegerField(default=0)
    available_bytes = models.PositiveBigIntegerField(default=0)
    object_key = models.CharField(max_length=512, blank=True)
    last_access_at = models.DateTimeField(null=True)
    read_until = models.DateTimeField(null=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=("repository", "expected_sha256"), name="osrepo_artifact_content")]


class OsDownloadAttempt(Identity):
    """某次制品下载代次的终态记录。"""

    artifact = models.ForeignKey(OsArtifact, on_delete=models.CASCADE)
    generation = models.PositiveIntegerField()
    status = models.CharField(max_length=12, default="queued")
    created_at = models.DateTimeField(auto_now_add=True)
    heartbeat_at = models.DateTimeField(default=timezone.now)
    finished_at = models.DateTimeField(null=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=("artifact", "generation"), name="osrepo_attempt")]


class OsArtifactLock(Identity):
    """按锁拥有者保护制品免于清理。"""

    artifact = models.ForeignKey(OsArtifact, on_delete=models.CASCADE, related_name="locks")
    owner_kind = models.CharField(max_length=32)
    owner_id = models.CharField(max_length=128)

    class Meta:
        constraints = [models.UniqueConstraint(fields=("artifact", "owner_kind", "owner_id"), name="osrepo_artifact_lock")]


class OsPreheatJob(Identity):
    """幂等的预热申请，解析和下载由 Worker 实施。"""

    group = models.ForeignKey(RepoGroup, on_delete=models.PROTECT)
    architecture = models.CharField(max_length=32)
    packages_text = models.TextField()
    group_revision = models.PositiveBigIntegerField(default=0)
    actor_id = models.CharField(max_length=64)
    idempotency_key = models.CharField(max_length=128)
    status = models.CharField(max_length=16, default="queued")
    diagnostics = models.JSONField(default=dict)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=("actor_id", "idempotency_key"), name="osrepo_job_idempotency")]


class OsPreheatItem(Identity):
    """预热闭包内每个源制品的跟踪记录。"""

    job = models.ForeignKey(OsPreheatJob, on_delete=models.CASCADE, related_name="items")
    artifact = models.ForeignKey(OsArtifact, null=True,on_delete=models.PROTECT)
    package = models.ForeignKey(PackageIndexEntry,null=True,on_delete=models.PROTECT)
    size_bytes = models.PositiveBigIntegerField(default=0)
    attempts = models.PositiveSmallIntegerField(default=0)
    retry_after = models.DateTimeField(null=True)
    failure = models.CharField(max_length=50,blank=True)
    status = models.CharField(max_length=16, default="queued")
    available_bytes = models.PositiveBigIntegerField(default=0)

    class Meta:
        constraints = [models.UniqueConstraint(fields=("job","package"),name="osrepo_job_package")]


class OsPreheatSlot(Identity):
    """Cross-process bounded transfer permit, reclaimed after worker loss."""
    item=models.OneToOneField(OsPreheatItem,on_delete=models.CASCADE)
    package=models.OneToOneField(PackageIndexEntry,on_delete=models.CASCADE)
    upstream=models.CharField(max_length=255,db_index=True)
    expires_at=models.DateTimeField(db_index=True)


class HostedPackageUpload(Identity):
    """私有包暂存上传操作。"""

    repository = models.ForeignKey(Repository, on_delete=models.PROTECT)
    actor_id = models.CharField(max_length=64)
    expected_sha256 = models.CharField(max_length=64)
    size_bytes = models.PositiveBigIntegerField()
    object_key = models.CharField(max_length=512)
    status = models.CharField(max_length=16, default="pending")
    created_at = models.DateTimeField(auto_now_add=True)


class HostedPackage(Identity):
    """验证后的托管包事实，由索引构建 Worker 消费。"""

    repository = models.ForeignKey(Repository, on_delete=models.PROTECT)
    artifact = models.OneToOneField(OsArtifact, on_delete=models.PROTECT)
    package_name = models.CharField(max_length=255)
    epoch_version_release = models.CharField(max_length=255)
    architecture = models.CharField(max_length=32)
    parsed_headers = models.JSONField(default=dict)

    class Meta:
        constraints = [models.UniqueConstraint(fields=("repository", "package_name", "epoch_version_release", "architecture"),
                                               name="osrepo_hosted_identity")]


class HostedUploadPart(models.Model):
    """按上传会话、位置固定的不可变分块，可幂等断点续传。"""

    upload = models.ForeignKey(HostedPackageUpload, on_delete=models.CASCADE, related_name="parts")
    position = models.PositiveIntegerField()
    ready = models.BooleanField(default=False)
    sha256 = models.CharField(max_length=64)
    size_bytes = models.PositiveIntegerField()
    object_key = models.CharField(max_length=512)

    class Meta:
        constraints = [models.UniqueConstraint(fields=("upload","position"),name="osrepo_upload_part_position")]


class ManagedPlaybookPackageReceipt(Identity):
    """Bounded replay guard. A lost SSH acknowledgement is never retried automatically."""
    node=models.ForeignKey("node_manager.Node",on_delete=models.PROTECT)
    actor_id=models.CharField(max_length=64)
    binding=models.CharField(max_length=64)
    transport=models.CharField(max_length=16)
    status=models.CharField(max_length=24,default="pending")
    operation_id=models.UUIDField(null=True)
    updated_at=models.DateTimeField(auto_now=True)


class PackageAdvisoryEntry(Identity):
    """与快照保持同代的离线勘误索引。"""

    release = models.ForeignKey(MetadataRelease, on_delete=models.CASCADE, related_name="advisories")
    advisory_id = models.CharField(max_length=255)
    severity = models.CharField(max_length=16, blank=True)
    cve_ids = models.JSONField(default=list)
    fixed_packages_json = models.JSONField(default=list)

    class Meta:
        constraints = [models.UniqueConstraint(fields=("release", "advisory_id"), name="osrepo_advisory")]
