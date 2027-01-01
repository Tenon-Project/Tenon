from rest_framework import serializers
from src.util.response_serializers import PaginationDataSerializer, PassthroughRepresentationMixin, response_serializer


DIGEST_RE = r"^(sha256:)?[a-fA-F0-9]{64}$"
ARCH_CHOICES = ("x86_64", "arm64", "loongarch64", "multi", "other")
STATUS_CHOICES = ("draft", "ready", "disabled")
SOURCE_CHOICES = ("manual", "public_pull", "docker_push")
ARTIFACT_TYPES = ("manifest", "config", "layer", "archive", "other")
IMPORT_STATUS_CHOICES = ("pending", "running", "success", "failed")
SCAN_STATUS_CHOICES = ("pending", "running", "completed", "failed", "skipped")
REGISTRY_ACCOUNT_SCOPE_CHOICES = ("global", "node")
REGISTRY_ACCOUNT_PROTOCOL_CHOICES = ("https", "http")
REGISTRY_ACCOUNT_STATUS_CHOICES = ("active", "failed")


class ContainerImageListQuerySerializer(serializers.Serializer):
    """容器镜像列表查询参数序列化器。"""
    page = serializers.IntegerField(required=False, default=1, min_value=1, help_text="容器镜像列表页码")
    pageSize = serializers.IntegerField(required=False, default=20, min_value=1, max_value=100, help_text="每页容器镜像数量")
    search = serializers.CharField(required=False, allow_blank=True, default="", help_text="容器镜像搜索关键词")
    status = serializers.ChoiceField(choices=STATUS_CHOICES, required=False, allow_blank=True, help_text="容器镜像状态过滤")
    architecture = serializers.ChoiceField(choices=ARCH_CHOICES, required=False, allow_blank=True, help_text="容器镜像架构过滤")
    source_type = serializers.ChoiceField(choices=SOURCE_CHOICES, required=False, allow_blank=True, help_text="容器镜像来源过滤")


class ContainerImageCreateSerializer(serializers.Serializer):
    """创建容器镜像请求序列化器。"""
    id = serializers.UUIDField(required=False, help_text="创建容器镜像时指定的镜像 ID")
    name = serializers.CharField(required=True, allow_blank=False, max_length=255, help_text="容器镜像名称")
    repository = serializers.CharField(required=True, allow_blank=False, max_length=255, help_text="容器镜像仓库地址")
    tag = serializers.CharField(required=False, allow_blank=False, max_length=128, default="latest", help_text="容器镜像标签")
    architecture = serializers.ChoiceField(choices=ARCH_CHOICES, required=False, default="x86_64", help_text="容器镜像架构")
    digest = serializers.RegexField(regex=DIGEST_RE, required=False, allow_blank=True, help_text="容器镜像摘要")
    description = serializers.CharField(required=False, allow_blank=True, default="", help_text="容器镜像描述")
    source_type = serializers.ChoiceField(choices=SOURCE_CHOICES, required=False, default="manual", help_text="容器镜像来源类型")
    source_reference = serializers.CharField(required=False, allow_blank=True, max_length=512, default="", help_text="容器镜像来源引用")


class ContainerImageUpdateSerializer(serializers.Serializer):
    """更新容器镜像请求序列化器。"""
    name = serializers.CharField(required=False, allow_blank=True, max_length=255, help_text="更新后的容器镜像名称")
    repository = serializers.CharField(required=False, allow_blank=True, max_length=255, help_text="更新后的容器镜像仓库地址")
    tag = serializers.CharField(required=False, allow_blank=True, max_length=128, help_text="更新后的容器镜像标签")
    architecture = serializers.ChoiceField(choices=ARCH_CHOICES, required=False, help_text="更新后的容器镜像架构")
    digest = serializers.RegexField(regex=DIGEST_RE, required=False, allow_blank=True, help_text="更新后的容器镜像摘要")
    description = serializers.CharField(required=False, allow_blank=True, help_text="更新后的容器镜像描述")
    source_type = serializers.ChoiceField(choices=SOURCE_CHOICES, required=False, help_text="更新后的容器镜像来源类型")
    source_reference = serializers.CharField(required=False, allow_blank=True, max_length=512, help_text="更新后的容器镜像来源引用")
    status = serializers.ChoiceField(choices=STATUS_CHOICES, required=False, help_text="更新后的容器镜像状态")


class ContainerImageStsSerializer(serializers.Serializer):
    """申请 S3 临时凭证请求序列化器。"""
    image_id = serializers.UUIDField(required=True, help_text="申请 S3存储 临时凭证的镜像 ID")
    mode = serializers.ChoiceField(choices=("upload", "download", "readwrite"), required=False, default="download", help_text="S3存储 临时凭证权限模式")
    expires = serializers.IntegerField(required=False, min_value=1, max_value=43200, help_text="S3存储 临时凭证有效期秒数")


class PushSessionCreateSerializer(serializers.Serializer):
    """创建 Push 临时会话请求序列化器。"""
    repository = serializers.CharField(required=False, allow_blank=False, max_length=255, help_text="Push 会话目标仓库地址")
    auto_scope = serializers.BooleanField(required=False, default=False, help_text="实际推送时原子绑定唯一仓库并自动同步")
    tag = serializers.CharField(required=False, allow_blank=False, max_length=128, default="latest", help_text="Push 会话目标标签")
    architecture = serializers.ChoiceField(choices=ARCH_CHOICES, required=False, default="multi", help_text="Push 会话目标架构")
    expires = serializers.IntegerField(required=False, min_value=1, max_value=21600, help_text="Push 会话有效期秒数")

    def validate(self, attrs):
        if not attrs.get("auto_scope") and not attrs.get("repository"):
            raise serializers.ValidationError("参数不完整")
        return attrs


class PullSessionCreateSerializer(serializers.Serializer):
    """创建 Pull 临时会话请求序列化器。"""
    image_id = serializers.UUIDField(required=False, help_text="Pull 会话目标镜像 ID")
    repository = serializers.CharField(required=False, allow_blank=True, max_length=255, help_text="Pull 会话目标仓库地址")
    tag = serializers.CharField(required=False, allow_blank=True, max_length=128, default="latest", help_text="Pull 会话目标标签")
    expires = serializers.IntegerField(required=False, min_value=1, max_value=3600, help_text="Pull 会话有效期秒数")

    def validate(self, attrs):
        """校验必须提供镜像 ID 或完整的仓库与标签。

        Args:
            attrs: 待校验的反序列化字段字典。

        Returns:
            校验通过后的字段字典。

        Raises:
            serializers.ValidationError: 未提供镜像 ID 且缺少仓库或标签。
        """
        if not attrs.get("image_id") and (not attrs.get("repository") or not attrs.get("tag")):
            raise serializers.ValidationError("参数不完整")
        return attrs


class PushSessionListQuerySerializer(serializers.Serializer):
    """Push 临时会话列表查询参数序列化器。"""
    page = serializers.IntegerField(required=False, default=1, min_value=1, help_text="Push 会话列表页码")
    pageSize = serializers.IntegerField(required=False, default=10, min_value=1, max_value=50, help_text="每页 Push 会话数量")


class RegistryInfoQuerySerializer(serializers.Serializer):
    """仓库连接信息查询参数序列化器。"""
    repository = serializers.CharField(required=False, allow_blank=True, default="library/nginx", help_text="镜像仓库示例仓库地址")
    tag = serializers.CharField(required=False, allow_blank=True, default="latest", help_text="镜像仓库示例标签")


class ImportTaskCreateSerializer(serializers.Serializer):
    """创建公网镜像导入任务请求序列化器。"""
    source_reference = serializers.CharField(required=False, allow_blank=True, max_length=512, help_text="公网导入源镜像引用")
    source = serializers.CharField(required=False, allow_blank=True, max_length=512, help_text="公网导入源镜像引用兼容字段")
    target_repository = serializers.CharField(required=False, allow_blank=True, max_length=255, help_text="公网导入目标仓库地址")
    target_tag = serializers.CharField(required=False, allow_blank=True, max_length=128, help_text="公网导入目标标签")
    architecture = serializers.ChoiceField(choices=ARCH_CHOICES, required=False, default="multi", help_text="公网导入目标架构")
    registry_account_id = serializers.IntegerField(required=False, allow_null=True, help_text="仓库账户 ID（用于认证拉取）")

    def validate(self, attrs):
        """校验必须提供 ``source_reference`` 或兼容字段 ``source``。

        Args:
            attrs: 待校验的反序列化字段字典。

        Returns:
            校验通过后的字段字典。

        Raises:
            serializers.ValidationError: 两个源镜像引用字段均为空。
        """
        if not attrs.get("source_reference") and not attrs.get("source"):
            raise serializers.ValidationError("参数不完整")
        return attrs


class ImportTaskListQuerySerializer(serializers.Serializer):
    """公网镜像导入任务列表查询参数序列化器。"""
    page = serializers.IntegerField(required=False, default=1, min_value=1, help_text="公网导入任务页码")
    pageSize = serializers.IntegerField(required=False, default=10, min_value=1, max_value=50, help_text="每页公网导入任务数量")
    status = serializers.ChoiceField(choices=IMPORT_STATUS_CHOICES, required=False, allow_blank=True, help_text="公网导入任务状态过滤")


class SyncPushedImageSerializer(serializers.Serializer):
    """同步已推送 Docker 镜像元数据请求序列化器。"""
    repository = serializers.CharField(required=True, allow_blank=False, max_length=255, help_text="同步 Push 镜像仓库地址")
    tag = serializers.CharField(required=False, allow_blank=False, max_length=128, default="latest", help_text="同步 Push 镜像标签")
    architecture = serializers.ChoiceField(choices=ARCH_CHOICES, required=False, default="multi", help_text="同步 Push 镜像架构")
    digest = serializers.RegexField(regex=DIGEST_RE, required=False, allow_blank=True, help_text="同步 Push 镜像摘要")
    media_type = serializers.CharField(required=False, allow_blank=True, max_length=255, help_text="同步 Push 镜像媒体类型")
    description = serializers.CharField(required=False, allow_blank=True, help_text="同步 Push 镜像描述")


class ArtifactCreateSerializer(serializers.Serializer):
    """创建镜像制品上传记录请求序列化器。"""
    artifact_type = serializers.ChoiceField(choices=ARTIFACT_TYPES, required=False, default="layer", help_text="镜像制品类型")
    file_name = serializers.CharField(required=True, allow_blank=False, max_length=255, help_text="镜像制品文件名")
    digest = serializers.RegexField(regex=DIGEST_RE, required=False, allow_blank=True, help_text="镜像制品摘要")
    media_type = serializers.CharField(required=False, allow_blank=True, max_length=255, help_text="镜像制品媒体类型")
    size = serializers.IntegerField(required=False, min_value=0, default=0, help_text="镜像制品大小字节数")


class ContainerImageCreatorSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """容器镜像创建者信息序列化器。"""
    id = serializers.IntegerField(required=False, help_text="容器镜像创建者用户 ID")
    user_name = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="容器镜像创建者用户名")


class ContainerImagePlatformSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """容器镜像多架构平台条目序列化器。"""
    os = serializers.CharField(required=False, allow_blank=True, help_text="镜像平台操作系统")
    architecture = serializers.CharField(required=False, allow_blank=True, help_text="镜像平台架构")
    variant = serializers.CharField(required=False, allow_blank=True, help_text="镜像平台架构变体")
    digest = serializers.CharField(required=False, allow_blank=True, help_text="镜像平台摘要")


class ContainerImageDescriptionParamsSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """容器镜像描述模板参数序列化器。"""
    source = serializers.CharField(required=False, allow_blank=True, help_text="容器镜像描述模板来源参数")


class ContainerImageErrorParamsSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """容器镜像错误模板参数序列化器。"""
    detail = serializers.CharField(required=False, allow_blank=True, help_text="容器镜像错误详情参数")
    digest = serializers.CharField(required=False, allow_blank=True, help_text="容器镜像错误摘要参数")
    status = serializers.IntegerField(required=False, allow_null=True, help_text="容器镜像错误状态码参数")


class ContainerImageArtifactDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """容器镜像制品响应数据序列化器。"""
    id = serializers.CharField(required=False, allow_blank=True, help_text="镜像制品 ID")
    image_id = serializers.CharField(required=False, allow_blank=True, help_text="镜像制品所属镜像 ID")
    artifact_type = serializers.CharField(required=False, allow_blank=True, help_text="镜像制品类型")
    file_name = serializers.CharField(required=False, allow_blank=True, help_text="镜像制品文件名")
    object_name = serializers.CharField(required=False, allow_blank=True, help_text="镜像制品 S3存储 对象名")
    digest = serializers.CharField(required=False, allow_blank=True, help_text="镜像制品摘要")
    media_type = serializers.CharField(required=False, allow_blank=True, help_text="镜像制品媒体类型")
    size = serializers.IntegerField(required=False, help_text="镜像制品大小字节数")
    uploaded = serializers.BooleanField(required=False, help_text="镜像制品是否已上传")
    created_at = serializers.DateTimeField(required=False, allow_null=True, help_text="镜像制品创建时间")
    updated_at = serializers.DateTimeField(required=False, allow_null=True, help_text="镜像制品更新时间")
    upload_url = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="镜像制品预签名上传地址")
    exists = serializers.BooleanField(required=False, help_text="镜像制品对象是否已存在")
    expires = serializers.IntegerField(required=False, help_text="镜像制品上传授权过期秒数")


class ContainerImageDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """容器镜像详情响应数据序列化器。"""
    id = serializers.CharField(required=False, allow_blank=True, help_text="容器镜像 ID")
    name = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="容器镜像名称")
    repository = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="容器镜像仓库地址")
    tag = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="容器镜像标签")
    architecture = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="容器镜像架构")
    digest = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="容器镜像摘要")
    media_type = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="容器镜像 Manifest 媒体类型")
    source_type = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="容器镜像来源类型")
    source_reference = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="容器镜像来源引用")
    registry_path = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="容器镜像 Registry 存储路径")
    platforms = ContainerImagePlatformSerializer(many=True, required=False, help_text="容器镜像平台列表")
    description = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="容器镜像描述")
    descriptionKey = serializers.CharField(required=False, allow_blank=True, help_text="容器镜像描述国际化键")
    descriptionParams = ContainerImageDescriptionParamsSerializer(required=False, help_text="容器镜像描述模板参数")
    status = serializers.CharField(required=False, allow_blank=True, help_text="容器镜像状态")
    total_size = serializers.IntegerField(required=False, help_text="容器镜像总大小字节数")
    push_reference = serializers.CharField(required=False, allow_blank=True, help_text="容器镜像 Push 引用地址")
    object_prefix = serializers.CharField(required=False, allow_blank=True, help_text="容器镜像 S3存储 对象前缀")
    manifest_object = serializers.CharField(required=False, allow_blank=True, help_text="容器镜像 Manifest 对象名")
    config_object = serializers.CharField(required=False, allow_blank=True, help_text="容器镜像 Config 对象名")
    created_at = serializers.DateTimeField(required=False, allow_null=True, help_text="容器镜像创建时间")
    updated_at = serializers.DateTimeField(required=False, allow_null=True, help_text="容器镜像更新时间")
    creator = ContainerImageCreatorSerializer(required=False, allow_null=True, help_text="容器镜像创建者")
    artifact_count = serializers.IntegerField(required=False, help_text="容器镜像制品总数")
    uploaded_artifact_count = serializers.IntegerField(required=False, help_text="容器镜像已上传制品数量")
    artifacts = ContainerImageArtifactDataSerializer(many=True, required=False, help_text="容器镜像制品列表")
    layer_info = serializers.DictField(required=False, help_text="经摘要校验的实际镜像层和平台")
    immutable = serializers.BooleanField(required=False, help_text="容器镜像是否不可变标签")
    scan_status = serializers.ChoiceField(choices=SCAN_STATUS_CHOICES, required=False, help_text="容器镜像漏洞扫描状态")
    scan_timestamp = serializers.DateTimeField(required=False, allow_null=True, help_text="容器镜像漏洞扫描时间")
    total_vulnerabilities = serializers.IntegerField(required=False, help_text="容器镜像漏洞总数")
    critical_count = serializers.IntegerField(required=False, help_text="容器镜像严重漏洞数")
    high_count = serializers.IntegerField(required=False, help_text="容器镜像高危漏洞数")
    medium_count = serializers.IntegerField(required=False, help_text="容器镜像中危漏洞数")
    low_count = serializers.IntegerField(required=False, help_text="容器镜像低危漏洞数")


class ContainerImageListDataSerializer(PaginationDataSerializer):
    """容器镜像分页列表数据序列化器。"""
    list = ContainerImageDataSerializer(many=True, help_text="容器镜像列表内容")


class RegistryInfoDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """镜像仓库连接信息响应数据序列化器。"""
    registry_url = serializers.CharField(required=False, allow_blank=True, help_text="镜像仓库服务 URL")
    registry_host = serializers.CharField(required=False, allow_blank=True, help_text="镜像仓库主机")
    storage_prefix = serializers.CharField(required=False, allow_blank=True, help_text="镜像仓库存储前缀")
    requires_login = serializers.BooleanField(required=False, help_text="镜像仓库是否需要登录")
    auth_configured = serializers.BooleanField(required=False, help_text="Docker Hub 账号认证是否已配置")
    sample_repository = serializers.CharField(required=False, allow_blank=True, help_text="镜像仓库示例仓库地址")
    sample_tag = serializers.CharField(required=False, allow_blank=True, help_text="镜像仓库示例标签")
    push_reference = serializers.CharField(required=False, allow_blank=True, help_text="镜像仓库 Push 示例引用")
    commandKeys = serializers.ListField(
        child=serializers.CharField(help_text="镜像仓库命令国际化键"),
        required=False,
        help_text="镜像仓库命令国际化键列表",
    )
    commands = serializers.ListField(
        child=serializers.CharField(help_text="镜像仓库操作命令"),
        required=False,
        help_text="镜像仓库命令列表",
    )
    noteKey = serializers.CharField(required=False, allow_blank=True, help_text="镜像仓库提示国际化键")


class S3CredentialSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """S3 临时凭证字段序列化器。"""
    access_key = serializers.CharField(required=False, allow_blank=True, help_text="S3存储 临时 Access Key")
    secret_key = serializers.CharField(required=False, allow_blank=True, help_text="S3存储 临时 Secret Key")
    session_token = serializers.CharField(required=False, allow_blank=True, help_text="S3存储 临时会话令牌")
    expiration = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="S3存储 临时凭证过期时间")


class S3CredentialsDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """S3 临时访问授权响应数据序列化器。"""
    endpoint = serializers.CharField(required=False, allow_blank=True, help_text="S3存储 访问地址")
    bucket = serializers.CharField(required=False, allow_blank=True, help_text="S3存储 存储桶")
    prefix = serializers.CharField(required=False, allow_blank=True, help_text="S3存储 授权对象前缀")
    mode = serializers.CharField(required=False, allow_blank=True, help_text="S3存储 授权模式")
    expires = serializers.IntegerField(required=False, help_text="S3存储 授权有效期秒数")
    credentials = S3CredentialSerializer(required=False, help_text="S3存储 临时凭证")


class PushSessionDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """Push 临时会话响应数据序列化器。"""
    id = serializers.CharField(required=False, allow_blank=True, help_text="Push 临时会话 ID")
    repository = serializers.CharField(required=False, allow_blank=True, help_text="Push 临时会话仓库地址")
    tag = serializers.CharField(required=False, allow_blank=True, help_text="Push 临时会话标签")
    architecture = serializers.CharField(required=False, allow_blank=True, help_text="Push 临时会话架构")
    purpose = serializers.CharField(required=False, allow_blank=True, help_text="Push 临时会话用途")
    auto_scope = serializers.BooleanField(required=False)
    published_pushes = serializers.DictField(required=False)
    username = serializers.CharField(required=False, allow_blank=True, help_text="Push 临时会话用户名")
    password = serializers.CharField(required=False, allow_blank=True, help_text="Push 临时会话密码")
    status = serializers.CharField(required=False, allow_blank=True, help_text="Push 临时会话状态")
    expires_at = serializers.DateTimeField(required=False, allow_null=True, help_text="Push 临时会话过期时间")
    last_used_at = serializers.DateTimeField(required=False, allow_null=True, help_text="Push 临时会话最后使用时间")
    created_at = serializers.DateTimeField(required=False, allow_null=True, help_text="Push 临时会话创建时间")
    registry_host = serializers.CharField(required=False, allow_blank=True, help_text="Push 临时会话镜像仓库主机")
    registry_url = serializers.CharField(required=False, allow_blank=True, help_text="Push 临时会话镜像仓库 URL")
    push_reference = serializers.CharField(required=False, allow_blank=True, help_text="Push 临时会话推送引用")
    commands = serializers.ListField(
        child=serializers.CharField(help_text="Push 临时会话操作命令"),
        required=False,
        help_text="Push 临时会话操作命令",
    )


class PullSessionDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """Pull 临时会话响应数据序列化器。"""
    id = serializers.CharField(required=False, allow_blank=True, help_text="Pull 临时会话 ID")
    repository = serializers.CharField(required=False, allow_blank=True, help_text="Pull 临时会话仓库地址")
    tag = serializers.CharField(required=False, allow_blank=True, help_text="Pull 临时会话标签")
    architecture = serializers.CharField(required=False, allow_blank=True, help_text="Pull 临时会话架构")
    purpose = serializers.CharField(required=False, allow_blank=True, help_text="Pull 临时会话用途")
    username = serializers.CharField(required=False, allow_blank=True, help_text="Pull 临时会话用户名")
    password = serializers.CharField(required=False, allow_blank=True, help_text="Pull 临时会话密码")
    registry_host = serializers.CharField(required=False, allow_blank=True, help_text="Pull 临时会话镜像仓库主机")
    registry_url = serializers.CharField(required=False, allow_blank=True, help_text="Pull 临时会话镜像仓库 URL")
    image = serializers.CharField(required=False, allow_blank=True, help_text="Pull 临时会话镜像引用")
    push_reference = serializers.CharField(required=False, allow_blank=True, help_text="Pull 临时会话兼容推送引用字段")
    expires_at = serializers.DateTimeField(required=False, allow_null=True, help_text="Pull 临时会话过期时间")


class PushSessionListDataSerializer(PaginationDataSerializer):
    """Push 临时会话分页列表数据序列化器。"""
    list = PushSessionDataSerializer(many=True, help_text="Push 临时会话列表")


class ImportTaskProgressSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """公网导入任务进度数据序列化器。"""
    stage = serializers.CharField(required=False, allow_blank=True, help_text="公网导入任务当前阶段")
    stageKey = serializers.CharField(required=False, allow_blank=True, help_text="公网导入任务阶段国际化键")
    current = serializers.IntegerField(required=False, allow_null=True, help_text="公网导入任务当前进度值")
    total = serializers.IntegerField(required=False, allow_null=True, help_text="公网导入任务总进度值")
    manifest_digest = serializers.CharField(required=False, allow_blank=True, help_text="公网导入任务 Manifest 摘要")
    current_digest = serializers.CharField(required=False, allow_blank=True, help_text="公网导入任务当前复制对象摘要")
    current_type = serializers.CharField(required=False, allow_blank=True, help_text="公网导入任务当前复制对象类型")
    errorKey = serializers.CharField(required=False, allow_blank=True, help_text="公网导入任务错误国际化键")
    errorParams = ContainerImageErrorParamsSerializer(required=False, help_text="公网导入任务错误参数")


class ImportTaskDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """公网导入任务详情响应数据序列化器。"""
    id = serializers.CharField(required=False, allow_blank=True, help_text="公网导入任务 ID")
    source_reference = serializers.CharField(required=False, allow_blank=True, help_text="公网导入源镜像引用")
    target_repository = serializers.CharField(required=False, allow_blank=True, help_text="公网导入目标仓库地址")
    target_tag = serializers.CharField(required=False, allow_blank=True, help_text="公网导入目标标签")
    architecture = serializers.CharField(required=False, allow_blank=True, help_text="公网导入目标架构")
    status = serializers.CharField(required=False, allow_blank=True, help_text="公网导入任务状态")
    progress = ImportTaskProgressSerializer(required=False, help_text="公网导入任务进度")
    error_message = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="公网导入任务错误信息")
    errorKey = serializers.CharField(required=False, allow_blank=True, help_text="公网导入任务错误国际化键")
    errorParams = ContainerImageErrorParamsSerializer(required=False, help_text="公网导入任务错误参数")
    image_id = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="公网导入生成的镜像 ID")
    registry_account_id = serializers.IntegerField(required=False, allow_null=True, help_text="公网导入使用的仓库账户 ID")
    registry_account_name = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="公网导入使用的仓库账户名称")
    creator = ContainerImageCreatorSerializer(required=False, allow_null=True, help_text="公网导入任务创建者")
    created_at = serializers.DateTimeField(required=False, allow_null=True, help_text="公网导入任务创建时间")
    started_at = serializers.DateTimeField(required=False, allow_null=True, help_text="公网导入任务开始时间")
    finished_at = serializers.DateTimeField(required=False, allow_null=True, help_text="公网导入任务完成时间")


class ImportTaskListDataSerializer(PaginationDataSerializer):
    """公网导入任务分页列表数据序列化器。"""
    list = ImportTaskDataSerializer(many=True, help_text="公网导入任务列表")


class DatabaseTablesDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """数据库表名列表响应数据序列化器。"""
    tables = serializers.ListField(
        child=serializers.CharField(help_text="数据库表名"),
        required=False,
        help_text="数据库表名列表",
    )


ContainerImageListResponseSerializer = response_serializer(
    "ContainerImageListResponseSerializer",
    ContainerImageListDataSerializer,
    data_help_text="容器镜像分页列表数据",
    module=__name__,
)
ContainerImageResponseSerializer = response_serializer(
    "ContainerImageResponseSerializer",
    ContainerImageDataSerializer,
    data_help_text="容器镜像详情数据",
    module=__name__,
)
RegistryInfoResponseSerializer = response_serializer(
    "RegistryInfoResponseSerializer",
    RegistryInfoDataSerializer,
    data_help_text="容器镜像仓库连接信息",
    module=__name__,
)
S3CredentialsResponseSerializer = response_serializer(
    "S3CredentialsResponseSerializer",
    S3CredentialsDataSerializer,
    data_help_text="对象存储临时访问凭证数据",
    module=__name__,
)
PushSessionResponseSerializer = response_serializer(
    "PushSessionResponseSerializer",
    PushSessionDataSerializer,
    data_help_text="镜像推送临时会话数据",
    module=__name__,
)
PullSessionResponseSerializer = response_serializer(
    "PullSessionResponseSerializer",
    PullSessionDataSerializer,
    data_help_text="镜像拉取临时会话数据",
    module=__name__,
)
PushSessionListResponseSerializer = response_serializer(
    "PushSessionListResponseSerializer",
    PushSessionListDataSerializer,
    data_help_text="镜像推送临时会话分页列表数据",
    module=__name__,
)
ImportTaskResponseSerializer = response_serializer(
    "ImportTaskResponseSerializer",
    ImportTaskDataSerializer,
    data_help_text="公网镜像导入任务详情数据",
    module=__name__,
)
ImportTaskListResponseSerializer = response_serializer(
    "ImportTaskListResponseSerializer",
    ImportTaskListDataSerializer,
    data_help_text="公网镜像导入任务分页列表数据",
    module=__name__,
)
ArtifactListResponseSerializer = response_serializer(
    "ArtifactListResponseSerializer",
    ContainerImageArtifactDataSerializer,
    list_data=True,
    data_help_text="容器镜像制品列表数据",
    module=__name__,
)
ArtifactResponseSerializer = response_serializer(
    "ArtifactResponseSerializer",
    ContainerImageArtifactDataSerializer,
    data_help_text="容器镜像制品详情数据",
    module=__name__,
)
ContainerImageMessageResponseSerializer = response_serializer(
    "ContainerImageMessageResponseSerializer",
    data_field=serializers.CharField(required=False, allow_blank=True, help_text="容器镜像操作返回信息"),
    module=__name__,
)


class RegistryAccountListQuerySerializer(serializers.Serializer):
    """仓库账户列表查询参数。"""
    node_uuid = serializers.CharField(required=False, allow_blank=True, help_text="筛选指定节点可用的仓库账户")


class RegistryAccountCreateSerializer(serializers.Serializer):
    """创建仓库账户请求。"""
    name = serializers.CharField(required=True, allow_blank=False, max_length=128, help_text="仓库账户显示名称")
    registry_url = serializers.CharField(required=True, allow_blank=False, max_length=512, help_text="仓库地址")
    protocol = serializers.ChoiceField(choices=REGISTRY_ACCOUNT_PROTOCOL_CHOICES, required=False, default="https", help_text="协议")
    auth_enabled = serializers.BooleanField(required=False, default=False, help_text="是否需要认证")
    username = serializers.CharField(required=False, allow_blank=True, max_length=256, help_text="认证用户名")
    password = serializers.CharField(required=False, allow_blank=True, max_length=512, help_text="认证密码")
    scope = serializers.ChoiceField(choices=REGISTRY_ACCOUNT_SCOPE_CHOICES, required=False, default="global", help_text="作用域")
    node_uuid = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="关联节点 UUID（scope=node 时必填）")
    is_insecure = serializers.BooleanField(required=False, default=False, help_text="是否为 HTTP 不安全仓库")


class RegistryAccountUpdateSerializer(serializers.Serializer):
    """更新仓库账户请求。"""
    name = serializers.CharField(required=False, allow_blank=True, max_length=128, help_text="仓库账户显示名称")
    registry_url = serializers.CharField(required=False, allow_blank=True, max_length=512, help_text="仓库地址")
    protocol = serializers.ChoiceField(choices=REGISTRY_ACCOUNT_PROTOCOL_CHOICES, required=False, help_text="协议")
    auth_enabled = serializers.BooleanField(required=False, help_text="是否需要认证")
    username = serializers.CharField(required=False, allow_blank=True, max_length=256, help_text="认证用户名")
    password = serializers.CharField(required=False, allow_blank=True, max_length=512, help_text="认证密码（空表示不修改）")
    scope = serializers.ChoiceField(choices=REGISTRY_ACCOUNT_SCOPE_CHOICES, required=False, help_text="作用域")
    node_uuid = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="关联节点 UUID")
    is_insecure = serializers.BooleanField(required=False, help_text="是否为 HTTP 不安全仓库")
    proxy_url = serializers.CharField(required=False, allow_blank=True, max_length=500, help_text="默认 Docker Hub 专用 HTTP/HTTPS/SOCKS5 代理，空表示直连")
    proxy_username = serializers.CharField(required=False, allow_blank=True, max_length=256, write_only=True)
    proxy_secret = serializers.CharField(required=False, allow_blank=True, max_length=512, trim_whitespace=False, write_only=True)


class RegistryAccountDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """仓库账户响应数据。"""
    id = serializers.IntegerField(required=False, help_text="仓库账户 ID")
    name = serializers.CharField(required=False, allow_blank=True, help_text="仓库账户显示名称")
    registry_url = serializers.CharField(required=False, allow_blank=True, help_text="仓库地址")
    protocol = serializers.CharField(required=False, allow_blank=True, help_text="协议")
    auth_enabled = serializers.BooleanField(required=False, help_text="是否需要认证")
    username = serializers.CharField(required=False, allow_blank=True, help_text="认证用户名")
    password = serializers.CharField(required=False, allow_blank=True, help_text="脱敏后的密码")
    proxy_url = serializers.CharField(required=False, allow_blank=True, help_text="Docker Hub 专用代理地址")
    has_proxy_credentials = serializers.BooleanField(required=False, help_text="是否保存代理认证")
    is_default = serializers.BooleanField(required=False, help_text="是否为默认仓库账户")
    is_insecure = serializers.BooleanField(required=False, help_text="是否为 HTTP 不安全仓库")
    scope = serializers.CharField(required=False, allow_blank=True, help_text="作用域")
    node_uuid = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="关联节点 UUID")
    node_name = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="关联节点名称")
    status = serializers.CharField(required=False, allow_blank=True, help_text="验证状态")
    status_message = serializers.CharField(required=False, allow_blank=True, help_text="状态信息")
    last_verified_at = serializers.DateTimeField(required=False, allow_null=True, help_text="最后验证时间")
    created_at = serializers.DateTimeField(required=False, allow_null=True, help_text="创建时间")
    updated_at = serializers.DateTimeField(required=False, allow_null=True, help_text="更新时间")


class RegistryAccountVerifyResultSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """仓库账户验证结果。"""
    id = serializers.IntegerField(required=False, help_text="仓库账户 ID")
    success = serializers.BooleanField(required=False, help_text="连接验证是否成功")
    message = serializers.CharField(required=False, allow_blank=True, help_text="验证结果说明")
    status = serializers.CharField(required=False, allow_blank=True, help_text="验证状态")
    status_message = serializers.CharField(required=False, allow_blank=True, help_text="状态信息")
    last_verified_at = serializers.DateTimeField(required=False, allow_null=True, help_text="最后验证时间")


RegistryAccountListResponseSerializer = response_serializer(
    "RegistryAccountListResponseSerializer",
    RegistryAccountDataSerializer,
    list_data=True,
    data_help_text="仓库账户列表",
    module=__name__,
)
RegistryAccountResponseSerializer = response_serializer(
    "RegistryAccountResponseSerializer",
    RegistryAccountDataSerializer,
    data_help_text="仓库账户详情",
    module=__name__,
)
RegistryAccountVerifyResponseSerializer = response_serializer(
    "RegistryAccountVerifyResponseSerializer",
    RegistryAccountVerifyResultSerializer,
    data_help_text="仓库账户验证结果",
    module=__name__,
)
