"""集群文件分发的请求与响应序列化器。"""
import posixpath

from rest_framework import serializers

from src.apps.group.file_send.constants import SHA256_HEX_PATTERN
from src.apps.group.file_send.services.bundle_manifest import ALLOWED_FILE_MODES
from src.util.drf_serializers import RejectUnknownFieldsMixin, structured_dict_field
from src.util.pageUtils import DEFAULT_MAX_PAGE_SIZE
from src.util.response_serializers import PaginationDataSerializer, PassthroughRepresentationMixin, response_serializer


class UploadChunkSerializer(serializers.Serializer):
    """分片上传请求序列化器。"""

    file = serializers.FileField(required=True, help_text="集群文件分片内容")
    index = serializers.IntegerField(required=False, min_value=0, help_text="集群文件分片索引")
    chunkNumber = serializers.IntegerField(required=False, min_value=0, help_text="集群文件分片总数")
    hash = serializers.CharField(required=False, allow_blank=False, help_text="集群文件分片哈希")
    fileHash = serializers.CharField(required=False, allow_blank=False, help_text="集群文件完整哈希")


class MergeChunkSerializer(serializers.Serializer):
    """分片合并请求序列化器。"""

    file_name = serializers.CharField(required=True, allow_blank=False, help_text="待合并集群文件名")
    chunk_count = serializers.IntegerField(required=False, min_value=1, help_text="集群文件分片数量")
    totalChunks = serializers.IntegerField(required=False, min_value=1, help_text="集群文件分片总数")
    chunk_hash_list = serializers.CharField(required=False, allow_blank=False, help_text="集群文件分片哈希列表")
    hash = serializers.CharField(required=False, allow_blank=False, help_text="集群文件完整哈希")


class FileUploadPresignSerializer(serializers.Serializer):
    """上传预签名授权请求序列化器。"""

    file_name = serializers.CharField(
        required=True,
        allow_blank=False,
        max_length=255,
        help_text="申请上传授权的文件名",
    )
    hash = serializers.RegexField(regex=SHA256_HEX_PATTERN, required=False, allow_blank=False, help_text="申请上传授权的文件哈希")
    file_hash = serializers.RegexField(
        regex=SHA256_HEX_PATTERN,
        required=False,
        allow_blank=False,
        help_text="申请上传授权的兼容文件哈希字段",
    )
    size = serializers.IntegerField(required=False, min_value=0, help_text="申请上传授权的文件大小")
    file_size = serializers.IntegerField(required=False, min_value=0, help_text="申请上传授权的兼容文件大小字段")

    def validate(self, attrs):
        """合并新旧哈希/大小字段并校验哈希必填。"""
        attrs["hash"] = attrs.get("hash") or attrs.get("file_hash")
        attrs["size"] = attrs.get("size", attrs.get("file_size"))
        if not attrs.get("hash"):
            raise serializers.ValidationError("参数不完整")
        return attrs


class DistributionFileSerializer(serializers.Serializer):
    """分发文件条目序列化器。"""

    file_name = serializers.CharField(required=True, allow_blank=False, max_length=255, help_text="分发文件名")
    hash = serializers.RegexField(regex=SHA256_HEX_PATTERN, required=True, allow_blank=False, help_text="分发文件哈希")


class DistributionTaskCreateSerializer(serializers.Serializer):
    """分发任务创建请求序列化器（V1）。"""

    group_id = serializers.IntegerField(required=False, help_text="文件分发目标集群 ID")
    files = serializers.ListField(
        child=DistributionFileSerializer(),
        required=False,
        allow_empty=True,
        default=list,
        help_text="文件分发文件列表",
    )
    receive_directory = serializers.CharField(required=False, allow_blank=True, help_text="节点接收文件目录")


ALLOWED_DEPLOY_ROOTS = ("/opt", "/srv", "/home", "/tmp/deploy")
DEFAULT_DEPLOY_DIRECTORY = "/tmp/deploy"


def _contains_unsafe_path_component(value: str) -> bool:
    """判断路径中是否包含 "." 或 ".." 危险段。"""
    return any(component in (".", "..") for component in value.split("/"))


class StrictBooleanField(serializers.BooleanField):
    """仅接受 JSON boolean，避免字符串/整数被静默转换。"""

    def to_internal_value(self, data):
        """仅接受真正的 JSON 布尔值，其余类型一律拒绝。"""
        if type(data) is not bool:
            self.fail("invalid", input=data)
        return data


class DistributionTaskV2StrategySerializer(
    RejectUnknownFieldsMixin,
    serializers.Serializer,
):
    """分发策略序列化器（V2）。"""

    backup = StrictBooleanField(required=False, default=True, help_text="部署前是否备份")
    rollback_on_fail = StrictBooleanField(
        required=False,
        default=False,
        help_text="部署失败后是否回滚",
    )


class DistributionTaskV2FileSerializer(
    RejectUnknownFieldsMixin,
    serializers.Serializer,
):
    """文件包条目序列化器（V2）。"""

    file_name = serializers.CharField(required=False, allow_blank=False, max_length=255, help_text="文件名")
    name = serializers.CharField(required=False, allow_blank=False, max_length=255, help_text="兼容文件名字段")
    rel_path = serializers.CharField(required=False, allow_blank=False, max_length=1024, help_text="文件包内相对路径")
    path = serializers.CharField(required=False, allow_blank=False, max_length=1024, help_text="兼容相对路径字段")
    hash = serializers.RegexField(regex=SHA256_HEX_PATTERN, required=True, allow_blank=False, help_text="文件 SHA256")
    size = serializers.IntegerField(required=False, min_value=0, help_text="文件大小")
    file_size = serializers.IntegerField(required=False, min_value=0, help_text="兼容文件大小字段")
    mode = serializers.ChoiceField(
        choices=sorted(ALLOWED_FILE_MODES),
        required=False,
        default="0644",
        help_text="文件权限",
    )

    def validate(self, attrs):
        """归一文件名与相对路径，并校验路径为安全的相对路径。"""
        file_name = attrs.get("file_name") or attrs.get("name") or attrs.get("rel_path") or attrs.get("path")
        rel_path = attrs.get("rel_path") or attrs.get("path") or file_name
        if not file_name or not rel_path:
            raise serializers.ValidationError("文件名不能为空")
        rel_path = str(rel_path).strip()
        normalized_path = posixpath.normpath(rel_path)
        if (
            not rel_path
            or rel_path.startswith("/")
            or "\\" in rel_path
            or "\x00" in rel_path
            or _contains_unsafe_path_component(rel_path)
            or normalized_path in (".", "..")
            or normalized_path.startswith("../")
        ):
            raise serializers.ValidationError({"rel_path": "文件路径必须是安全的相对路径"})
        attrs["file_name"] = file_name
        attrs["rel_path"] = normalized_path
        attrs["hash"] = attrs["hash"].lower()
        attrs["size"] = attrs.get("size", attrs.get("file_size", 0)) or 0
        return attrs


class DistributionTaskV2CreateSerializer(
    RejectUnknownFieldsMixin,
    serializers.Serializer,
):
    """分发任务创建请求序列化器（V2）。"""

    group_id = serializers.IntegerField(required=True, help_text="文件分发目标集群 ID")
    bundle_uuid = serializers.UUIDField(required=False, help_text="已有文件包 UUID")
    bundle_name = serializers.CharField(required=False, allow_blank=True, max_length=255, help_text="新建文件包名称")
    files = serializers.ListField(
        child=DistributionTaskV2FileSerializer(),
        required=False,
        allow_empty=False,
        max_length=5000,
        help_text="由上传完成结果组成的文件包条目",
    )
    receive_directory = serializers.CharField(
        required=False,
        allow_blank=False,
        default=DEFAULT_DEPLOY_DIRECTORY,
        max_length=1024,
        help_text="节点接收文件目录",
    )
    strategy = DistributionTaskV2StrategySerializer(
        required=False,
        default=dict,
        help_text="分发策略",
    )

    def validate_receive_directory(self, value):
        """校验目标目录位于允许的部署根目录下并归一化。"""
        target_dir = str(value).strip()
        normalized_path = posixpath.normpath(target_dir)
        if (
            not target_dir.startswith("/")
            or "\\" in target_dir
            or "\x00" in target_dir
            or _contains_unsafe_path_component(target_dir)
            or not any(
                normalized_path == root or normalized_path.startswith(f"{root}/")
                for root in ALLOWED_DEPLOY_ROOTS
            )
        ):
            raise serializers.ValidationError(
                "目标目录仅允许位于 /opt、/srv、/home 或 /tmp/deploy"
            )
        return normalized_path

    def validate(self, attrs):
        """校验 bundle_uuid 与 files 互斥且文件包内路径不重复。"""
        bundle_uuid = attrs.get("bundle_uuid")
        files = attrs.get("files")
        if not bundle_uuid and not files:
            raise serializers.ValidationError("bundle_uuid 和 files 至少提供一个")
        if bundle_uuid and files:
            raise serializers.ValidationError("bundle_uuid 和 files 不能同时提供")
        rel_paths = [item["rel_path"] for item in files or []]
        if len(rel_paths) != len(set(rel_paths)):
            raise serializers.ValidationError("文件包内存在重复路径")
        return attrs


class DistributionTaskListQuerySerializer(serializers.Serializer):
    """分发任务列表查询序列化器。"""

    page = serializers.IntegerField(required=False, default=1, min_value=1, help_text="文件分发任务页码")
    pageSize = serializers.IntegerField(required=False, default=20, min_value=1, max_value=DEFAULT_MAX_PAGE_SIZE, help_text="每页文件分发任务数量")


class DistributionDownloadQuerySerializer(serializers.Serializer):
    """分发文件下载查询序列化器。"""

    task = serializers.CharField(required=True, allow_blank=False, help_text="文件分发任务 UUID")
    file = serializers.RegexField(regex=SHA256_HEX_PATTERN, required=True, allow_blank=False, help_text="待下载分发文件哈希")


class UploadChunkDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """分片上传结果数据序列化器。"""

    index = serializers.IntegerField(required=False, help_text="已上传集群文件分片索引")

    def __init__(self, *args, **kwargs):
        """构造时补充 ``pass`` 字段以兼容旧版响应结构。"""
        super().__init__(*args, **kwargs)
        self.fields["pass"] = serializers.BooleanField(required=False, help_text="是否通过")


class FileUploadPresignDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """上传预签名授权结果数据序列化器。"""

    file_name = serializers.CharField(required=False, allow_blank=True, help_text="上传授权文件名")
    hash = serializers.CharField(required=False, allow_blank=True, help_text="上传授权文件哈希")
    object_name = serializers.CharField(required=False, allow_blank=True, help_text="S3存储 对象名称")
    upload_url = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="S3存储 预签名上传地址")
    exists = serializers.BooleanField(required=False, help_text="文件是否已存在")
    expires = serializers.IntegerField(required=False, help_text="上传授权过期秒数")


class FileUploadCompleteDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """上传完成结果数据序列化器。"""

    file_name = serializers.CharField(required=False, allow_blank=True, help_text="已完成上传文件名")
    hash = serializers.CharField(required=False, allow_blank=True, help_text="已完成上传文件哈希")
    size = serializers.IntegerField(required=False, help_text="已完成上传文件大小")


class DistributionGroupSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """分发任务集群摘要序列化器。"""

    id = serializers.IntegerField(required=False, help_text="分发任务集群 ID")
    name = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="分发任务集群名称")


class DistributionCreatorSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """分发任务创建者摘要序列化器。"""

    id = serializers.IntegerField(required=False, help_text="分发任务创建者 ID")
    user_name = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="分发任务创建者用户名")


class DistributionProgressSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """分发进度概览序列化器。"""

    activity = serializers.IntegerField(required=False, help_text="分发中节点数量")
    success = serializers.IntegerField(required=False, help_text="分发成功节点数量")
    failure = serializers.IntegerField(required=False, help_text="分发失败节点数量")
    offline = serializers.IntegerField(required=False, help_text="分发目标离线节点数量")


class DistributionTaskListItemSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """分发任务列表项序列化器。"""

    uuid = serializers.CharField(required=False, allow_blank=True, help_text="文件分发任务 UUID")
    group = DistributionGroupSerializer(required=False, help_text="文件分发任务集群信息")
    receive_directory = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="节点接收目录")
    ctime = serializers.DateTimeField(required=False, allow_null=True, help_text="文件分发任务创建时间")
    creator = DistributionCreatorSerializer(required=False, help_text="文件分发任务创建者")
    progress = DistributionProgressSerializer(required=False, help_text="文件分发任务进度概览")


class DistributionTaskListDataSerializer(PaginationDataSerializer):
    """分发任务分页列表数据序列化器。"""

    list = DistributionTaskListItemSerializer(many=True, help_text="文件分发任务列表")


class DistributionTaskFileSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """分发任务文件条目序列化器。"""

    file_name = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="分发任务文件名")
    hash = serializers.CharField(required=False, allow_blank=True, help_text="分发任务文件哈希")


class DistributionTaskNodeProgressSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """分发任务节点进度序列化器。"""

    status = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="节点分发状态")
    success_files = serializers.ListField(
        child=serializers.CharField(help_text="节点已成功接收的文件名"),
        required=False,
        allow_empty=True,
        help_text="节点已成功接收文件列表",
    )
    failure_files = serializers.ListField(
        child=serializers.CharField(help_text="节点接收失败的文件名"),
        required=False,
        allow_empty=True,
        help_text="节点接收失败文件列表",
    )


class DistributionTaskDetailDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """分发任务详情数据序列化器。"""

    uuid = serializers.CharField(required=False, allow_blank=True, help_text="文件分发任务 UUID")
    group = DistributionGroupSerializer(required=False, help_text="文件分发任务集群信息")
    file_list = DistributionTaskFileSerializer(many=True, required=False, help_text="文件分发任务文件列表")
    ctime = serializers.DateTimeField(required=False, allow_null=True, help_text="文件分发任务创建时间")
    creator = DistributionCreatorSerializer(required=False, help_text="文件分发任务创建者")
    progress = structured_dict_field(
        DistributionTaskNodeProgressSerializer(),
        {"$ref": "#/components/schemas/DistributionTaskNodeProgress"},
        example_key="node-name",
        required=False,
        help_text="按节点名称分组的分发进度",
    )


class DistributionDownloadDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """分发文件下载授权数据序列化器。"""

    url = serializers.CharField(required=False, allow_blank=True, help_text="分发文件预签名下载地址")
    expires = serializers.IntegerField(required=False, help_text="下载授权过期秒数")
    file_name = serializers.CharField(required=False, allow_blank=True, help_text="分发文件名")


UploadChunkResponseSerializer = response_serializer(
    "UploadChunkResponseSerializer",
    UploadChunkDataSerializer,
    data_help_text="文件分发分片上传结果数据",
    module=__name__,
)
FileUploadPresignResponseSerializer = response_serializer(
    "FileUploadPresignResponseSerializer",
    FileUploadPresignDataSerializer,
    data_help_text="文件分发上传预签名授权数据",
    module=__name__,
)
FileUploadCompleteResponseSerializer = response_serializer(
    "FileUploadCompleteResponseSerializer",
    FileUploadCompleteDataSerializer,
    data_help_text="文件分发上传完成后的文件信息",
    module=__name__,
)
DistributionTaskListResponseSerializer = response_serializer(
    "DistributionTaskListResponseSerializer",
    DistributionTaskListDataSerializer,
    data_help_text="文件分发任务分页列表数据",
    module=__name__,
)
DistributionTaskDetailResponseSerializer = response_serializer(
    "DistributionTaskDetailResponseSerializer",
    DistributionTaskDetailDataSerializer,
    data_help_text="文件分发任务详情与节点进度数据",
    module=__name__,
)
DistributionDownloadResponseSerializer = response_serializer(
    "DistributionDownloadResponseSerializer",
    DistributionDownloadDataSerializer,
    data_help_text="文件分发下载预签名授权数据",
    module=__name__,
)
FileSendMessageResponseSerializer = response_serializer(
    "FileSendMessageResponseSerializer",
    data_field=serializers.CharField(required=False, allow_blank=True, help_text="文件分发操作返回信息"),
    module=__name__,
)
