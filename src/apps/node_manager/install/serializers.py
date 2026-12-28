"""节点远程安装接口的序列化器：严格校验请求参数并定义安装任务与凭据的响应结构。"""
from __future__ import annotations

from collections.abc import Mapping
import ipaddress
import re

from rest_framework import serializers

from src.apps.node_manager.services.node_installer.safe_config import validate_safe_config_overrides
from src.util.response_serializers import PaginationDataSerializer, PassthroughRepresentationMixin, response_serializer

_MAC_RE = re.compile(r"^([0-9A-Fa-f]{2}([-:])){5}([0-9A-Fa-f]{2})$")


class StrictSerializer(serializers.Serializer):
    """节点远程安装接口拒绝未知字段，避免高危参数被静默忽略。"""

    def to_internal_value(self, data):
        """校验输入数据：存在未知字段时抛出校验错误，否则执行父类转换。"""
        if isinstance(data, Mapping):
            unknown = sorted(set(data.keys()) - set(self.fields.keys()))
            if unknown:
                raise serializers.ValidationError({key: "未知字段" for key in unknown})
        return super().to_internal_value(data)


class NodeSafeConfigField(serializers.Field):
    """节点 [safe] 安全配置覆盖字段：仅允许白名单布尔键与合法 file_manager_root。"""

    def to_internal_value(self, data):
        """校验并返回归一化前的白名单安全配置覆盖字典。"""
        try:
            return validate_safe_config_overrides(data)
        except ValueError as exc:
            raise serializers.ValidationError(str(exc)) from exc

    def to_representation(self, value):
        """原样返回安全配置字典。"""
        return dict(value) if isinstance(value, Mapping) else {}


class NodeInstallSshSerializer(StrictSerializer):
    """节点安装的 SSH 凭据序列化器。"""

    host = serializers.CharField(required=True, allow_blank=False, max_length=255, help_text="SSH 主机")
    port = serializers.IntegerField(required=False, default=22, min_value=1, max_value=65535, help_text="SSH 端口")
    username = serializers.CharField(required=False, allow_blank=False, default="root", max_length=128, help_text="SSH 用户名")
    auth_method = serializers.CharField(required=True, allow_blank=False, help_text="认证方式: password/private_key")
    password = serializers.CharField(trim_whitespace=False, required=False, allow_blank=True, allow_null=True, write_only=True, help_text="SSH 密码")
    private_key = serializers.CharField(required=False, allow_blank=True, allow_null=True, write_only=True, help_text="SSH 私钥")
    passphrase = serializers.CharField(trim_whitespace=False, required=False, allow_blank=True, allow_null=True, write_only=True, help_text="SSH 私钥口令")
    host_key_sha256 = serializers.CharField(required=False, allow_blank=True, default="", help_text="已固定的主机公钥指纹")

    def validate_auth_method(self, value):
        """校验 SSH 认证方式属于受支持集合，否则抛出校验错误。"""
        text = str(value or "").strip()
        if text not in {"password", "private_key", "1", "2"}:
            raise serializers.ValidationError("不支持的 SSH 认证方式")
        return text


class NodeInstallStartSerializer(StrictSerializer):
    """节点安装启动请求序列化器。"""

    action = serializers.CharField(required=False, allow_blank=True, default="install", help_text="安装动作")
    code = serializers.CharField(required=False, allow_blank=True, default="", help_text="OTP 验证码；未绑定二次验证的账户可留空")
    ssh = NodeInstallSshSerializer(required=False, allow_null=True, help_text="SSH 凭据")
    allow_unknown_host = serializers.BooleanField(required=False, default=False, help_text="是否允许未知 SSH 主机")
    use_saved_credential = serializers.BooleanField(required=False, default=False, help_text="是否使用已保存 SSH 凭据")
    save_credential = serializers.BooleanField(required=False, allow_null=True, default=None, help_text="SSH 鉴权成功后是否保存登录凭据")
    enable_docker = serializers.BooleanField(required=False, default=False, help_text="是否安装 Docker")
    safe_config = NodeSafeConfigField(required=False, allow_null=True, default=dict, help_text="可选节点安全配置覆盖")
    auto_elevate_root = serializers.BooleanField(required=False, default=False, help_text="SSH 用户非 root 时是否经免密 sudo 自动提权安装")
    provision_ssh_key = serializers.BooleanField(required=False, default=False)
    python_version = serializers.CharField(required=False, allow_blank=True, default="3.11", max_length=32, help_text="Python 版本")
    target_version = serializers.CharField(required=False, allow_blank=True, default="", max_length=64, help_text="可选目标客户端版本")
    batch_id = serializers.CharField(required=False, allow_blank=True, default="", max_length=64, help_text="可选关联的原批量安装批次 ID（批量重试时保持同频道 SSE）")
    sudo_password = serializers.CharField(trim_whitespace=False, required=False, allow_blank=True, allow_null=True, default="", max_length=512, write_only=True, help_text="可选 sudo 提权密码（非 root 用户需要密码提权时使用，仅短时效加密暂存）")

    def validate_action(self, value):
        """校验安装动作属于受支持集合，否则抛出校验错误。"""
        text = str(value or "install").strip()
        if text not in {"install", "reinstall", "uninstall", "1", "2", "3"}:
            raise serializers.ValidationError("不支持的安装动作")
        return text

    def validate(self, attrs):
        """校验未使用已保存凭据时必须提供 SSH 凭据。"""
        if not attrs.get("use_saved_credential") and not attrs.get("ssh"):
            raise serializers.ValidationError({"ssh": "SSH 凭据不能为空"})
        return attrs


class NodeInstallCancelSerializer(StrictSerializer):
    """节点安装取消请求序列化器。"""

    task_id = serializers.CharField(required=True, allow_blank=False, help_text="安装任务 ID")


class NodeInstallSudoPasswordSerializer(StrictSerializer):
    """安装 sudo 密码提交请求序列化器。"""

    password = serializers.CharField(trim_whitespace=False, required=True, allow_blank=False, max_length=512, write_only=True, help_text="sudo 密码")
    code = serializers.CharField(required=False, allow_blank=True, default="", help_text="OTP 验证码；未绑定二次验证的账户可留空")


class NodeInstallTaskListQuerySerializer(StrictSerializer):
    """节点安装任务列表查询序列化器。"""

    page = serializers.IntegerField(required=False, default=1, min_value=1, help_text="页码")
    pageSize = serializers.IntegerField(required=False, default=20, min_value=1, max_value=100, help_text="每页数量")


class NodeInstallCredentialDeleteSerializer(StrictSerializer):
    """节点安装凭据删除请求序列化器。"""

    code = serializers.CharField(required=False, allow_blank=True, default="", help_text="OTP 验证码；未绑定二次验证的账户可留空")


class NodeInstallCredentialSaveSerializer(StrictSerializer):
    """节点安装凭据保存请求序列化器。"""

    code = serializers.CharField(required=False, allow_blank=True, default="", help_text="OTP 验证码；未绑定二次验证的账户可留空")
    ssh = NodeInstallSshSerializer(required=True, help_text="SSH 凭据")
    verify_before_save = serializers.BooleanField(required=False, default=False, help_text="保存前是否先验证 SSH 连通性")
    allow_unknown_host = serializers.BooleanField(required=False, default=False, help_text="验证时是否允许未知 SSH 主机")


class NodeInstallCredentialTestSerializer(StrictSerializer):
    """节点安装凭据测试请求序列化器。"""

    use_saved_credential = serializers.BooleanField(required=False, default=True, help_text="是否测试已保存 SSH 凭据")
    ssh = NodeInstallSshSerializer(required=False, allow_null=True, help_text="临时 SSH 凭据")
    allow_unknown_host = serializers.BooleanField(required=False, default=False, help_text="是否允许未知 SSH 主机")

    def validate(self, attrs):
        """校验未使用已保存凭据时必须提供 SSH 凭据。"""
        if not attrs.get("use_saved_credential") and not attrs.get("ssh"):
            raise serializers.ValidationError({"ssh": "SSH 凭据不能为空"})
        return attrs


class NodeBatchAuthRestrictionSerializer(StrictSerializer):
    """批量安装节点的严格认证限制序列化器。"""

    enable = serializers.BooleanField(required=False, default=False, help_text="是否启用登录安全限制")
    method = serializers.IntegerField(required=False, allow_null=True, help_text="限制方式：1=网段，2=IP，3=MAC")
    value = serializers.CharField(required=False, allow_blank=True, allow_null=True, max_length=128, help_text="限制值")

    def validate(self, attrs):
        """启用认证限制时校验限制类型与值格式合法。"""
        if not attrs.get("enable"):
            return attrs
        method = attrs.get("method")
        value = str(attrs.get("value") or "").strip()
        if method not in (1, 2, 3):
            raise serializers.ValidationError({"method": "认证限制方式仅支持 1(网段)、2(IP) 或 3(MAC)"})
        if not value:
            raise serializers.ValidationError({"value": "启用认证限制时必须填写限制值"})
        if method == 1:
            try:
                ipaddress.ip_network(value, strict=False)
            except ValueError as exc:
                raise serializers.ValidationError({"value": f"网段格式非法: {value}"}) from exc
        elif method == 2:
            try:
                ipaddress.ip_address(value)
            except ValueError as exc:
                raise serializers.ValidationError({"value": f"IP 地址格式非法: {value}"}) from exc
        elif method == 3 and not _MAC_RE.match(value):
            raise serializers.ValidationError({"value": f"MAC 地址格式非法: {value}"})
        attrs["value"] = value
        return attrs


class NodeBatchInstallNodeSerializer(StrictSerializer):
    """批量安装中单个节点的请求序列化器。"""

    node_name = serializers.CharField(required=True, allow_blank=False, max_length=100, help_text="节点名称")
    description = serializers.CharField(required=False, allow_blank=True, allow_null=True, default="", help_text="节点描述")
    node_tags = serializers.ListField(child=serializers.CharField(), required=False, allow_empty=True, default=list, help_text="节点标签")
    node_group = serializers.IntegerField(required=False, allow_null=True, help_text="节点组 ID")
    node_auth_restrictions = NodeBatchAuthRestrictionSerializer(required=False, help_text="节点认证限制")
    ssh = NodeInstallSshSerializer(required=True, help_text="SSH 凭据")
    allow_unknown_host = serializers.BooleanField(required=False, default=False, help_text="是否允许未知 SSH 主机")
    save_credential = serializers.BooleanField(required=False, default=True, help_text="SSH 鉴权成功后是否保存登录凭据")
    enable_docker = serializers.BooleanField(required=False, default=False, help_text="是否安装 Docker")
    safe_config = NodeSafeConfigField(required=False, allow_null=True, default=dict, help_text="可选节点安全配置覆盖")
    auto_elevate_root = serializers.BooleanField(required=False, default=False, help_text="SSH 用户非 root 时是否经免密 sudo 自动提权安装")
    provision_ssh_key = serializers.BooleanField(required=False, default=False)
    sudo_password = serializers.CharField(trim_whitespace=False, required=False, allow_blank=True, allow_null=True, default="", max_length=512, write_only=True, help_text="可选预填 sudo 密码")


class NodeSshProbeSerializer(StrictSerializer):
    """创建节点前 SSH 连通性预检请求序列化器。"""

    ssh = NodeInstallSshSerializer(required=True, help_text="待测试的 SSH 凭据")
    allow_unknown_host = serializers.BooleanField(required=False, default=True, help_text="预检时是否允许读取首次连接的主机公钥指纹")
    auto_elevate_root = serializers.BooleanField(required=False, default=True, help_text="是否同时探测 root/sudo 提权状态")
    sudo_password = serializers.CharField(trim_whitespace=False, required=False, allow_blank=True, allow_null=True, default="", max_length=512, write_only=True, help_text="可选 sudo 密码（用于验证提权）")


class NodeManualGuideSerializer(StrictSerializer):
    """节点手动部署引导请求序列化器。"""

    target_os = serializers.ChoiceField(choices=("linux", "windows"), required=False, default="linux", help_text="目标操作系统")
    target_arch = serializers.ChoiceField(choices=("x86_64", "aarch64", "loongarch64"), required=False, default="x86_64", help_text="目标处理器架构")
    safe_config = NodeSafeConfigField(required=False, allow_null=True, default=dict, help_text="节点安全配置覆盖")
    enable_docker = serializers.BooleanField(required=False, default=False, help_text="是否在手动安装命令中启用 Docker 安装")
    install_dir = serializers.CharField(required=False, allow_blank=True, default="", max_length=256, help_text="可选安装目录")
    target_version = serializers.CharField(required=False, allow_blank=True, default="", max_length=64, help_text="可选目标客户端版本")
    python_version = serializers.CharField(required=False, allow_blank=True, default="3.11", max_length=32, help_text="期望 Python 版本")
    deploy_ticket = serializers.CharField(required=False, allow_blank=True, default="", max_length=256, write_only=True, help_text="节点新建后签发的短期部署引导票据")
    code = serializers.CharField(required=False, allow_blank=True, default="", help_text="无短期票据时的 OTP 验证码")


class NodeBatchInstallSerializer(StrictSerializer):
    """节点批量安装请求序列化器。"""

    code = serializers.CharField(required=False, allow_blank=True, default="", help_text="OTP 验证码；未绑定二次验证的账户可留空")
    nodes = serializers.ListField(
        child=NodeBatchInstallNodeSerializer(),
        allow_empty=False,
        max_length=200,
        help_text="批量安装节点（单次最多 200 台）",
    )
    python_version = serializers.CharField(required=False, allow_blank=True, default="3.11", max_length=32, help_text="Python 版本")


class NodeInstallTaskLogDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """节点安装任务单条日志的响应数据结构。"""

    sequence = serializers.IntegerField(required=False)
    step = serializers.CharField(required=False, allow_blank=True)
    level = serializers.CharField(required=False, allow_blank=True)
    message = serializers.CharField(required=False, allow_blank=True)
    progress_current = serializers.IntegerField(required=False)
    progress_total = serializers.IntegerField(required=False)
    created_at = serializers.CharField(required=False, allow_blank=True, allow_null=True)


class NodeInstallTaskDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """节点安装任务的响应数据结构。"""

    task_id = serializers.CharField(required=False, allow_blank=True)
    node_uuid = serializers.CharField(required=False, allow_blank=True)
    node_name = serializers.CharField(required=False, allow_blank=True)
    action = serializers.IntegerField(required=False)
    status = serializers.IntegerField(required=False)
    status_label = serializers.CharField(required=False, allow_blank=True)
    needs_sudo_password = serializers.BooleanField(required=False)
    allow_unknown_host = serializers.BooleanField(required=False)
    use_saved_credential = serializers.BooleanField(required=False)
    save_credential = serializers.BooleanField(required=False)
    delete_node_on_success = serializers.BooleanField(required=False)
    enable_docker = serializers.BooleanField(required=False)
    safe_config = serializers.DictField(required=False)
    auto_elevate_root = serializers.BooleanField(required=False)
    provision_ssh_key = serializers.BooleanField(required=False)
    batch_id = serializers.CharField(required=False, allow_blank=True)
    target_host = serializers.CharField(required=False, allow_blank=True)
    target_arch = serializers.CharField(required=False, allow_blank=True)
    target_os = serializers.CharField(required=False, allow_blank=True)
    error_message = serializers.CharField(required=False, allow_blank=True)
    worker_task_id = serializers.CharField(required=False, allow_blank=True)
    started_at = serializers.CharField(required=False, allow_blank=True, allow_null=True)
    finished_at = serializers.CharField(required=False, allow_blank=True, allow_null=True)
    created_at = serializers.CharField(required=False, allow_blank=True, allow_null=True)
    progress = serializers.DictField(required=False)
    log = NodeInstallTaskLogDataSerializer(required=False, allow_null=True)
    logs = NodeInstallTaskLogDataSerializer(many=True, required=False)


class NodeInstallTaskListDataSerializer(PaginationDataSerializer):
    """节点安装任务列表的响应数据结构。"""

    list = NodeInstallTaskDataSerializer(many=True, help_text="节点安装任务列表")


class NodeInstallStartDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """节点安装启动的响应数据结构。"""

    task_id = serializers.CharField(required=False, allow_blank=True)
    sse_path = serializers.CharField(required=False, allow_blank=True)
    sse_purpose = serializers.CharField(required=False, allow_blank=True)


class NodeInstallCredentialDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """节点安装凭据的响应数据结构。"""

    exists = serializers.BooleanField(required=False)
    host = serializers.CharField(required=False, allow_blank=True)
    port = serializers.IntegerField(required=False)
    username = serializers.CharField(required=False, allow_blank=True)
    auth_method = serializers.IntegerField(required=False)
    host_key_sha256 = serializers.CharField(required=False, allow_blank=True)
    updated_at = serializers.CharField(required=False, allow_blank=True, allow_null=True)


class NodeBatchInstallResultSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """批量安装中单个节点结果的响应数据结构。"""

    node_name = serializers.CharField(required=False, allow_blank=True)
    node_uuid = serializers.CharField(required=False, allow_blank=True)
    task_id = serializers.CharField(required=False, allow_blank=True)
    status = serializers.CharField(required=False, allow_blank=True)
    error = serializers.CharField(required=False, allow_blank=True)


class NodeBatchInstallDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """节点批量安装的响应数据结构。"""

    batch_id = serializers.CharField(required=False, allow_blank=True)
    tasks = NodeBatchInstallResultSerializer(many=True, required=False)
    sse_path = serializers.CharField(required=False, allow_blank=True)
    sse_purpose = serializers.CharField(required=False, allow_blank=True)


class NodeSshProbeDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """创建前 SSH 连通性预检的响应数据结构。"""

    ok = serializers.BooleanField(required=False)
    host = serializers.CharField(required=False, allow_blank=True)
    port = serializers.IntegerField(required=False)
    username = serializers.CharField(required=False, allow_blank=True)
    os = serializers.CharField(required=False, allow_blank=True)
    arch = serializers.CharField(required=False, allow_blank=True)
    host_key_sha256 = serializers.CharField(required=False, allow_blank=True)
    latency_ms = serializers.IntegerField(required=False)
    privilege_status = serializers.CharField(required=False, allow_blank=True)
    artifact_available = serializers.BooleanField(required=False)
    artifact_version = serializers.CharField(required=False, allow_blank=True)


class NodeManualGuideDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """节点手动部署引导的响应数据结构。"""

    node_uuid = serializers.CharField(required=False, allow_blank=True)
    node_name = serializers.CharField(required=False, allow_blank=True)
    target_os = serializers.CharField(required=False, allow_blank=True)
    target_arch = serializers.CharField(required=False, allow_blank=True)
    install_dir = serializers.CharField(required=False, allow_blank=True)
    server_connection = serializers.DictField(required=False)
    safe_config = serializers.DictField(required=False)
    config_toml = serializers.CharField(required=False, allow_blank=True)
    panel_ca_pem = serializers.CharField(required=False, allow_blank=True)
    artifacts_available = serializers.BooleanField(required=False)
    artifact_version = serializers.CharField(required=False, allow_blank=True)
    available_targets = serializers.ListField(child=serializers.DictField(), required=False)
    commands = serializers.DictField(required=False)
    warnings = serializers.ListField(child=serializers.CharField(), required=False)


class NodeSafeConfigSchemaDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """节点安全配置预设与默认值响应数据结构。"""

    defaults = serializers.DictField(required=False)
    presets = serializers.DictField(required=False)
    allowed_bool_keys = serializers.ListField(child=serializers.CharField(), required=False)
    allowed_string_keys = serializers.ListField(child=serializers.CharField(), required=False)


NodeInstallStartResponseSerializer = response_serializer("NodeInstallStartResponseSerializer", NodeInstallStartDataSerializer)
NodeInstallTaskListResponseSerializer = response_serializer("NodeInstallTaskListResponseSerializer", NodeInstallTaskListDataSerializer)
NodeInstallTaskResponseSerializer = response_serializer("NodeInstallTaskResponseSerializer", NodeInstallTaskDataSerializer)
NodeInstallCredentialResponseSerializer = response_serializer("NodeInstallCredentialResponseSerializer", NodeInstallCredentialDataSerializer)
NodeBatchInstallResponseSerializer = response_serializer("NodeBatchInstallResponseSerializer", NodeBatchInstallDataSerializer)
NodeSshProbeResponseSerializer = response_serializer("NodeSshProbeResponseSerializer", NodeSshProbeDataSerializer)
NodeManualGuideResponseSerializer = response_serializer("NodeManualGuideResponseSerializer", NodeManualGuideDataSerializer)
NodeSafeConfigSchemaResponseSerializer = response_serializer("NodeSafeConfigSchemaResponseSerializer", NodeSafeConfigSchemaDataSerializer)
NodeInstallMessageResponseSerializer = response_serializer("NodeInstallMessageResponseSerializer")
