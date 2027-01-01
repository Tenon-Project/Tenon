"""节点管理模块序列化器集合：请求参数校验、响应数据契约与字段白名单定义。"""

from django.http import QueryDict
from rest_framework import serializers
import ipaddress
import re
from drf_spectacular.utils import extend_schema_field
from src.apps.node_manager.entity.alarm_setting import NETWORK_RATE_UNIT_CHOICES
from src.util.drf_serializers import JSONPrimitiveField, JSON_PRIMITIVE_SCHEMA, RejectUnknownFieldsMixin, structured_map_field
from src.util.pageUtils import DEFAULT_MAX_PAGE_SIZE
from src.util.response_serializers import PaginationDataSerializer, PassthroughRepresentationMixin, response_serializer


SHA256_RE = r"^[a-fA-F0-9]{64}$"
NODE_NAME_MAX_LENGTH = 100
_MAC_RE = re.compile(r"^([0-9A-Fa-f]{2}([-:])){5}([0-9A-Fa-f]{2})$")
#: Windows 盘符绝对路径（``C:\dir`` / ``C:/dir``）与 UNC（``\\server\share``）。
#: 盘符路径不以 ``/`` 开头，只认 ``/`` 会把合法的 Windows 路径判成相对路径。
_WINDOWS_ABS_RE = re.compile(r"^[A-Za-z]:[\\/]")


def validate_node_name_text(value: str, *, allow_blank: bool = False) -> str:
    """校验节点名称长度与字符安全性：拒绝控制字符（含 \\n/\\r/\\t/\\x00/\\x7f）及超长名称。"""
    raw = str(value or "")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise serializers.ValidationError("节点名称长度需在 1~100 字符之间且不含控制字符")
    stripped = raw.strip()
    if not stripped:
        if allow_blank:
            return ""
        raise serializers.ValidationError("节点名称不能为空")
    if len(stripped) > NODE_NAME_MAX_LENGTH:
        raise serializers.ValidationError("节点名称长度需在 1~100 字符之间且不含控制字符")
    return stripped


def validate_auth_restriction_values(
    *,
    enable: bool,
    method: object,
    value: object,
) -> tuple[bool, int | None, str | None]:
    """校验启用的登录安全限制：方式须为 1(网段)/2(IP)/3(MAC)，限制值非空且格式合法。"""
    if not enable:
        return False, None, None
    if method not in (1, 2, 3):
        raise serializers.ValidationError({"method": "认证限制方式仅支持 1(网段)、2(IP) 或 3(MAC)"})
    cleaned = str(value or "").strip()
    if not cleaned:
        raise serializers.ValidationError({"value": "启用认证限制时必须填写限制值"})
    if method == 1:
        try:
            ipaddress.ip_network(cleaned, strict=False)
        except ValueError as exc:
            raise serializers.ValidationError({"value": f"网段格式非法: {cleaned}"}) from exc
    elif method == 2:
        try:
            ipaddress.ip_address(cleaned)
        except ValueError as exc:
            raise serializers.ValidationError({"value": f"IP 地址格式非法: {cleaned}"}) from exc
    elif method == 3 and not _MAC_RE.match(cleaned):
        raise serializers.ValidationError({"value": f"MAC 地址格式非法: {cleaned}"})
    return True, int(method), cleaned


def _is_absolute_path(text: str) -> bool:
    """判断是否为绝对路径（POSIX / Windows 盘符 / UNC）。"""
    raw = str(text or "").strip()
    if not raw:
        return False
    if raw.startswith("/") or raw.startswith("\\\\"):
        return True
    return bool(_WINDOWS_ABS_RE.match(raw))


class BoolStringField(serializers.BooleanField):
    """宽松布尔字段：接受 t/true/1/yes/on 等多种真值与假值写法。"""

    TRUE_VALUES = {"t", "T", "true", "True", "TRUE", "1", 1, True, "yes", "on"}
    FALSE_VALUES = {"f", "F", "false", "False", "FALSE", "0", 0, 0.0, False, "no", "off"}


class NodeListQuerySerializer(serializers.Serializer):
    """节点列表分页、搜索与筛选查询参数。"""

    page = serializers.IntegerField(required=False, default=1, min_value=1, help_text="节点列表页码")
    pageSize = serializers.IntegerField(required=False, default=20, min_value=1, help_text="每页节点数量")
    search = serializers.CharField(required=False, allow_blank=True, default="", help_text="节点列表搜索关键词")
    status = serializers.CharField(required=False, allow_blank=True, default="[]", help_text="节点在线状态过滤 JSON 数组")
    auth_restriction = serializers.CharField(required=False, allow_blank=True, default="", help_text="节点认证限制启用状态过滤")
    warning = serializers.CharField(required=False, allow_blank=True, default="", help_text="节点告警状态过滤")
    group_id = serializers.IntegerField(required=False, min_value=1, help_text="节点主集群 ID 过滤")
    tag = serializers.CharField(required=False, allow_blank=True, default="", help_text="节点标签过滤")
    sort = serializers.ChoiceField(
        choices=("name_asc", "name_desc", "status", "created_desc"),
        required=False,
        default="name_asc",
        help_text="节点列表排序方式",
    )


class NodeAuthRestrictionSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """节点认证限制配置。"""

    enable = serializers.BooleanField(required=False, default=False, help_text="是否启用节点认证限制")
    method = serializers.IntegerField(required=False, allow_null=True, help_text="节点认证限制方式")
    value = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="节点认证限制值")


class NodeStrictAuthRestrictionSerializer(NodeAuthRestrictionSerializer):
    """严格节点认证限制配置：启用时强制校验限制类型及网段/IP/MAC 格式。"""

    def validate(self, attrs):
        """启用认证限制时校验限制类型与值格式合法。"""
        enable = bool(attrs.get("enable"))
        _, method, cleaned = validate_auth_restriction_values(
            enable=enable,
            method=attrs.get("method"),
            value=attrs.get("value"),
        )
        if enable:
            attrs["method"] = method
            attrs["value"] = cleaned
        return attrs


class NodeCreateSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """创建节点请求参数。"""

    node_name = serializers.CharField(required=False, allow_blank=True, trim_whitespace=False, help_text="待创建节点名称")
    node_description = serializers.CharField(
        required=False,
        allow_blank=True,
        allow_null=True,
        default="",
        help_text="待创建节点描述",
    )
    node_tags = serializers.ListField(
        child=serializers.CharField(help_text="待创建节点标签名称"),
        required=False,
        allow_empty=True,
        default=list,
        help_text="待创建节点标签列表",
    )
    node_group = serializers.IntegerField(required=False, allow_null=True, help_text="待创建节点所属集群 ID")
    node_auth_restrictions = NodeAuthRestrictionSerializer(required=False, help_text="待创建节点认证限制配置")
    node_tls_client_cert_sha256 = serializers.RegexField(
        regex=SHA256_RE,
        required=False,
        allow_blank=True,
        default="",
        help_text="节点 mTLS 客户端证书 SHA-256 指纹",
    )

    def validate_node_name(self, value):
        """校验节点名不含控制字符且不超过 100 字符（兼容空值由视图返回参数不完整）。"""
        return validate_node_name_text(value, allow_blank=True)


class NodeUpdateSerializer(serializers.Serializer):
    """更新节点请求参数。"""

    node_uuid = serializers.CharField(required=False, allow_blank=True, help_text="待更新节点 UUID")
    node_name = serializers.CharField(required=False, allow_blank=True, help_text="更新后的节点名称")
    node_description = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="更新后的节点描述")
    node_desc = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="更新后的节点描述（兼容字段）")
    node_group = serializers.IntegerField(required=False, allow_null=True, help_text="更新后的节点所属集群 ID")
    node_tags = serializers.ListField(
        child=serializers.CharField(help_text="更新后的节点标签名称"),
        required=False,
        allow_empty=True,
        help_text="更新后的节点标签列表",
    )
    node_auth_restrictions = NodeAuthRestrictionSerializer(required=False, help_text="更新后的节点认证限制配置")
    node_tls_client_cert_sha256 = serializers.RegexField(
        regex=SHA256_RE,
        required=False,
        allow_blank=True,
        help_text="更新后的节点 mTLS 客户端证书 SHA-256 指纹；空字符串表示解除绑定",
    )

    def validate(self, attrs):
        """归一化更新请求字段：node_description 优先，兼容 node_desc。

        Args:
            attrs: 字段级校验后的字段字典。

        Returns:
            完成兼容字段归一化的字段字典。
        """
        # node_description 优先，兑容 node_desc
        if "node_description" not in attrs and "node_desc" in attrs:
            attrs["node_description"] = attrs.pop("node_desc")
        elif "node_desc" in attrs:
            attrs.pop("node_desc")
        return attrs


class NodeCodeSerializer(serializers.Serializer):
    """节点操作验证码请求参数（请求体或查询参数携带 code）。"""

    uuid = serializers.CharField(required=False, allow_blank=True, help_text="节点 UUID")
    code = serializers.CharField(required=False, allow_blank=True, help_text="节点操作 OTP 验证码")

    def validate(self, attrs):
        """校验节点操作验证码已提供。

        Args:
            attrs: 字段级校验后的字段字典。

        Returns:
            校验通过的字段字典。

        Raises:
            serializers.ValidationError: 请求体与查询参数均未提供 code。
        """
        request = self.context.get("request")
        query_code = request.query_params.get("code") if request is not None else None
        if "code" not in attrs and query_code is None:
            raise serializers.ValidationError("参数不完整")
        return attrs


class NodeDeleteRequestSerializer(serializers.Serializer):
    """删除节点请求参数。"""

    uuid = serializers.CharField(required=False, allow_blank=True, help_text="节点 UUID")
    code = serializers.CharField(required=False, allow_blank=True, help_text="节点操作 OTP 验证码")
    uninstall_agent = serializers.BooleanField(required=False, default=False, help_text="删除前是否通过 SSH 自动卸载客户端")
    force = serializers.BooleanField(required=False, default=False, help_text="存在进行中任务或预留时是否强制中止并删除")
    use_saved_credential = serializers.BooleanField(required=False, default=True, help_text="卸载时是否使用已保存 SSH 凭据")
    ssh = serializers.DictField(required=False, allow_null=True, help_text="一次性卸载 SSH 凭据")
    allow_unknown_host = serializers.BooleanField(required=False, default=False, help_text="卸载时是否允许未知 SSH 主机")
    auto_elevate_root = serializers.BooleanField(required=False, default=True, help_text="卸载时是否自动 sudo 提权")

    def validate(self, attrs):
        """校验删除节点请求：拒绝未知字段并要求操作验证码。

        Args:
            attrs: 字段级校验后的字段字典。

        Returns:
            校验通过的字段字典。

        Raises:
            serializers.ValidationError: 包含未知字段，或请求体与查询参数均未提供 code。
        """
        allowed = set(self.fields.keys())
        if isinstance(self.initial_data, dict):
            unknown = sorted(set(self.initial_data.keys()) - allowed)
            if unknown:
                raise serializers.ValidationError(f"删除节点请求包含未知字段: {unknown}")
        request = self.context.get("request")
        query_code = request.query_params.get("code") if request is not None else None
        if "code" not in attrs and query_code is None:
            raise serializers.ValidationError("参数不完整")
        return attrs


class NodeBatchDeleteRequestSerializer(serializers.Serializer):
    """批量删除节点请求参数。"""

    node_uuids = serializers.ListField(
        child=serializers.CharField(max_length=64),
        allow_empty=False,
        max_length=100,
        help_text="待删除节点 UUID 列表",
    )
    code = serializers.CharField(required=False, allow_blank=True, default="", help_text="操作 OTP 验证码")
    uninstall_agent = serializers.BooleanField(required=False, default=False, help_text="是否同时通过已保存 SSH 凭据卸载客户端")
    force = serializers.BooleanField(required=False, default=False, help_text="是否强制中止进行中任务并删除")
    allow_unknown_host = serializers.BooleanField(required=False, default=False)
    auto_elevate_root = serializers.BooleanField(required=False, default=True)

    def validate(self, attrs):
        """校验批量删除请求并拒绝未知字段。

        Args:
            attrs: 字段级校验后的字段字典。

        Returns:
            校验通过的字段字典。

        Raises:
            serializers.ValidationError: 包含未知字段。
        """
        if isinstance(self.initial_data, dict):
            unknown = sorted(set(self.initial_data.keys()) - set(self.fields.keys()))
            if unknown:
                raise serializers.ValidationError(f"批量删除节点请求包含未知字段: {unknown}")
        return attrs


class NodeSmartAgentUpgradeRequestSerializer(serializers.Serializer):
    """智能 Agent 升级请求参数。"""

    target_version = serializers.CharField(required=False, allow_blank=True, default="", max_length=64)
    channel = serializers.ChoiceField(choices=("auto", "grpc", "ssh"), required=False, default="auto")
    idempotency_key = serializers.RegexField(
        regex=r"^[A-Za-z0-9][A-Za-z0-9_.:-]{7,95}$",
        required=False,
        allow_blank=True,
        default="",
    )
    code = serializers.CharField(required=False, allow_blank=True, default="")

    def validate(self, attrs):
        """校验智能升级请求并拒绝未知字段。

        Args:
            attrs: 字段级校验后的字段字典。

        Returns:
            校验通过的字段字典。

        Raises:
            serializers.ValidationError: 包含未知字段。
        """
        if isinstance(self.initial_data, dict):
            unknown = sorted(set(self.initial_data.keys()) - set(self.fields.keys()))
            if unknown:
                raise serializers.ValidationError(f"Agent 升级请求包含未知字段: {unknown}")
        return attrs


class NodeBatchAgentUpgradeRequestSerializer(serializers.Serializer):
    """批量升级 Agent 请求参数。"""

    node_uuids = serializers.ListField(
        child=serializers.CharField(max_length=64),
        allow_empty=False,
        max_length=100,
    )
    target_version = serializers.CharField(required=False, allow_blank=True, default="", max_length=64)
    channel = serializers.ChoiceField(choices=("auto", "grpc", "ssh"), required=False, default="auto")
    code = serializers.CharField(required=False, allow_blank=True, default="")

    def validate(self, attrs):
        """校验批量升级请求并拒绝未知字段。

        Args:
            attrs: 字段级校验后的字段字典。

        Returns:
            校验通过的字段字典。

        Raises:
            serializers.ValidationError: 包含未知字段。
        """
        if isinstance(self.initial_data, dict):
            unknown = sorted(set(self.initial_data.keys()) - set(self.fields.keys()))
            if unknown:
                raise serializers.ValidationError(f"批量升级请求包含未知字段: {unknown}")
        return attrs


class NodeSystemOperationRequestSerializer(serializers.Serializer):
    """节点系统操作（重启/关机）请求参数。"""

    operation = serializers.ChoiceField(choices=("reboot", "shutdown"), help_text="预定义节点系统操作")
    idempotency_key = serializers.RegexField(
        regex=r"^[A-Za-z0-9][A-Za-z0-9_.:-]{7,95}$",
        help_text="客户端生成的幂等键",
    )
    reason = serializers.CharField(required=False, allow_blank=True, max_length=512, default="", help_text="操作原因")

    def validate(self, attrs):
        """校验系统操作请求并拒绝未知字段。

        Args:
            attrs: 字段级校验后的字段字典。

        Returns:
            校验通过的字段字典。

        Raises:
            serializers.ValidationError: 包含未知字段。
        """
        unknown_fields = set(self.initial_data) - {"operation", "idempotency_key", "reason"}
        if unknown_fields:
            raise serializers.ValidationError(f"节点系统操作包含未知字段: {sorted(unknown_fields)}")
        return attrs


class NodeAgentUpgradeRequestSerializer(serializers.Serializer):
    """Agent 升级请求参数（手动与自动两种模式）。"""

    mode = serializers.ChoiceField(choices=("manual", "auto"), required=False, allow_blank=True, default="")
    channel = serializers.ChoiceField(choices=("auto", "grpc", "ssh"), required=False, allow_blank=True, default="")
    code = serializers.CharField(required=False, allow_blank=True, default="")
    target_version = serializers.CharField(required=False, allow_blank=True, default="", max_length=64)
    source_url = serializers.URLField(required=False, allow_blank=True, default="", max_length=2048)
    source_sha256 = serializers.RegexField(required=False, allow_blank=True, default="", regex=r"^[a-f0-9]{64}$")
    requirements_url = serializers.URLField(required=False, allow_blank=True, default="", max_length=2048)
    requirements_sha256 = serializers.RegexField(required=False, allow_blank=True, default="", regex=r"^[a-f0-9]{64}$")
    wheelhouse_url = serializers.URLField(required=False, allow_blank=True, default="", max_length=2048)
    wheelhouse_sha256 = serializers.RegexField(required=False, allow_blank=True, default="", regex=r"^[a-f0-9]{64}$")
    idempotency_key = serializers.RegexField(required=False, allow_blank=True, default="", regex=r"^[A-Za-z0-9][A-Za-z0-9_.:-]{7,95}$")

    def validate(self, attrs):
        """校验 Agent 升级请求字段组合。

        Args:
            attrs: 字段级校验后的字段字典。

        Returns:
            校验通过的字段字典。

        Raises:
            serializers.ValidationError: 包含未知字段、manual 模式指定 channel、
                manual 模式缺少必填升级参数，或 wheelhouse 地址与哈希未同时提供。
        """
        if isinstance(self.initial_data, dict) and (set(self.initial_data) - set(self.fields)):
            raise serializers.ValidationError("Agent 升级请求包含未知字段")
        mode = str(attrs.get("mode") or "").strip()
        channel = str(attrs.get("channel") or "").strip()
        if mode == "manual" and channel:
            raise serializers.ValidationError("manual 模式不支持指定 channel")
        is_auto = mode == "auto" or bool(channel)
        if is_auto:
            return attrs
        missing = [
            field
            for field in ("source_url", "source_sha256", "requirements_url", "requirements_sha256", "idempotency_key")
            if not str(attrs.get(field) or "").strip()
        ]
        if missing:
            raise serializers.ValidationError({field: "该字段是必填项。" for field in missing})
        if bool(attrs["wheelhouse_url"]) != bool(attrs["wheelhouse_sha256"]):
            raise serializers.ValidationError("wheelhouse 地址和哈希必须同时提供")
        return attrs


class NodeMaintenanceRequestSerializer(serializers.Serializer):
    """节点系统维护操作请求参数。"""

    operation = serializers.ChoiceField(choices=(
        "check_system_updates", "check_package_updates", "install_system_updates", "list_installed_packages", "search_packages", "get_package_info",
        "install_packages", "remove_packages", "upgrade_packages", "upgrade_all_packages", "clean_package_cache",
        "repair_package_manager", "release_upgrade", "autoremove_packages", "get_reboot_required", "refresh_package_metadata",
    ))
    packages = serializers.ListField(child=serializers.CharField(max_length=128), required=False, default=list, max_length=64)
    update_ids = serializers.ListField(child=serializers.CharField(max_length=128), required=False, default=list, max_length=64)
    query = serializers.CharField(required=False, allow_blank=True, default="", max_length=128)
    package_kind = serializers.ChoiceField(choices=("formula", "cask"), required=False, default="formula")
    idempotency_key = serializers.RegexField(regex=r"^[A-Za-z0-9][A-Za-z0-9_.:-]{7,95}$")

    def validate(self, attrs):
        """校验维护操作请求并拒绝未知字段。

        Args:
            attrs: 字段级校验后的字段字典。

        Returns:
            校验通过的字段字典。

        Raises:
            serializers.ValidationError: 包含未知字段。
        """
        allowed = {"operation", "packages", "update_ids", "query", "package_kind", "idempotency_key"}
        unknown = set(self.initial_data) - allowed
        if unknown:
            raise serializers.ValidationError(f"节点维护请求包含未知字段: {sorted(unknown)}")
        return attrs


class NodeMaintenanceConfirmSerializer(serializers.Serializer):
    """节点维护操作二次确认请求参数。"""

    confirmation_token = serializers.CharField(min_length=16, max_length=256)


class NodeStorageCollectRequestSerializer(serializers.Serializer):
    """触发一次磁盘信息采集；只接受幂等键。"""

    idempotency_key = serializers.RegexField(regex=r"^[A-Za-z0-9][A-Za-z0-9_.:-]{7,95}$")

    def validate(self, attrs):
        """校验磁盘采集请求仅接受幂等键。

        Args:
            attrs: 字段级校验后的字段字典。

        Returns:
            校验通过的字段字典。

        Raises:
            serializers.ValidationError: 包含未知字段。
        """
        unknown = set(self.initial_data) - {"idempotency_key"}
        if unknown:
            raise serializers.ValidationError(f"磁盘采集请求包含未知字段: {sorted(unknown)}")
        return attrs


class NodeStorageOperationRequestSerializer(serializers.Serializer):
    """提交一次磁盘操作；operation 与 tier 的对应关系由服务层裁决。"""

    operation = serializers.RegexField(regex=r"^[a-z_]{3,48}$")
    target_fingerprint = serializers.RegexField(regex=r"^[A-Za-z0-9_.:-]{1,128}$", required=False, allow_blank=True, default="")
    payload = JSONPrimitiveField(required=False, default=dict)
    # 确认码：设备指纹末 6 位，或阵列标识规范化后的定长 6 位（见
    # storage_approval._raid_confirmation_seed）。长度固定为 6。
    confirmation = serializers.RegexField(regex=r"^[A-Za-z0-9]{6}$", required=False, allow_blank=True, default="")
    # 破坏性操作的二次验证码；非破坏性操作可省略。
    code = serializers.CharField(required=False, allow_blank=True, default="", max_length=64)
    idempotency_key = serializers.RegexField(regex=r"^[A-Za-z0-9][A-Za-z0-9_.:-]{7,95}$")

    def validate(self, attrs):
        """校验磁盘操作请求字段与 payload 类型。

        Args:
            attrs: 字段级校验后的字段字典。

        Returns:
            校验通过的字段字典。

        Raises:
            serializers.ValidationError: 包含未知字段，或 payload 不是对象。
        """
        unknown = set(self.initial_data) - {
            "operation", "target_fingerprint", "payload", "confirmation", "code", "idempotency_key",
        }
        if unknown:
            raise serializers.ValidationError(f"磁盘操作请求包含未知字段: {sorted(unknown)}")
        payload = attrs.get("payload")
        if payload is not None and not isinstance(payload, dict):
            raise serializers.ValidationError("payload 必须是对象")
        return attrs


class NodeStorageConfigRequestSerializer(serializers.Serializer):
    """切换节点数据根目录。"""

    data_root = serializers.CharField(min_length=2, max_length=512)
    migrate_existing = serializers.BooleanField(required=False, default=False)
    idempotency_key = serializers.RegexField(regex=r"^[A-Za-z0-9][A-Za-z0-9_.:-]{7,95}$")

    def validate(self, attrs):
        """校验存储配置请求：拒绝未知字段并要求 data_root 为合法绝对路径。

        Args:
            attrs: 字段级校验后的字段字典。

        Returns:
            校验通过并去除首尾空白的字段字典。

        Raises:
            serializers.ValidationError: 包含未知字段，或 data_root 非绝对路径或含 ``..``。
        """
        unknown = set(self.initial_data) - {"data_root", "migrate_existing", "idempotency_key"}
        if unknown:
            raise serializers.ValidationError(f"存储配置请求包含未知字段: {sorted(unknown)}")
        data_root = attrs["data_root"].strip()
        if not _is_absolute_path(data_root) or ".." in data_root:
            raise serializers.ValidationError("data_root 必须是绝对路径且不含 ..")
        attrs["data_root"] = data_root
        return attrs


class NodeStorageReservationRequestSerializer(serializers.Serializer):
    """创建空间预留。"""

    mount_point = serializers.CharField(min_length=2, max_length=512)
    owner_plugin = serializers.RegexField(regex=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
    owner_ref = serializers.RegexField(regex=r"^[A-Za-z0-9_.:-]{0,128}$", required=False, allow_blank=True, default="")
    reserved_bytes = serializers.IntegerField(min_value=1, max_value=2**60)
    note = serializers.CharField(max_length=512, required=False, allow_blank=True, default="")

    def validate(self, attrs):
        """校验空间预留请求：拒绝未知字段并要求 mount_point 为合法绝对路径。

        Args:
            attrs: 字段级校验后的字段字典。

        Returns:
            校验通过并去除首尾空白的字段字典。

        Raises:
            serializers.ValidationError: 包含未知字段，或 mount_point 非绝对路径或含 ``..``。
        """
        unknown = set(self.initial_data) - {
            "mount_point", "owner_plugin", "owner_ref", "reserved_bytes", "note",
        }
        if unknown:
            raise serializers.ValidationError(f"空间预留请求包含未知字段: {sorted(unknown)}")
        mount = attrs["mount_point"].strip()
        if not _is_absolute_path(mount) or ".." in mount:
            raise serializers.ValidationError("mount_point 必须是绝对路径且不含 ..")
        attrs["mount_point"] = mount
        return attrs


class NodeStorageCredentialRequestSerializer(serializers.Serializer):
    """写入节点本地加密存储凭据；密码只在此请求中出现一次。"""

    kind = serializers.ChoiceField(choices=("smb", "nfs", "iscsi"))
    username = serializers.CharField(max_length=256, required=False, allow_blank=True, default="")
    password = serializers.CharField(max_length=1024, trim_whitespace=False)
    domain = serializers.CharField(max_length=256, required=False, allow_blank=True, default="")
    idempotency_key = serializers.RegexField(regex=r"^[A-Za-z0-9][A-Za-z0-9_.:-]{7,95}$")

    def validate(self, attrs):
        """校验存储凭据请求并拒绝未知字段。

        Args:
            attrs: 字段级校验后的字段字典。

        Returns:
            校验通过的字段字典。

        Raises:
            serializers.ValidationError: 包含未知字段。
        """
        unknown = set(self.initial_data) - {"kind", "username", "password", "domain", "idempotency_key"}
        if unknown:
            raise serializers.ValidationError(f"凭据请求包含未知字段: {sorted(unknown)}")
        return attrs


class NodeSystemManagementRequestSerializer(serializers.Serializer):
    """节点系统管理（服务/防火墙）操作请求参数。"""

    domain = serializers.ChoiceField(choices=("service", "firewall"))
    operation = serializers.CharField(min_length=1, max_length=48)
    resource_id = serializers.RegexField(regex=r"^[A-Za-z0-9][A-Za-z0-9_.:@-]{0,127}$", required=False, allow_blank=True, default="")
    service_ids = serializers.ListField(child=serializers.RegexField(regex=r"^[A-Za-z0-9][A-Za-z0-9_.@-]{0,127}$"), required=False, default=list, max_length=50)
    rule = serializers.JSONField(required=False, allow_null=True)
    preview_operation = serializers.ChoiceField(choices=("create", "update", "delete", "set_default_policy"), required=False, default="create")
    idempotency_key = serializers.RegexField(regex=r"^[A-Za-z0-9][A-Za-z0-9_.:-]{7,95}$")

    def validate(self, attrs):
        """校验系统管理请求：拒绝未知字段并核对 domain 与 operation 匹配关系。

        Args:
            attrs: 字段级校验后的字段字典。

        Returns:
            校验通过的字段字典。

        Raises:
            serializers.ValidationError: 包含未知字段、domain 与 operation 不匹配、
                缺少必需的资源标识或规则对象。
        """
        allowed = {"domain", "operation", "resource_id", "service_ids", "rule", "preview_operation", "idempotency_key"}
        unknown = set(self.initial_data) - allowed
        if unknown:
            raise serializers.ValidationError(f"节点系统管理请求包含未知字段: {sorted(unknown)}")
        domain, operation = attrs["domain"], attrs["operation"]
        service_ops = {"list", "detail", "start", "stop", "restart", "reload", "enable", "disable", "logs"}
        firewall_ops = {"status", "list", "detail", "preview", "create", "update", "delete", "enable", "disable", "set_default_policy", "rollback"}
        if operation not in (service_ops if domain == "service" else firewall_ops):
            raise serializers.ValidationError("domain 与 operation 不匹配")
        if domain == "service" and operation != "list" and not (attrs.get("resource_id") or attrs.get("service_ids")):
            raise serializers.ValidationError("服务操作必须提供 resource_id 或 service_ids")
        if domain == "firewall" and operation in {"preview", "create", "update"} and not isinstance(attrs.get("rule"), dict):
            raise serializers.ValidationError("防火墙规则操作必须提供 rule 对象")
        if domain == "firewall" and operation in {"update", "delete"} and not attrs.get("resource_id"):
            raise serializers.ValidationError("防火墙更新或删除必须提供 resource_id")
        if isinstance(attrs.get("rule"), dict):
            self._validate_firewall_rule(attrs["rule"])
        return attrs

    @staticmethod
    def _validate_firewall_rule(rule: dict) -> None:
        """校验防火墙规则的字段白名单与取值合法性。

        Args:
            rule: 待校验的防火墙规则字典。

        Raises:
            serializers.ValidationError: 规则包含未知字段，或名称、方向、动作、
                协议、端口、地址或网卡名非法。
        """
        allowed = {"name", "direction", "action", "protocol", "source_addresses", "destination_addresses", "source_ports", "destination_ports", "interfaces", "address_family", "priority", "persistent", "description"}
        unknown = set(rule) - allowed
        if unknown:
            raise serializers.ValidationError(f"防火墙规则包含未知字段: {sorted(unknown)}")
        if not re.fullmatch(r"[\w .:@/-]{1,128}", str(rule.get("name") or "")):
            raise serializers.ValidationError("防火墙规则名称非法")
        if rule.get("direction") not in {"in", "out"} or rule.get("action") not in {"allow", "deny", "reject"}:
            raise serializers.ValidationError("防火墙规则方向或动作非法")
        protocol = rule.get("protocol", "any")
        if protocol not in {"tcp", "udp", "icmp", "any"} or rule.get("address_family", "any") not in {"ipv4", "ipv6", "any"}:
            raise serializers.ValidationError("防火墙规则协议或地址族非法")
        for field in ("source_ports", "destination_ports"):
            values = rule.get(field, [])
            if not isinstance(values, list) or len(values) > 32:
                raise serializers.ValidationError(f"{field} 必须是不超过 32 项的数组")
            for port in values:
                if not isinstance(port, str) or not re.fullmatch(r"[0-9]{1,5}(?:-[0-9]{1,5})?", port):
                    raise serializers.ValidationError(f"{field} 端口格式非法")
                start, _, end = port.partition("-")
                if not 1 <= int(start) <= 65535 or (end and (not 1 <= int(end) <= 65535 or int(start) > int(end))):
                    raise serializers.ValidationError(f"{field} 端口范围非法")
        if protocol in {"icmp", "any"} and (rule.get("source_ports") or rule.get("destination_ports")):
            raise serializers.ValidationError("当前协议不支持端口字段")
        for field in ("source_addresses", "destination_addresses"):
            values = rule.get(field, [])
            if not isinstance(values, list) or len(values) > 32:
                raise serializers.ValidationError(f"{field} 必须是不超过 32 项的数组")
            for address in values:
                try:
                    if not isinstance(address, str):
                        raise ValueError
                    if "-" in address:
                        left, right = address.split("-", 1)
                        if ipaddress.ip_address(left.strip()).version != ipaddress.ip_address(right.strip()).version:
                            raise ValueError
                    else:
                        ipaddress.ip_network(address, strict=False)
                except ValueError as exc:
                    raise serializers.ValidationError(f"{field} 地址或 CIDR 非法") from exc
        for interface in rule.get("interfaces", []):
            if not isinstance(interface, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}", interface):
                raise serializers.ValidationError("网卡名称非法")


class NodeSystemManagementConfirmSerializer(serializers.Serializer):
    """节点系统管理操作回滚确认请求参数。"""

    confirmation_token = serializers.RegexField(regex=r"^[A-Za-z0-9_-]{16,128}$")

    def validate(self, attrs):
        """校验回滚确认请求仅接受确认令牌。

        Args:
            attrs: 字段级校验后的字段字典。

        Returns:
            校验通过的字段字典。

        Raises:
            serializers.ValidationError: 包含未知字段。
        """
        if set(self.initial_data) - {"confirmation_token"}:
            raise serializers.ValidationError("回滚确认请求包含未知字段")
        return attrs


class NodeMaintenanceCancelSerializer(serializers.Serializer):
    """取消节点维护任务请求参数（不接受任何字段）。"""

    def validate(self, attrs):
        """校验取消请求不接受额外字段。

        Args:
            attrs: 字段级校验后的字段字典。

        Returns:
            校验通过的字段字典。

        Raises:
            serializers.ValidationError: 请求包含任何字段。
        """
        if set(self.initial_data):
            raise serializers.ValidationError("取消维护任务不接受额外字段")
        return attrs


class NodeMaintenancePreviewCancelSerializer(serializers.Serializer):
    """取消维护预览请求参数。"""

    idempotency_key = serializers.RegexField(regex=r"^[A-Za-z0-9][A-Za-z0-9_.:-]{7,95}$")

    def validate(self, attrs):
        """校验取消预览请求仅接受 idempotency_key。

        Args:
            attrs: 字段级校验后的字段字典。

        Returns:
            校验通过的字段字典。

        Raises:
            serializers.ValidationError: 字段集合不等于仅 idempotency_key。
        """
        if set(self.initial_data) != {"idempotency_key"}:
            raise serializers.ValidationError("取消维护任务仅接受 idempotency_key")
        return attrs


class NodeMaintenanceModeRequestSerializer(serializers.Serializer):
    """进入节点维护模式请求参数。"""

    reason = serializers.CharField(min_length=1, max_length=512)
    idempotency_key = serializers.RegexField(regex=r"^[A-Za-z0-9][A-Za-z0-9_.:-]{7,95}$")
    duration_minutes = serializers.IntegerField(min_value=1, max_value=10080)
    task_strategy = serializers.ChoiceField(choices=("block_only", "wait", "drain", "pause"), required=False, default="block_only")

    def validate(self, attrs):
        """校验维护模式请求并拒绝未知字段。

        Args:
            attrs: 字段级校验后的字段字典。

        Returns:
            校验通过的字段字典。

        Raises:
            serializers.ValidationError: 包含未知字段。
        """
        unknown = set(self.initial_data) - {"reason", "idempotency_key", "duration_minutes", "task_strategy"}
        if unknown:
            raise serializers.ValidationError(f"维护模式请求包含未知字段: {sorted(unknown)}")
        return attrs


class NodeMaintenanceModeExtendRequestSerializer(serializers.Serializer):
    """维护窗口延期请求参数。"""

    duration_minutes = serializers.IntegerField(min_value=1, max_value=10080)

    def validate(self, attrs):
        """校验延期请求仅接受 duration_minutes。

        Args:
            attrs: 字段级校验后的字段字典。

        Returns:
            校验通过的字段字典。

        Raises:
            serializers.ValidationError: 字段集合不等于仅 duration_minutes。
        """
        if set(self.initial_data) != {"duration_minutes"}:
            raise serializers.ValidationError("维护延期请求仅接受 duration_minutes")
        return attrs


class NodeMaintenancePreviewExecuteSerializer(serializers.Serializer):
    """执行维护预览请求参数。"""

    snapshot_sha256 = serializers.RegexField(regex=SHA256_RE)
    resource_ids = serializers.ListField(child=serializers.CharField(min_length=1, max_length=256), min_length=1, max_length=500)
    allow_volume_deletion = serializers.BooleanField(required=False, default=False)
    idempotency_key = serializers.RegexField(regex=r"^[A-Za-z0-9][A-Za-z0-9_.:-]{7,95}$")

    def validate(self, attrs):
        """校验执行预览请求：拒绝未知字段与重复资源。

        Args:
            attrs: 字段级校验后的字段字典。

        Returns:
            校验通过的字段字典。

        Raises:
            serializers.ValidationError: 包含未知字段，或 resource_ids 存在重复项。
        """
        if set(self.initial_data) - {"snapshot_sha256", "resource_ids", "allow_volume_deletion", "idempotency_key"}:
            raise serializers.ValidationError("维护预览执行请求包含未知字段")
        if len(set(attrs["resource_ids"])) != len(attrs["resource_ids"]):
            raise serializers.ValidationError("维护资源不能重复")
        return attrs


class NodeMaintenancePreviewRequestSerializer(serializers.Serializer):
    """只读预览不接受调用方控制的路径、管理器或扫描上限。"""

    idempotency_key = serializers.RegexField(regex=r"^[A-Za-z0-9][A-Za-z0-9_.:-]{7,95}$")

    def validate(self, attrs):
        """校验维护预览请求仅接受 idempotency_key。

        Args:
            attrs: 字段级校验后的字段字典。

        Returns:
            校验通过的字段字典。

        Raises:
            serializers.ValidationError: 字段集合不等于仅 idempotency_key。
        """
        if set(self.initial_data) != {"idempotency_key"}:
            raise serializers.ValidationError("维护预览请求仅接受 idempotency_key")
        return attrs


class MaintenanceProtectionRuleSerializer(serializers.Serializer):
    """维护保护规则请求参数。"""

    scope = serializers.ChoiceField(choices=("global", "node"), default="node")
    resource_type = serializers.ChoiceField(choices=("image", "container", "network", "volume", "build_cache", "package_cache"))
    selector = serializers.JSONField()
    enabled = serializers.BooleanField(default=True)

    def validate_selector(self, value):
        """校验保护选择器只包含 labels 或 resource_ids 且取值合法。

        Args:
            value: 请求中的 selector 字段值。

        Returns:
            校验通过的选择器字典。

        Raises:
            serializers.ValidationError: 选择器结构或标签、资源标识取值非法。
        """
        if not isinstance(value, dict) or set(value) - {"labels", "resource_ids"} or not value:
            raise serializers.ValidationError("保护选择器只能包含 labels 或 resource_ids")
        labels = value.get("labels")
        resource_ids = value.get("resource_ids")
        if labels is not None:
            if not isinstance(labels, dict) or not labels or len(labels) > 32:
                raise serializers.ValidationError("保护标签选择器非法")
            for key, item in labels.items():
                if not isinstance(key, str) or not isinstance(item, str) or not key or len(key) > 128 or len(item) > 256:
                    raise serializers.ValidationError("保护标签选择器值非法")
        if resource_ids is not None:
            if not isinstance(resource_ids, list) or not resource_ids or len(resource_ids) > 500:
                raise serializers.ValidationError("保护资源标识列表非法")
            if any(not isinstance(item, str) or not item or len(item) > 256 for item in resource_ids) or len(set(resource_ids)) != len(resource_ids):
                raise serializers.ValidationError("保护资源标识非法或重复")
        return value

    def validate(self, attrs):
        """校验保护规则请求并拒绝未知字段。

        Args:
            attrs: 字段级校验后的字段字典。

        Returns:
            校验通过的字段字典。

        Raises:
            serializers.ValidationError: 包含未知字段。
        """
        allowed = {"scope", "resource_type", "selector", "enabled"}
        unknown = set(self.initial_data) - allowed
        if unknown:
            raise serializers.ValidationError(f"保护规则请求包含未知字段: {sorted(unknown)}")
        return attrs


class MaintenanceProtectionRuleDeleteSerializer(serializers.Serializer):
    """删除维护保护规则请求参数（不接受任何字段）。"""

    def validate(self, attrs):
        """校验删除请求不接受额外字段。

        Args:
            attrs: 字段级校验后的字段字典。

        Returns:
            校验通过的字段字典。

        Raises:
            serializers.ValidationError: 请求包含任何字段。
        """
        if self.initial_data:
            raise serializers.ValidationError("删除保护规则不接受额外字段")
        return attrs


class NetworkDiagnosticRequestSerializer(serializers.Serializer):
    """节点网络诊断请求参数。"""

    kind = serializers.ChoiceField(choices=("dns", "tcp", "tls", "http", "https", "route", "mtu", "ntp", "time"))
    target = serializers.CharField(required=False, allow_blank=True, default="", max_length=253)
    port = serializers.IntegerField(required=False, default=0, min_value=0, max_value=65535)
    timeout_seconds = serializers.IntegerField(required=False, default=5, min_value=1, max_value=15)
    idempotency_key = serializers.RegexField(regex=r"^[A-Za-z0-9][A-Za-z0-9_.:-]{7,95}$")

    def validate(self, attrs):
        """校验网络诊断请求：拒绝未知字段并核对诊断类型与端口、目标主机的组合。

        Args:
            attrs: 字段级校验后的字段字典。

        Returns:
            校验通过的字段字典。

        Raises:
            serializers.ValidationError: 包含未知字段、类型与端口约束冲突，
                或缺少目标主机。
        """
        unknown = set(self.initial_data) - {"kind", "target", "port", "timeout_seconds", "idempotency_key"}
        if unknown:
            raise serializers.ValidationError(f"网络诊断请求包含未知字段: {sorted(unknown)}")
        if attrs["kind"] in {"dns", "route", "mtu", "ntp", "time"} and attrs["port"]:
            raise serializers.ValidationError("当前网络诊断类型不能指定端口")
        if attrs["kind"] in {"tcp", "tls", "http", "https"} and not attrs["port"]:
            raise serializers.ValidationError("TCP/TLS/HTTP/HTTPS 诊断必须指定端口")
        if attrs["kind"] == "time" and attrs["target"]:
            raise serializers.ValidationError("时间诊断不接受目标主机")
        if attrs["kind"] != "time" and not attrs["target"].strip():
            raise serializers.ValidationError("网络诊断必须指定目标主机")
        return attrs


class NodeDiagnosticRequestSerializer(serializers.Serializer):
    """节点诊断包采集请求参数。"""

    template = serializers.ChoiceField(choices=("offline", "disk", "network", "time", "docker", "gpu", "update", "service", "agent"))
    idempotency_key = serializers.RegexField(regex=r"^[A-Za-z0-9][A-Za-z0-9_.:-]{7,95}$")

    def validate(self, attrs):
        """校验诊断采集请求并拒绝未知字段。

        Args:
            attrs: 字段级校验后的字段字典。

        Returns:
            校验通过的字段字典。

        Raises:
            serializers.ValidationError: 包含未知字段。
        """
        unknown = set(self.initial_data) - {"template", "idempotency_key"}
        if unknown:
            raise serializers.ValidationError(f"诊断采集请求包含未知字段: {sorted(unknown)}")
        return attrs


class NodeInventoryCollectSerializer(serializers.Serializer):
    """节点清单采集请求参数。"""

    idempotency_key = serializers.RegexField(regex=r"^[A-Za-z0-9][A-Za-z0-9_.:-]{7,95}$")

    def validate(self, attrs):
        """校验清单采集请求仅接受 idempotency_key。

        Args:
            attrs: 字段级校验后的字段字典。

        Returns:
            校验通过的字段字典。

        Raises:
            serializers.ValidationError: 字段集合不等于仅 idempotency_key。
        """
        if set(self.initial_data) != {"idempotency_key"}:
            raise serializers.ValidationError("节点清单采集请求字段非法")
        return attrs


class NodeGpuHealthCollectSerializer(serializers.Serializer):
    """GPU 健康采集请求；采集范围由节点本地固定，不接受任何采集参数。"""

    idempotency_key = serializers.RegexField(regex=r"^[A-Za-z0-9][A-Za-z0-9_.:-]{7,95}$")

    def validate(self, attrs):
        """校验 GPU 健康采集请求仅接受 idempotency_key。

        Args:
            attrs: 字段级校验后的字段字典。

        Returns:
            校验通过的字段字典。

        Raises:
            serializers.ValidationError: 字段集合不等于仅 idempotency_key。
        """
        if set(self.initial_data) != {"idempotency_key"}:
            raise serializers.ValidationError("GPU 健康采集请求字段非法")
        return attrs


class NodeSbomCreateSerializer(serializers.Serializer):
    """SBOM 生成请求参数。"""

    format = serializers.ChoiceField(choices=("spdx-json", "cyclonedx-json"))

    def validate(self, attrs):
        """校验 SBOM 生成请求仅接受 format。

        Args:
            attrs: 字段级校验后的字段字典。

        Returns:
            校验通过的字段字典。

        Raises:
            serializers.ValidationError: 字段集合不等于仅 format。
        """
        if set(self.initial_data) != {"format"}:
            raise serializers.ValidationError("SBOM 生成请求字段非法")
        return attrs


class PatchBaselineRuleSerializer(serializers.Serializer):
    """补丁基线中的单条软件包规则。"""

    name = serializers.CharField(min_length=1, max_length=256)
    version = serializers.CharField(required=False, allow_blank=True, default="", max_length=256)
    source = serializers.CharField(required=False, allow_blank=True, default="", max_length=256)


class PatchBaselineCreateSerializer(serializers.Serializer):
    """创建补丁基线请求参数。"""

    name = serializers.CharField(min_length=1, max_length=128)
    description = serializers.CharField(required=False, allow_blank=True, default="", max_length=512)
    platform = serializers.CharField(required=False, allow_blank=True, default="", max_length=32)
    package_manager = serializers.CharField(required=False, allow_blank=True, default="", max_length=32)
    required_packages = PatchBaselineRuleSerializer(many=True, min_length=1, max_length=2000)
    prohibited_packages = PatchBaselineRuleSerializer(many=True, required=False, default=list, max_length=2000)
    target_group_ids = serializers.ListField(child=serializers.IntegerField(min_value=1), required=False, default=list, max_length=200)
    required_tags = serializers.ListField(child=serializers.CharField(min_length=1, max_length=64), required=False, default=list, max_length=100)
    minimum_kernel_version = serializers.CharField(required=False, allow_blank=True, default="", max_length=256)
    minimum_agent_version = serializers.CharField(required=False, allow_blank=True, default="", max_length=64)
    os_support_ends_at = serializers.DateField(required=False, allow_null=True, default=None)
    maintenance_grace_until = serializers.DateTimeField(required=False, allow_null=True, default=None)
    enabled = serializers.BooleanField(required=False, default=True)

    def validate(self, attrs):
        """校验补丁基线请求并拒绝未知字段。

        Args:
            attrs: 字段级校验后的字段字典。

        Returns:
            校验通过的字段字典。

        Raises:
            serializers.ValidationError: 包含未知字段。
        """
        if set(self.initial_data) - {"name", "description", "platform", "package_manager", "required_packages", "prohibited_packages", "target_group_ids", "required_tags", "minimum_kernel_version", "minimum_agent_version", "os_support_ends_at", "maintenance_grace_until", "enabled"}:
            raise serializers.ValidationError("补丁基线包含未知字段")
        return attrs


class NodePatchAssessmentRequestSerializer(serializers.Serializer):
    """节点补丁评估请求参数。"""

    baseline_id = serializers.UUIDField()

    def validate(self, attrs):
        """校验补丁评估请求仅接受 baseline_id。

        Args:
            attrs: 字段级校验后的字段字典。

        Returns:
            校验通过的字段字典。

        Raises:
            serializers.ValidationError: 字段集合不等于仅 baseline_id。
        """
        if set(self.initial_data) != {"baseline_id"}:
            raise serializers.ValidationError("补丁评估请求字段非法")
        return attrs


class VulnerabilitySourceSerializer(serializers.Serializer):
    """漏洞源配置请求参数。"""

    provider_id = serializers.RegexField(regex=r"^[a-z][a-z0-9_.-]{1,63}$")
    configuration = serializers.JSONField(required=False, default=dict)
    enabled = serializers.BooleanField(required=False, default=True)

    def validate(self, attrs):
        """校验漏洞源请求：拒绝未知字段并要求配置为对象。

        Args:
            attrs: 字段级校验后的字段字典。

        Returns:
            校验通过的字段字典。

        Raises:
            serializers.ValidationError: 包含未知字段，或 configuration 不是对象。
        """
        if set(self.initial_data) - {"provider_id", "configuration", "enabled"}:
            raise serializers.ValidationError("漏洞源请求包含未知字段")
        if not isinstance(attrs["configuration"], dict):
            raise serializers.ValidationError("漏洞源配置必须为对象")
        return attrs


class VulnerabilityScanRequestSerializer(serializers.Serializer):
    """漏洞扫描请求参数。"""

    source_id = serializers.UUIDField()
    idempotency_key = serializers.RegexField(regex=r"^[A-Za-z0-9][A-Za-z0-9_.:-]{7,95}$")

    def validate(self, attrs):
        """校验漏洞扫描请求并拒绝未知字段。

        Args:
            attrs: 字段级校验后的字段字典。

        Returns:
            校验通过的字段字典。

        Raises:
            serializers.ValidationError: 包含未知字段。
        """
        if set(self.initial_data) - {"source_id", "idempotency_key"}:
            raise serializers.ValidationError("漏洞扫描请求包含未知字段")
        return attrs


class VulnerabilityFindingQuerySerializer(serializers.Serializer):
    """漏洞检测结果查询参数。"""

    source_id = serializers.UUIDField(required=False)
    match_status = serializers.ChoiceField(choices=("confirmed", "possible"), required=False)
    severity = serializers.ChoiceField(choices=("critical", "high", "medium", "low", "unknown"), required=False)

    def validate(self, attrs):
        """校验漏洞查询参数并拒绝未知字段。

        Args:
            attrs: 字段级校验后的字段字典。

        Returns:
            校验通过的字段字典。

        Raises:
            serializers.ValidationError: 包含未知字段。
        """
        if set(self.initial_data) - {"source_id", "match_status", "severity"}:
            raise serializers.ValidationError("漏洞查询包含未知字段")
        return attrs


class NodeSystemLogQuerySerializer(serializers.Serializer):
    """节点系统日志查询参数。"""

    source = serializers.ChoiceField(choices=("system", "kernel", "agent", "service"))
    since_minutes = serializers.IntegerField(min_value=1, max_value=1440, default=60)
    limit = serializers.IntegerField(min_value=1, max_value=1000, default=200)
    service_id = serializers.RegexField(regex=r"^[A-Za-z0-9_.@-]{1,128}$", required=False, allow_blank=True, default="")
    contains = serializers.CharField(required=False, allow_blank=True, max_length=128, default="")
    severity = serializers.ChoiceField(choices=("", "debug", "info", "warning", "error", "critical"), required=False, default="")
    idempotency_key = serializers.RegexField(regex=r"^[A-Za-z0-9][A-Za-z0-9_.:-]{7,95}$")
    def validate(self, attrs):
        """校验日志查询参数：拒绝未知字段并核对服务日志与服务标识的对应关系。

        Args:
            attrs: 字段级校验后的字段字典。

        Returns:
            校验通过的字段字典。

        Raises:
            serializers.ValidationError: 包含未知字段，或服务日志缺少服务标识、
                非服务日志携带服务标识。
        """
        if set(self.initial_data) - {"source", "since_minutes", "limit", "service_id", "contains", "severity", "idempotency_key"}:
            raise serializers.ValidationError("日志查询包含未知字段")
        if attrs["source"] == "service" and not attrs["service_id"]:
            raise serializers.ValidationError("服务日志必须指定服务标识")
        if attrs["source"] != "service" and attrs["service_id"]:
            raise serializers.ValidationError("非服务日志不能指定服务标识")
        return attrs


class NodeSystemLogFollowSerializer(serializers.Serializer):
    """节点系统日志跟随请求参数。"""

    source = serializers.ChoiceField(choices=("system", "kernel", "agent", "service"))
    service_id = serializers.RegexField(regex=r"^[A-Za-z0-9_.@-]{1,128}$", required=False, allow_blank=True, default="")
    contains = serializers.CharField(required=False, allow_blank=True, max_length=128, default="")
    max_seconds = serializers.IntegerField(min_value=30, max_value=600, default=300)
    idempotency_key = serializers.RegexField(regex=r"^[A-Za-z0-9][A-Za-z0-9_.:-]{7,95}$")

    def validate(self, attrs):
        """校验日志跟随请求：拒绝未知字段并核对服务日志与服务标识的对应关系。

        Args:
            attrs: 字段级校验后的字段字典。

        Returns:
            校验通过的字段字典。

        Raises:
            serializers.ValidationError: 包含未知字段，或服务日志缺少服务标识、
                非服务日志携带服务标识。
        """
        if set(self.initial_data) - {"source", "service_id", "contains", "max_seconds", "idempotency_key"}:
            raise serializers.ValidationError("日志跟随请求包含未知字段")
        if attrs["source"] == "service" and not attrs["service_id"]:
            raise serializers.ValidationError("服务日志必须指定服务标识")
        if attrs["source"] != "service" and attrs["service_id"]:
            raise serializers.ValidationError("非服务日志不能指定服务标识")
        return attrs


class NodeSystemOperationDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """节点系统操作响应数据。"""

    operation_id = serializers.UUIDField(required=False)
    node_uuid = serializers.UUIDField(required=False)
    node_name = serializers.CharField(required=False, allow_blank=True)
    operation = serializers.ChoiceField(choices=("reboot", "shutdown"), required=False)
    status = serializers.CharField(required=False, allow_blank=True)
    source = serializers.CharField(required=False, allow_blank=True)
    force = serializers.BooleanField(required=False)
    reason = serializers.CharField(required=False, allow_blank=True)
    affected_task_count = serializers.IntegerField(required=False)
    submitted_at = serializers.DateTimeField(required=False, allow_null=True)
    sent_at = serializers.DateTimeField(required=False, allow_null=True)
    accepted_at = serializers.DateTimeField(required=False, allow_null=True)
    completed_at = serializers.DateTimeField(required=False, allow_null=True)
    error_code = serializers.CharField(required=False, allow_blank=True)
    error_message = serializers.CharField(required=False, allow_blank=True)


class NetworkDiagnosticRunDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """节点网络诊断任务响应数据。"""

    run_id = serializers.UUIDField(required=False)
    node_uuid = serializers.UUIDField(required=False)
    request_id = serializers.UUIDField(required=False)
    kind = serializers.ChoiceField(choices=("dns", "tcp", "tls", "http", "https", "route", "mtu", "ntp", "time"), required=False)
    target = serializers.CharField(required=False, allow_blank=True)
    port = serializers.IntegerField(required=False)
    timeout_seconds = serializers.IntegerField(required=False)
    status = serializers.CharField(required=False, allow_blank=True)
    result = serializers.JSONField(required=False)
    error_code = serializers.CharField(required=False, allow_blank=True)
    error_message = serializers.CharField(required=False, allow_blank=True)
    created_at = serializers.DateTimeField(required=False, allow_null=True)
    sent_at = serializers.DateTimeField(required=False, allow_null=True)
    completed_at = serializers.DateTimeField(required=False, allow_null=True)


class NodeSystemOperationSummaryDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """节点系统操作提交前检查结果汇总数据。"""

    node_uuid = serializers.UUIDField(required=False)
    online = serializers.BooleanField(required=False)
    running_task_count = serializers.IntegerField(required=False)
    plugin_running_task_count = serializers.IntegerField(required=False, allow_null=True)
    system_operation_enabled = serializers.BooleanField(required=False)
    active_operation_id = serializers.UUIDField(required=False, allow_null=True)
    active_operation_status = serializers.CharField(required=False, allow_blank=True)


@extend_schema_field(
    {
        "type": "array",
        "items": {
            "oneOf": [
                {"type": "string"},
                {"type": "integer"},
                {"type": "number"},
                {"type": "boolean"},
                {"nullable": True},
            ]
        },
    }
)
class NodeImportRowField(serializers.Field):
    """节点导入表格行字段：接受数组形式的行数据。"""

    def to_internal_value(self, data):
        """校验导入行必须为数组。

        Args:
            data: 原始行数据。

        Returns:
            数组形式的行数据。

        Raises:
            serializers.ValidationError: 行数据不是数组。
        """
        if not isinstance(data, list):
            raise serializers.ValidationError("节点导入行必须是数组")
        return data

    def to_representation(self, value):
        """原样返回导入行数组。"""
        return value


class NodeImportNodeItemSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """批量导入/快捷批量创建的单个结构化节点条目。"""

    node_name = serializers.CharField(required=True, allow_blank=False, trim_whitespace=False, help_text="节点名称")
    description = serializers.CharField(required=False, allow_blank=True, allow_null=True, default="", help_text="节点描述")
    node_description = serializers.CharField(required=False, allow_blank=True, allow_null=True, default="", help_text="节点描述兼容别名")
    node_tags = serializers.ListField(
        child=serializers.CharField(max_length=64),
        required=False,
        allow_empty=True,
        default=list,
        help_text="节点标签列表",
    )
    node_group = serializers.IntegerField(required=False, allow_null=True, help_text="所属集群 ID")
    node_auth_restrictions = NodeStrictAuthRestrictionSerializer(required=False, help_text="登录安全限制")

    def validate_node_name(self, value):
        """校验节点名称长度在 1~100 字符且不含控制字符。"""
        return validate_node_name_text(value, allow_blank=False)


class NodeImportSaveSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """节点导入保存请求参数（支持结构化 nodes 或兼容二维数组 node_list）。"""

    node_list = serializers.ListField(
        child=NodeImportRowField(),
        required=False,
        allow_empty=False,
        max_length=200,
        help_text="待保存导入节点表格行列表（兼容旧格式）",
    )
    nodes = NodeImportNodeItemSerializer(
        many=True,
        required=False,
        allow_empty=False,
        help_text="待保存的结构化节点条目列表",
    )
    safe_config = serializers.DictField(
        required=False,
        allow_empty=True,
        default=dict,
        help_text="可选节点安全配置覆盖（用于后端统一生成配置包）",
    )
    code = serializers.CharField(required=False, allow_blank=True, help_text="节点批量导入操作 OTP 验证码")

    def validate_safe_config(self, value):
        """校验批量配置包的安全配置覆盖字典。"""
        from src.apps.node_manager.services.node_installer.safe_config import validate_safe_config_overrides

        try:
            return validate_safe_config_overrides(value)
        except ValueError as exc:
            raise serializers.ValidationError(str(exc)) from exc

    def validate(self, attrs):
        """校验至少提供 node_list 或 nodes 之一且批量数量不超过 200。"""
        has_legacy = bool(attrs.get("node_list"))
        has_structured = bool(attrs.get("nodes"))
        if not has_legacy and not has_structured:
            raise serializers.ValidationError("必须提供 nodes 或 node_list")
        if has_structured and len(attrs["nodes"]) > 200:
            raise serializers.ValidationError({"nodes": "单次批量创建最多支持 200 个节点"})
        return attrs


class NodeNameValidateSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """创建向导第一步节点名称批量预检请求参数。"""

    names = serializers.ListField(
        child=serializers.CharField(allow_blank=True, max_length=128, trim_whitespace=False),
        required=True,
        allow_empty=False,
        max_length=200,
        help_text="待校验节点名称列表（最多 200 个）",
    )


class NodeNameValidateDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """节点名称批量预检响应数据。"""

    duplicates = serializers.ListField(child=serializers.CharField(), required=False, help_text="已存在或重复的节点名列表")
    invalid = serializers.DictField(child=serializers.CharField(), required=False, help_text="格式非法的节点名与原因映射")


NodeNameValidateResponseSerializer = response_serializer(
    "NodeNameValidateResponseSerializer",
    NodeNameValidateDataSerializer,
)


class NodeImportConfigTicketSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """节点导入配置票据请求参数。"""

    config_ticket = serializers.CharField(required=True, allow_blank=False, help_text="节点批量导入配置数据一次性票据")


class NodeTagQuerySerializer(serializers.Serializer):
    """节点标签搜索查询参数。"""

    tag = serializers.CharField(required=False, allow_blank=True, help_text="节点标签搜索关键词")


class NodeTagSerializer(serializers.Serializer):
    """节点标签请求参数。"""

    tag = serializers.CharField(required=True, allow_blank=False, help_text="节点标签名称")


class NodeEventsQuerySerializer(serializers.Serializer):
    """节点事件列表查询参数。"""

    page = serializers.IntegerField(required=False, default=1, min_value=1, help_text="节点事件列表页码")
    pageSize = serializers.IntegerField(required=False, default=20, min_value=1, max_value=DEFAULT_MAX_PAGE_SIZE, help_text="每页节点事件数量")
    dateRange = serializers.CharField(required=False, allow_blank=True, default="", help_text="节点事件时间范围")
    level = serializers.CharField(required=False, allow_blank=True, default="[]", help_text="节点事件级别过滤 JSON 数组")
    status = serializers.CharField(required=False, allow_blank=True, default="", help_text="节点事件关闭状态过滤")
    search = serializers.CharField(required=False, allow_blank=True, default="", help_text="节点事件搜索关键词")


class TerminalNodeQuerySerializer(serializers.Serializer):
    """终端节点查询参数。"""

    node_uuid = serializers.CharField(required=True, allow_blank=False, help_text="终端会话节点 UUID")


class TerminalSessionQuerySerializer(serializers.Serializer):
    """终端会话查询参数。"""

    node_uuid = serializers.CharField(required=True, allow_blank=False, help_text="终端会话节点 UUID")
    user_id = serializers.IntegerField(required=True, help_text="终端会话用户 ID")


class TerminalRecordQuerySerializer(serializers.Serializer):
    """终端录制查询参数。"""

    node_uuid = serializers.CharField(required=True, allow_blank=False, help_text="终端录制节点 UUID")
    session_uuid = serializers.CharField(required=True, allow_blank=False, help_text="终端录制会话 UUID")


class AlarmRuleSerializer(serializers.Serializer):
    """通用告警规则。"""

    enable = serializers.BooleanField(required=False, default=False, help_text="通用告警规则是否启用")
    threshold = serializers.FloatField(required=False, allow_null=True, help_text="通用告警规则阈值")


class NetworkAlarmRuleSerializer(serializers.Serializer):
    """网络速率告警规则。"""

    enable = serializers.BooleanField(required=False, default=False, help_text="网络告警规则是否启用")
    send_threshold = serializers.FloatField(required=False, allow_null=True, help_text="网络发送速率告警阈值")
    send_threshold_unit = serializers.ChoiceField(
        required=False,
        allow_null=True,
        choices=NETWORK_RATE_UNIT_CHOICES,
        help_text="网络发送速率告警阈值单位",
    )
    receive_threshold = serializers.FloatField(required=False, allow_null=True, help_text="网络接收速率告警阈值")
    receive_threshold_unit = serializers.ChoiceField(
        required=False,
        allow_null=True,
        choices=NETWORK_RATE_UNIT_CHOICES,
        help_text="网络接收速率告警阈值单位",
    )


class DiskAlarmRuleSerializer(serializers.Serializer):
    """磁盘使用率告警规则。"""

    device = serializers.CharField(required=True, allow_blank=False, help_text="磁盘告警分区设备名")
    threshold = serializers.FloatField(required=False, allow_null=True, help_text="磁盘使用率告警阈值")


class NodeAlarmSettingDataSerializer(serializers.Serializer):
    """节点告警设置数据。"""

    enable = serializers.BooleanField(required=False, help_text="节点告警是否启用")
    delay_seconds = serializers.IntegerField(required=False, min_value=0, help_text="节点告警延迟触发秒数")
    interval = serializers.IntegerField(required=False, min_value=0, help_text="节点告警检测间隔")
    cpu = AlarmRuleSerializer(required=False, help_text="节点 CPU 告警规则")
    memory = AlarmRuleSerializer(required=False, help_text="节点内存告警规则")
    network = NetworkAlarmRuleSerializer(required=False, help_text="节点网络告警规则")
    disk = serializers.ListField(child=DiskAlarmRuleSerializer(), required=False, allow_empty=True, help_text="节点磁盘告警规则列表")


class NodeAlarmSettingSerializer(serializers.Serializer):
    """保存节点告警设置请求参数。"""

    node_uuid = serializers.CharField(required=False, allow_blank=True, help_text="待保存告警设置的节点 UUID")
    setting = NodeAlarmSettingDataSerializer(required=True, help_text="待保存节点告警设置")


class NodeFileUploadSerializer(serializers.Serializer):
    """节点文件上传请求参数。"""

    file_name = serializers.CharField(required=True, allow_blank=False, max_length=255, help_text="节点文件上传文件名")
    hash = serializers.RegexField(regex=SHA256_RE, required=False, allow_blank=False, help_text="节点文件上传 SHA256 哈希")
    file_hash = serializers.RegexField(regex=SHA256_RE, required=False, allow_blank=False, help_text="节点文件上传 SHA256 哈希兼容字段")
    size = serializers.IntegerField(required=False, min_value=0, help_text="节点文件上传大小字节数")
    file_size = serializers.IntegerField(required=False, min_value=0, help_text="节点文件上传大小兼容字段")

    def validate(self, attrs):
        """归一化哈希与大小兼容字段并要求提供哈希。

        Args:
            attrs: 字段级校验后的字段字典。

        Returns:
            完成兼容字段归一化的字段字典。

        Raises:
            serializers.ValidationError: 未提供文件哈希。
        """
        attrs["hash"] = attrs.get("hash") or attrs.get("file_hash")
        attrs["size"] = attrs.get("size", attrs.get("file_size"))
        if not attrs.get("hash"):
            raise serializers.ValidationError("参数不完整")
        return attrs


class RemoteDesktopSessionSerializer(serializers.Serializer):
    """创建远程桌面会话请求参数。"""

    protocol = serializers.ChoiceField(choices=("rdp", "vnc"), required=True, help_text="远程桌面协议")
    host = serializers.CharField(required=False, allow_blank=True, help_text="远程桌面目标主机")
    target_host = serializers.CharField(required=False, allow_blank=True, help_text="远程桌面目标主机兼容字段")
    port = serializers.IntegerField(required=False, min_value=1, max_value=65535, help_text="远程桌面目标端口")
    target_port = serializers.IntegerField(required=False, min_value=1, max_value=65535, help_text="远程桌面目标端口兼容字段")
    ttl = serializers.IntegerField(required=False, min_value=60, help_text="远程桌面会话有效期秒数")
    expires_in = serializers.IntegerField(required=False, min_value=60, help_text="远程桌面会话有效期兼容字段")


class RemoteDesktopVerifySerializer(serializers.Serializer):
    """远程桌面校验请求参数。"""

    token = serializers.CharField(required=False, allow_blank=True, help_text="远程桌面校验令牌")
    role = serializers.CharField(required=False, allow_blank=True, help_text="远程桌面校验角色")
    gateway_secret = serializers.CharField(required=False, allow_blank=True, write_only=True, help_text="远程桌面网关密钥")


class RemoteDesktopConnectSerializer(serializers.Serializer):
    """远程桌面连接请求参数。"""

    token = serializers.CharField(required=False, allow_blank=True, help_text="远程桌面连接令牌")


class DockerActionQuerySerializer(serializers.Serializer):
    """Docker 操作查询参数。"""

    timeout = serializers.IntegerField(required=False, min_value=1, max_value=120, help_text="Docker 操作等待超时时间")
    wait = serializers.CharField(required=False, allow_blank=True, help_text="Docker 操作是否等待结果")

    def to_internal_value(self, data):
        """将查询参数归一化为普通字典。

        Args:
            data: 原始查询参数（QueryDict 或字典）。

        Returns:
            归一化后的字典；同名多值键保留为列表。
        """
        if isinstance(data, QueryDict):
            return {
                key: values[-1] if len(values) == 1 else values
                for key, values in data.lists()
            }
        return dict(data)


class DockerActionSerializer(serializers.Serializer):
    """Docker 操作请求体。"""

    def to_internal_value(self, data):
        """将请求体归一化为字典；空体视为空字典。

        Args:
            data: 原始请求体。

        Returns:
            归一化后的字典；None 或空字符串返回空字典。

        Raises:
            serializers.ValidationError: 请求体不是对象。
        """
        if data in (None, ""):
            return {}
        if not isinstance(data, dict):
            raise serializers.ValidationError("请求数据必须是对象")
        return dict(data)


class NodeBaseDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """节点基础运行数据。"""

    platform = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="节点操作系统平台")
    hostname = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="节点主机名")
    online = serializers.BooleanField(required=False, allow_null=True, help_text="节点是否在线")
    cpu_usage = serializers.CharField(required=False, allow_blank=True, help_text="节点 CPU 使用率")
    memory_used = serializers.CharField(required=False, allow_blank=True, help_text="节点内存使用率")
    memory_total = serializers.IntegerField(required=False, allow_null=True, help_text="节点内存总量（字节）")
    core_count = serializers.IntegerField(required=False, allow_null=True, help_text="节点 CPU 核心数")
    storage_used = serializers.CharField(required=False, allow_blank=True, help_text="节点存储使用率")
    gpu_count = serializers.IntegerField(required=False, help_text="节点已上报加速器数量")
    gpu_usage = serializers.CharField(required=False, allow_blank=True, help_text="节点平均加速器使用率")
    network_received = serializers.IntegerField(required=False, help_text="节点累计网络接收字节")
    network_sent = serializers.IntegerField(required=False, help_text="节点累计网络发送字节")
    last_telemetry_at = serializers.CharField(required=False, allow_blank=True, help_text="节点最近遥测时间")


class NodeListItemSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """节点列表项。"""

    uuid = serializers.CharField(required=False, allow_blank=True, help_text="节点 UUID")
    node_uuid = serializers.CharField(required=False, allow_blank=True, help_text="节点 UUID 兼容字段")
    name = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="节点名称")
    node_name = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="节点名称兼容字段")
    description = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="节点描述")
    node_desc = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="节点描述兼容字段")
    node_description = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="节点描述兼容字段")
    group = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="节点所属集群名称")
    node_group = serializers.DictField(required=False, allow_null=True, help_text="节点所属集群对象兼容字段")
    tags = serializers.ListField(
        child=serializers.CharField(help_text="节点标签名称"),
        required=False,
        help_text="节点标签列表",
    )
    node_tags = serializers.ListField(
        child=serializers.CharField(help_text="节点标签名称"),
        required=False,
        help_text="节点标签列表兼容字段",
    )
    enable_auth_restrictions = serializers.BooleanField(required=False, help_text="节点是否启用认证限制")
    creator = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="节点创建者")
    warning_count = serializers.IntegerField(required=False, help_text="节点未恢复告警数量")
    baseData = NodeBaseDataSerializer(required=False, help_text="节点基础运行信息")


class NodeListDataSerializer(PaginationDataSerializer):
    """节点分页列表数据。"""

    list = NodeListItemSerializer(many=True, help_text="节点列表内容")
    summary = serializers.DictField(required=False, help_text="筛选范围内的节点状态汇总")


class NodeBaseListItemSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """节点基础列表项。"""

    uuid = serializers.CharField(required=False, allow_blank=True, help_text="节点基础列表 UUID")
    name = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="节点基础列表名称")
    group = serializers.BooleanField(required=False, help_text="节点是否已有所属集群")


class NodeBaseListDataSerializer(PaginationDataSerializer):
    """节点基础列表数据。"""

    list = NodeBaseListItemSerializer(many=True, help_text="节点基础列表内容")


class NodeCreateDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """创建节点结果数据。"""

    node_uuid = serializers.CharField(required=False, allow_blank=True, help_text="已创建节点 UUID")
    node_name = serializers.CharField(required=False, allow_blank=True, help_text="已创建节点名称")
    token = serializers.CharField(required=False, allow_blank=True, help_text="新节点注册令牌")
    server_host = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="节点连接服务器地址")
    deploy_ticket = serializers.CharField(required=False, allow_blank=True, help_text="新建节点短期手动部署引导票据")
    available_targets = serializers.ListField(child=serializers.DictField(), required=False, help_text="当前面板可用的客户端平台列表")


class NodeResetTokenDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """节点注册令牌重置结果数据。"""

    token = serializers.CharField(required=False, allow_blank=True, help_text="重置后的节点注册令牌")


class NodeGroupDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """节点所属集群数据。"""

    group_id = serializers.IntegerField(required=False, help_text="节点所属集群 ID")
    group_name = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="节点所属集群名称")


class NodeDetailDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """节点详情数据。"""

    uuid = serializers.CharField(required=False, allow_blank=True, help_text="节点详情 UUID 兼容字段")
    node_uuid = serializers.CharField(required=False, allow_blank=True, help_text="节点详情 UUID")
    name = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="节点详情名称兼容字段")
    node_name = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="节点详情名称")
    description = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="节点详情描述兼容字段")
    node_desc = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="节点详情描述")
    node_description = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="节点详情描述兼容字段")
    group = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="节点详情所属集群名称兼容字段")
    node_group = NodeGroupDataSerializer(required=False, allow_null=True, help_text="节点详情所属集群")
    tags = serializers.ListField(
        child=serializers.CharField(help_text="节点详情标签名称"),
        required=False,
        help_text="节点详情标签列表兼容字段",
    )
    node_tags = serializers.ListField(
        child=serializers.CharField(help_text="节点详情标签名称"),
        required=False,
        help_text="节点详情标签列表",
    )
    auth_restrictions = NodeAuthRestrictionSerializer(required=False, help_text="节点详情认证限制配置")
    node_tls_client_cert_sha256 = serializers.CharField(
        required=False,
        allow_blank=True,
        help_text="节点 mTLS 客户端证书 SHA-256 指纹",
    )


class NodeImportTableResultsSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """节点导入表格解析结果数据。"""

    col_names = serializers.ListField(
        child=serializers.CharField(help_text="节点导入表格列名"),
        required=False,
        help_text="节点导入表格列名列表",
    )
    datas = serializers.ListField(child=NodeImportRowField(), required=False, help_text="节点导入表格数据行")
    errors = serializers.ListField(
        child=serializers.ListField(
            child=serializers.BooleanField(help_text="节点导入单元格是否错误"),
            help_text="节点导入表格单行错误标记",
        ),
        required=False,
        help_text="节点导入表格单元格错误标记",
    )
    error_msgs = serializers.ListField(
        child=serializers.ListField(
            child=serializers.CharField(allow_blank=True, help_text="节点导入单元格错误信息"),
            help_text="节点导入表格单行错误信息",
        ),
        required=False,
        help_text="节点导入表格单元格错误信息",
    )
    rows = serializers.ListField(
        child=serializers.DictField(),
        required=False,
        help_text="结构化节点导入预览行列表（含解析后的集群 ID 与登录限制）",
    )


class NodeImportMergeDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """节点导入文件合并解析结果数据。"""

    error = serializers.BooleanField(required=False, help_text="节点导入解析结果是否存在错误")
    results = NodeImportTableResultsSerializer(required=False, help_text="节点导入解析结果")


class NodeImportNodeDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """导入成功节点数据。"""

    node_uuid = serializers.UUIDField(help_text="导入成功节点 UUID")
    node_name = serializers.CharField(required=False, allow_blank=True, help_text="导入成功节点名称")
    node_token = serializers.CharField(required=False, allow_blank=True, help_text="导入成功节点注册令牌")
    config_toml = serializers.CharField(required=False, allow_blank=True, help_text="后端权威渲染的完整 config.toml 文本")


class NodeImportSaveDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """节点导入保存结果数据。"""

    server_host = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="导入节点连接服务器地址")
    panel_ca_pem = serializers.CharField(required=False, allow_blank=True, help_text="面板私有 CA 证书 PEM（如配置）")
    node_data_list = NodeImportNodeDataSerializer(many=True, required=False, help_text="导入成功节点信息列表")
    config_ticket = serializers.CharField(required=False, allow_blank=True, help_text="导入配置包数据一次性票据")
    config_ticket_expires = serializers.IntegerField(required=False, help_text="导入配置包数据票据过期秒数")
    node_count = serializers.IntegerField(required=False, help_text="导入成功节点数量")
    failed_count = serializers.IntegerField(required=False, help_text="导入失败节点数量")
    failed_items = serializers.ListField(child=serializers.DictField(), required=False, help_text="导入失败节点与原因明细")


class NodeTagDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """节点标签列表数据。"""

    tags = serializers.ListField(
        child=serializers.CharField(help_text="节点标签名称"),
        required=False,
        help_text="节点标签名称列表",
    )


class NodeEventListItemSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """节点事件列表项。"""

    event_id = serializers.IntegerField(required=False, help_text="节点事件 ID")
    type = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="节点事件类型")
    desc = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="节点事件描述")
    level = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="节点事件级别")
    update_time = serializers.DateTimeField(required=False, allow_null=True, help_text="节点事件更新时间")
    closed = serializers.BooleanField(required=False, help_text="节点事件是否已关闭")


class NodeEventsDataSerializer(PaginationDataSerializer):
    """节点事件分页列表数据。"""

    list = NodeEventListItemSerializer(many=True, help_text="节点事件列表内容")


class NodeEventPhaseSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """节点事件阶段。"""

    title = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="节点事件阶段标题")
    desc = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="节点事件阶段描述")
    timestamp = serializers.DateTimeField(required=False, allow_null=True, help_text="节点事件阶段时间")


class NodeEventDetailDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """节点事件详情数据。"""

    start_time = serializers.DateTimeField(required=False, allow_null=True, help_text="节点事件开始时间")
    update_time = serializers.DateTimeField(required=False, allow_null=True, help_text="节点事件更新时间")
    end_time = serializers.DateTimeField(required=False, allow_null=True, help_text="节点事件结束时间")
    phase = NodeEventPhaseSerializer(many=True, required=False, help_text="节点事件阶段列表")


@extend_schema_field(
    {
        "oneOf": [
            {"type": "string"},
            {
                "type": "object",
                "properties": {
                    "node_uuid": {"type": "string"},
                    "user_id": {"type": "integer", "nullable": True},
                    "session_uuid": {"type": "string"},
                },
                "additionalProperties": False,
            },
        ]
    }
)
class TerminalTreeIdField(serializers.Field):
    """终端树节点 ID 字段：接受字符串或对象两种形态。"""

    def to_representation(self, value):
        """原样返回终端树节点 ID。"""
        return value

    def to_internal_value(self, data):
        """校验终端树 ID 必须为字符串或对象。

        Args:
            data: 原始终端树 ID。

        Returns:
            字符串或对象形式的终端树 ID。

        Raises:
            serializers.ValidationError: 终端树 ID 格式错误。
        """
        if isinstance(data, (str, dict)):
            return data
        raise serializers.ValidationError("终端树ID格式错误")


class TerminalTreeIdSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """终端树节点 ID 数据。"""

    node_uuid = serializers.CharField(required=False, allow_blank=True, help_text="终端树节点关联节点 UUID")
    user_id = serializers.IntegerField(required=False, allow_null=True, help_text="终端树节点关联用户 ID")
    session_uuid = serializers.CharField(required=False, allow_blank=True, help_text="终端树节点关联会话 UUID")


class TerminalNodeTreeChildSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """终端树子节点。"""

    name = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="终端树子节点名称")
    id = TerminalTreeIdField(required=False, help_text="终端树子节点 ID")
    node_type = serializers.CharField(required=False, allow_blank=True, help_text="终端树子节点类型")
    node_uuid = serializers.CharField(required=False, allow_blank=True, help_text="终端树子节点关联节点 UUID")
    status = serializers.ChoiceField(choices=("active", "closed", "unknown"), required=False)
    opened_at = serializers.DateTimeField(required=False, allow_null=True)
    ended_at = serializers.DateTimeField(required=False, allow_null=True)


class TerminalNodeTreeItemSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """终端树节点。"""

    name = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="终端树节点名称")
    id = TerminalTreeIdField(required=False, help_text="终端树节点 ID")
    node_type = serializers.CharField(required=False, allow_blank=True, help_text="终端树节点类型")
    children = TerminalNodeTreeChildSerializer(many=True, required=False, help_text="终端树子节点列表")
    node_uuid = serializers.CharField(required=False, allow_blank=True, help_text="终端树节点关联节点 UUID")
    status = serializers.ChoiceField(choices=("active", "closed", "unknown"), required=False)
    opened_at = serializers.DateTimeField(required=False, allow_null=True)
    ended_at = serializers.DateTimeField(required=False, allow_null=True)


class DiskPartitionDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """节点磁盘分区数据。"""

    disk_partition = serializers.ListField(
        child=serializers.CharField(help_text="节点磁盘分区设备名称"),
        required=False,
        help_text="节点磁盘分区设备列表",
    )


class AlarmRuleDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """节点通用告警规则数据。"""

    enable = serializers.BooleanField(required=False, help_text="节点通用告警规则是否启用")
    threshold = serializers.FloatField(required=False, allow_null=True, help_text="节点通用告警规则阈值")
    updated_at = serializers.DateTimeField(required=False, allow_null=True, help_text="节点通用告警规则更新时间")


class NetworkAlarmRuleDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """节点网络告警规则数据。"""

    enable = serializers.BooleanField(required=False, help_text="节点网络告警规则是否启用")
    send_threshold = serializers.FloatField(required=False, allow_null=True, help_text="节点网络发送阈值")
    send_threshold_unit = serializers.CharField(required=False, allow_blank=True, help_text="节点网络发送阈值单位")
    receive_threshold = serializers.FloatField(required=False, allow_null=True, help_text="节点网络接收阈值")
    receive_threshold_unit = serializers.CharField(required=False, allow_blank=True, help_text="节点网络接收阈值单位")
    updated_at = serializers.DateTimeField(required=False, allow_null=True, help_text="节点网络告警规则更新时间")


class DiskAlarmRuleDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """节点磁盘告警规则数据。"""

    device = serializers.CharField(required=False, allow_blank=True, help_text="节点磁盘告警设备名")
    threshold = serializers.FloatField(required=False, allow_null=True, help_text="节点磁盘使用率告警阈值")


class NodeAlarmDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """节点告警统计数据。"""

    enable = serializers.BooleanField(required=False, help_text="节点告警设置是否启用")
    delay_seconds = serializers.IntegerField(required=False, allow_null=True, help_text="节点告警延迟触发秒数")
    interval = serializers.IntegerField(required=False, allow_null=True, help_text="节点告警检测间隔")
    cpu = AlarmRuleDataSerializer(required=False, help_text="节点 CPU 告警设置")
    memory = AlarmRuleDataSerializer(required=False, help_text="节点内存告警设置")
    network = NetworkAlarmRuleDataSerializer(required=False, help_text="节点网络告警设置")
    disk = DiskAlarmRuleDataSerializer(many=True, required=False, help_text="节点磁盘告警设置列表")


class RemoteDesktopSessionDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """远程桌面会话数据。"""

    session_id = serializers.CharField(required=False, allow_blank=True, help_text="远程桌面会话 ID")
    protocol = serializers.CharField(required=False, allow_blank=True, help_text="远程桌面会话协议")
    node_uuid = serializers.CharField(required=False, allow_blank=True, help_text="远程桌面节点 UUID")
    node_name = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="远程桌面节点名称")
    user_id = serializers.IntegerField(required=False, allow_null=True, help_text="远程桌面发起用户 ID")
    username = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="远程桌面发起用户名")
    target_host = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="远程桌面目标主机")
    target_port = serializers.IntegerField(required=False, allow_null=True, help_text="远程桌面目标端口")
    gateway_url = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="远程桌面网关地址")
    relay_url = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="远程桌面中继地址")
    client_gateway_url = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="客户端访问网关地址")
    client_connect_url = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="客户端连接地址")
    node_relay_url = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="节点访问中继地址")
    verify_url = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="远程桌面校验地址")
    created_at = serializers.IntegerField(required=False, help_text="远程桌面会话创建时间戳")
    expires_at = serializers.IntegerField(required=False, help_text="远程桌面会话过期时间戳")
    role = serializers.CharField(required=False, allow_blank=True, help_text="远程桌面连接角色")
    token = serializers.CharField(required=False, allow_blank=True, help_text="远程桌面会话令牌")
    token_type = serializers.CharField(required=False, allow_blank=True, help_text="远程桌面令牌类型")
    expires_in = serializers.IntegerField(required=False, help_text="远程桌面令牌剩余有效秒数")
    connect_url = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="远程桌面最终连接地址")


class RemoteDesktopConnectDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """远程桌面连接数据。"""

    gateway_url = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="远程桌面连接网关地址")
    session_id = serializers.CharField(required=False, allow_blank=True, help_text="远程桌面连接会话 ID")

    def __init__(self, *args, **kwargs):
        """构造序列化器并动态追加连接结果字段（ticket、url、token）。"""
        super().__init__(*args, **kwargs)
        self.fields["ticket"] = serializers.CharField(required=False, allow_blank=True, help_text="连接票据")
        self.fields["url"] = serializers.CharField(required=False, allow_blank=True, help_text="连接地址")
        self.fields["token"] = serializers.CharField(required=False, allow_blank=True, help_text="令牌")


class DockerActionDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """Docker 操作执行结果数据。"""

    request_id = serializers.CharField(required=False, allow_blank=True, help_text="Docker 操作请求 ID")
    resource = serializers.CharField(required=False, allow_blank=True, help_text="Docker 操作资源类型")
    operation = serializers.CharField(required=False, allow_blank=True, help_text="Docker 操作名称")
    ok = serializers.BooleanField(required=False, help_text="Docker 操作是否成功")
    msg = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="Docker 操作返回消息")
    result = JSONPrimitiveField(required=False, help_text="Docker 操作简单结果")
    data = structured_map_field(JSON_PRIMITIVE_SCHEMA, example_key="resultKey", required=False, help_text="Docker 操作扩展结果数据")


class NodeFilePresignDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """节点文件上传预签名授权数据。"""

    file_name = serializers.CharField(required=False, allow_blank=True, help_text="节点文件上传授权文件名")
    hash = serializers.CharField(required=False, allow_blank=True, help_text="节点文件上传授权哈希")
    object_name = serializers.CharField(required=False, allow_blank=True, help_text="节点文件 S3存储 对象名")
    upload_url = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="节点文件预签名上传地址")
    exists = serializers.BooleanField(required=False, help_text="节点文件是否已存在")
    expires = serializers.IntegerField(required=False, help_text="节点文件上传授权过期秒数")


class NodeFileCompleteDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """节点文件上传完成数据。"""

    file_name = serializers.CharField(required=False, allow_blank=True, help_text="节点文件上传完成文件名")
    hash = serializers.CharField(required=False, allow_blank=True, help_text="节点文件上传完成哈希")
    size = serializers.IntegerField(required=False, help_text="节点文件上传完成大小字节数")
    download_url = serializers.CharField(required=False, allow_blank=True, help_text="节点文件下载地址")
    expires = serializers.IntegerField(required=False, help_text="节点文件下载地址过期秒数")


class NodeFileDownloadDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """节点文件下载授权数据。"""

    url = serializers.CharField(required=False, allow_blank=True, help_text="节点文件预签名下载地址")
    expires = serializers.IntegerField(required=False, help_text="节点文件下载授权过期秒数")
    file_name = serializers.CharField(required=False, allow_blank=True, help_text="节点文件下载文件名")


NodeListResponseSerializer = response_serializer(
    "NodeListResponseSerializer",
    NodeListDataSerializer,
    data_help_text="节点分页列表数据",
    module=__name__,
)
NodeBaseListResponseSerializer = response_serializer(
    "NodeBaseListResponseSerializer",
    NodeBaseListDataSerializer,
    data_help_text="节点基础信息列表数据",
    module=__name__,
)
NodeCreateResponseSerializer = response_serializer(
    "NodeCreateResponseSerializer",
    NodeCreateDataSerializer,
    data_help_text="新建节点后的接入配置数据",
    module=__name__,
)
NodeDetailResponseSerializer = response_serializer(
    "NodeDetailResponseSerializer",
    NodeDetailDataSerializer,
    data_help_text="节点详情与运行状态数据",
    module=__name__,
)
NodeResetTokenResponseSerializer = response_serializer(
    "NodeResetTokenResponseSerializer",
    NodeResetTokenDataSerializer,
    data_help_text="节点接入令牌重置结果数据",
    module=__name__,
)
NodeImportMergeResponseSerializer = response_serializer(
    "NodeImportMergeResponseSerializer",
    NodeImportMergeDataSerializer,
    data_help_text="节点导入文件合并解析结果数据",
    module=__name__,
)
NodeSystemOperationResponseSerializer = response_serializer(
    "NodeSystemOperationResponseSerializer",
    NodeSystemOperationDataSerializer,
    data_help_text="节点系统操作状态",
    module=__name__,
)
NetworkDiagnosticRunResponseSerializer = response_serializer(
    "NetworkDiagnosticRunResponseSerializer",
    NetworkDiagnosticRunDataSerializer,
    data_help_text="节点网络诊断任务状态",
    module=__name__,
)
NodeSystemOperationSummaryResponseSerializer = response_serializer(
    "NodeSystemOperationSummaryResponseSerializer",
    NodeSystemOperationSummaryDataSerializer,
    data_help_text="节点系统操作提交前检查结果",
    module=__name__,
)
NodeImportSaveResponseSerializer = response_serializer(
    "NodeImportSaveResponseSerializer",
    NodeImportSaveDataSerializer,
    data_help_text="节点导入保存结果数据",
    module=__name__,
)
NodeTagResponseSerializer = response_serializer(
    "NodeTagResponseSerializer",
    NodeTagDataSerializer,
    data_help_text="节点标签列表数据",
    module=__name__,
)
NodeEventDetailResponseSerializer = response_serializer(
    "NodeEventDetailResponseSerializer",
    NodeEventDetailDataSerializer,
    data_help_text="节点事件详情数据",
    module=__name__,
)
TerminalTreeResponseSerializer = response_serializer(
    "TerminalTreeResponseSerializer",
    TerminalNodeTreeItemSerializer,
    list_data=True,
    data_help_text="终端节点树列表数据",
    module=__name__,
)
DiskPartitionResponseSerializer = response_serializer(
    "DiskPartitionResponseSerializer",
    DiskPartitionDataSerializer,
    data_help_text="节点磁盘分区列表数据",
    module=__name__,
)
NodeAlarmResponseSerializer = response_serializer(
    "NodeAlarmResponseSerializer",
    NodeAlarmDataSerializer,
    data_help_text="节点告警统计数据",
    module=__name__,
)
NodeEventsResponseSerializer = response_serializer(
    "NodeEventsResponseSerializer",
    NodeEventsDataSerializer,
    data_help_text="节点事件分页列表数据",
    module=__name__,
)
RemoteDesktopSessionResponseSerializer = response_serializer(
    "RemoteDesktopSessionResponseSerializer",
    RemoteDesktopSessionDataSerializer,
    data_help_text="远程桌面会话创建结果数据",
    module=__name__,
)
RemoteDesktopConnectResponseSerializer = response_serializer(
    "RemoteDesktopConnectResponseSerializer",
    RemoteDesktopConnectDataSerializer,
    data_help_text="远程桌面连接地址与会话数据",
    module=__name__,
)
DockerActionResponseSerializer = response_serializer(
    "DockerActionResponseSerializer",
    DockerActionDataSerializer,
    data_help_text="节点 Docker 操作执行结果数据",
    module=__name__,
)
NodeFilePresignResponseSerializer = response_serializer(
    "NodeFilePresignResponseSerializer",
    NodeFilePresignDataSerializer,
    data_help_text="节点文件上传预签名授权数据",
    module=__name__,
)
NodeFileCompleteResponseSerializer = response_serializer(
    "NodeFileCompleteResponseSerializer",
    NodeFileCompleteDataSerializer,
    data_help_text="节点文件上传完成后的文件信息",
    module=__name__,
)
NodeFileDownloadResponseSerializer = response_serializer(
    "NodeFileDownloadResponseSerializer",
    NodeFileDownloadDataSerializer,
    data_help_text="节点文件下载预签名授权数据",
    module=__name__,
)
NodeMessageResponseSerializer = response_serializer(
    "NodeMessageResponseSerializer",
    data_field=serializers.CharField(required=False, allow_blank=True, help_text="节点操作返回信息"),
    module=__name__,
)


#: 受管系统用户名白名单：小写开头，最长 32。节点侧会再校验一次。
_SYSTEM_USERNAME_REGEX = r"^[a-z_][a-z0-9_-]{0,31}$"
#: 标签枚举：temp:* / service / custom:<name>。节点侧会再校验一次。
_SYSTEM_USER_TAG_REGEX = r"^(?:temp:(?:platform|job)|service|custom:[a-z_][a-z0-9_-]{0,31})$"


class NodeSystemUserQuerySerializer(serializers.Serializer):
    """查询节点系统用户；source/tags/statuses 为闭集筛选。"""

    source = serializers.ChoiceField(choices=("all", "managed", "system"), required=False, default="all")
    tags = serializers.ListField(
        child=serializers.RegexField(regex=_SYSTEM_USER_TAG_REGEX),
        required=False, default=list, max_length=16,
    )
    statuses = serializers.ListField(
        child=serializers.ChoiceField(choices=("ensuring", "active", "idle", "orphan", "failed", "deleting")),
        required=False, default=list, max_length=8,
    )
    include_usage = serializers.BooleanField(required=False, default=False)
    page = serializers.IntegerField(required=False, default=1, min_value=1, max_value=100000)
    pageSize = serializers.IntegerField(required=False, default=100, min_value=1, max_value=500)
    idempotency_key = serializers.RegexField(regex=r"^[A-Za-z0-9][A-Za-z0-9_.:-]{7,95}$")

    def validate(self, attrs):
        """校验系统用户查询参数并拒绝未知字段。

        Args:
            attrs: 字段级校验后的字段字典。

        Returns:
            校验通过的字段字典。

        Raises:
            serializers.ValidationError: 包含未知字段。
        """
        unknown = set(self.initial_data) - {
            "source", "tags", "statuses", "include_usage", "page", "pageSize",
            "idempotency_key",
        }
        if unknown:
            raise serializers.ValidationError(f"系统用户查询包含未知字段: {sorted(unknown)}")
        return attrs


class NodeSystemUserCreateSerializer(serializers.Serializer):
    """创建受管用户；节点侧会再校验 shell/组白名单与保留前缀。"""

    node_uuid = serializers.UUIDField()
    username = serializers.RegexField(regex=_SYSTEM_USERNAME_REGEX)
    shell = serializers.ChoiceField(
        choices=("/usr/sbin/nologin", "/bin/bash", "/bin/sh", "/bin/zsh"),
        required=False, default="/usr/sbin/nologin",
    )
    extra_groups = serializers.ListField(
        child=serializers.RegexField(regex=_SYSTEM_USERNAME_REGEX),
        required=False, default=list, max_length=16,
    )
    tags = serializers.ListField(
        child=serializers.RegexField(regex=_SYSTEM_USER_TAG_REGEX),
        required=False, default=list, max_length=16,
    )
    create_home = serializers.BooleanField(required=False, default=True)
    note = serializers.CharField(max_length=256, required=False, allow_blank=True, default="")
    idempotency_key = serializers.RegexField(regex=r"^[A-Za-z0-9][A-Za-z0-9_.:-]{7,95}$")

    def validate(self, attrs):
        """校验用户创建请求并拒绝未知字段。

        Args:
            attrs: 字段级校验后的字段字典。

        Returns:
            校验通过的字段字典。

        Raises:
            serializers.ValidationError: 包含未知字段。
        """
        unknown = set(self.initial_data) - {
            "node_uuid", "username", "shell", "extra_groups", "tags",
            "create_home", "note", "idempotency_key",
        }
        if unknown:
            raise serializers.ValidationError(f"用户创建请求包含未知字段: {sorted(unknown)}")
        return attrs


class NodeSystemUserUpdateSerializer(serializers.Serializer):
    """修改受管用户；至少给出一个可改字段。"""

    node_uuid = serializers.UUIDField()
    username = serializers.RegexField(regex=_SYSTEM_USERNAME_REGEX)
    shell = serializers.ChoiceField(
        choices=("/usr/sbin/nologin", "/bin/bash", "/bin/sh", "/bin/zsh"),
        required=False,
    )
    extra_groups = serializers.ListField(
        child=serializers.RegexField(regex=_SYSTEM_USERNAME_REGEX),
        required=False, max_length=16,
    )
    locked = serializers.BooleanField(required=False)
    note = serializers.CharField(max_length=256, required=False, allow_blank=True)
    idempotency_key = serializers.RegexField(regex=r"^[A-Za-z0-9][A-Za-z0-9_.:-]{7,95}$")

    def validate(self, attrs):
        """校验用户修改请求：拒绝未知字段并要求至少提供一个可改字段。

        Args:
            attrs: 字段级校验后的字段字典。

        Returns:
            校验通过的字段字典。

        Raises:
            serializers.ValidationError: 包含未知字段，或未提供 shell、extra_groups、
                locked、note 中任何一个。
        """
        allowed = {"node_uuid", "username", "shell", "extra_groups", "locked", "note", "idempotency_key"}
        unknown = set(self.initial_data) - allowed
        if unknown:
            raise serializers.ValidationError(f"用户修改请求包含未知字段: {sorted(unknown)}")
        if not any(key in attrs for key in ("shell", "extra_groups", "locked", "note")):
            raise serializers.ValidationError("至少需要提供 shell、extra_groups、locked 或 note 之一")
        return attrs


class NodeSystemUserDeleteSerializer(serializers.Serializer):
    """删除受管用户。"""

    node_uuid = serializers.UUIDField()
    username = serializers.RegexField(regex=_SYSTEM_USERNAME_REGEX)
    remove_home = serializers.BooleanField(required=False, default=False)
    idempotency_key = serializers.RegexField(regex=r"^[A-Za-z0-9][A-Za-z0-9_.:-]{7,95}$")

    def validate(self, attrs):
        """校验用户删除请求并拒绝未知字段。

        Args:
            attrs: 字段级校验后的字段字典。

        Returns:
            校验通过的字段字典。

        Raises:
            serializers.ValidationError: 包含未知字段。
        """
        unknown = set(self.initial_data) - {"node_uuid", "username", "remove_home", "idempotency_key"}
        if unknown:
            raise serializers.ValidationError(f"用户删除请求包含未知字段: {sorted(unknown)}")
        return attrs


class NodeSystemUserCleanupSerializer(serializers.Serializer):
    """批量清理受管用户。"""

    node_uuid = serializers.UUIDField()
    usernames = serializers.ListField(
        child=serializers.RegexField(regex=_SYSTEM_USERNAME_REGEX),
        min_length=1,
        max_length=64,
    )
    force = serializers.BooleanField(required=False, default=False)
    idempotency_key = serializers.RegexField(regex=r"^[A-Za-z0-9][A-Za-z0-9_.:-]{7,95}$")

    def validate(self, attrs):
        """校验用户清理请求：拒绝未知字段并对用户名列表去重。

        Args:
            attrs: 字段级校验后的字段字典。

        Returns:
            校验通过且 usernames 已去重的字段字典。

        Raises:
            serializers.ValidationError: 包含未知字段。
        """
        unknown = set(self.initial_data) - {"node_uuid", "usernames", "force", "idempotency_key"}
        if unknown:
            raise serializers.ValidationError(f"用户清理请求包含未知字段: {sorted(unknown)}")
        attrs["usernames"] = list(dict.fromkeys(attrs["usernames"]))
        return attrs


class NodeBootstrapTokenCreateSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """签发节点 mTLS Bootstrap Token 请求序列化器。"""

    ttl_seconds = serializers.IntegerField(
        required=False,
        default=900,
        min_value=60,
        max_value=86400,
        help_text="引导令牌有效期（秒，默认 900）",
    )


class NodeWsTicketCreateSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """签发浏览器短期 WebSocket 票据请求序列化器（纯本地 PTY，不再接受 SSH/跳板字段）。"""

    kind = serializers.ChoiceField(choices=("terminal", "live"), required=True, help_text="票据类型")
    cols = serializers.IntegerField(required=False, default=80, min_value=1, max_value=1000, help_text="终端列数")
    rows = serializers.IntegerField(required=False, default=24, min_value=1, max_value=500, help_text="终端行数")
    os_user = serializers.RegexField(
        regex=r"^[a-zA-Z0-9._-]{1,64}$",
        required=False,
        allow_blank=True,
        default="",
        max_length=64,
        help_text="可选目标系统用户（节点配置 terminal_default_user 时将被强制覆盖）",
    )
    shell = serializers.RegexField(
        regex=r"^/[a-zA-Z0-9/_.-]{1,127}$",
        required=False,
        allow_blank=True,
        default="",
        max_length=128,
        help_text="可选本机 Shell 绝对路径",
    )


class NodeFileActionSerializer(serializers.Serializer):
    """节点文件管理同步操作请求序列化器（详细字段白名单由 API 按 action 校验）。"""

    def to_internal_value(self, data):
        """将请求体归一化为字典；空体视为空字典。

        Args:
            data: 原始请求体。

        Returns:
            归一化后的字典；None 或空字符串返回空字典。

        Raises:
            serializers.ValidationError: 请求体不是对象。
        """
        if data in (None, ""):
            return {}
        if not isinstance(data, dict):
            raise serializers.ValidationError("请求数据必须是对象")
        return dict(data)


class NodeProcessKillSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """终止节点进程请求序列化器。"""

    pid = serializers.IntegerField(required=True, min_value=1, help_text="目标进程 PID")
    tree_mode = serializers.BooleanField(required=False, help_text="是否连同子进程树一起终止")
    tree = serializers.BooleanField(required=False, help_text="tree_mode 兼容别名")


class NodeProcessListQuerySerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """节点进程列表查询参数序列化器。"""

    fresh = serializers.BooleanField(
        required=False,
        default=False,
        help_text="跳过面板短时缓存，向节点请求最新快照",
    )


class NodePerformanceQuerySerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """节点性能历史查询参数序列化器。"""

    device = serializers.ChoiceField(
        choices=("_all", "cpu", "memory", "disk_io", "network", "loadavg", "accelerator"),
        required=False,
        default="_all",
        help_text="监控维度",
    )
    start_time = serializers.CharField(required=False, allow_blank=False, help_text="起始时间 (ISO8601)")
    end_time = serializers.CharField(required=False, allow_blank=False, help_text="结束时间 (ISO8601)")
