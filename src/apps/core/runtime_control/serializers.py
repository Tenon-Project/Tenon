"""Runtime 管理 API 的请求序列化器：严格拒绝未知字段并校验各写操作载荷。"""

from collections.abc import Mapping

from rest_framework import serializers


class StrictSerializer(serializers.Serializer):
    """严格序列化器基类：请求体中出现未知字段时直接拒绝。"""

    def to_internal_value(self, data):
        """校验输入并拒绝未知字段。

        Args:
            data: 原始请求数据（Mapping 时检查未知键）。

        Returns:
            父类校验后的内部值。

        Raises:
            serializers.ValidationError: 输入为 Mapping 且包含字段之外的未知键时。
        """
        if isinstance(data, Mapping):
            unknown = sorted(set(data.keys()) - set(self.fields.keys()))
            if unknown:
                raise serializers.ValidationError(
                    {key: "未知字段" for key in unknown}
                )
        return super().to_internal_value(data)


class HostIsolationEvidenceSerializer(StrictSerializer):
    """宿主隔离证据：强制释放前需确认网络隔离、存储围栏、电源状态与证书撤销。"""

    network_isolated = serializers.BooleanField()
    storage_fenced = serializers.BooleanField()
    power_state_verified = serializers.BooleanField()
    certificate_revocation_requested = serializers.BooleanField()
    evidence_reference = serializers.CharField(min_length=10, max_length=500)


class HostForceReleaseRequestSerializer(StrictSerializer):
    """强制释放请求：幂等键、原因与隔离证据。"""

    idempotency_key = serializers.RegexField(
        r"^[A-Za-z0-9][A-Za-z0-9._:-]{15,127}$"
    )
    reason = serializers.CharField(min_length=10, max_length=500)
    evidence = HostIsolationEvidenceSerializer()


class HostForceReleaseExecuteSerializer(StrictSerializer):
    """强制释放执行请求：无字段载荷，仅走严格校验。"""

    pass


class RuntimeHostWriteSerializer(StrictSerializer):
    """宿主写操作载荷：创建/更新宿主时的字段校验。"""

    display_name = serializers.CharField(min_length=1, max_length=100)
    host_kind = serializers.ChoiceField(
        choices=("panel_local", "dedicated", "node")
    )
    node_id = serializers.UUIDField(required=False, allow_null=True)
    architecture = serializers.ChoiceField(
        choices=("x86_64", "amd64", "arm64", "aarch64", "loongarch64", "loong64")
    )
    labels = serializers.DictField(
        child=serializers.CharField(min_length=1, max_length=128),
        required=False,
        default=dict,
    )
    storage_modes = serializers.ListField(
        child=serializers.ChoiceField(choices=("node_local", "shared")),
        allow_empty=False,
        max_length=2,
    )
    cpu_capacity_millicores = serializers.IntegerField(min_value=1)
    memory_capacity_bytes = serializers.IntegerField(min_value=1024**3)
    disk_capacity_bytes = serializers.IntegerField(min_value=1024**3)
    max_running = serializers.IntegerField(min_value=1, max_value=10000)
    max_starting = serializers.IntegerField(min_value=1, max_value=1000)

    def validate(self, attrs):
        """跨字段校验：host_kind 与 node_id 绑定关系、storage_modes 去重。

        Args:
            attrs: 已通过单字段校验的属性字典。

        Returns:
            校验通过的属性字典。

        Raises:
            serializers.ValidationError: 受管节点 Host 未绑定节点、非受管节点 Host
                绑定了节点、或 storage_modes 含重复值时。
        """
        attrs = super().validate(attrs)
        node_id = attrs.get("node_id")
        if attrs["host_kind"] == "node" and node_id is None:
            raise serializers.ValidationError({"node_id": "受管节点 Host 必须绑定节点"})
        if attrs["host_kind"] != "node" and node_id is not None:
            raise serializers.ValidationError({"node_id": "非受管节点 Host 禁止绑定节点"})
        if len(set(attrs["storage_modes"])) != len(attrs["storage_modes"]):
            raise serializers.ValidationError({"storage_modes": "不能包含重复值"})
        return attrs


class RuntimePoolWriteSerializer(StrictSerializer):
    """资源池写操作载荷：创建/更新池时的字段与跨字段校验。"""

    name = serializers.CharField(min_length=1, max_length=100)
    enabled = serializers.BooleanField()
    priority = serializers.IntegerField(min_value=-100000, max_value=100000)
    target_kind = serializers.ChoiceField(
        choices=("panel_local", "dedicated_hosts", "node_group", "fixed_node")
    )
    node_group_id = serializers.IntegerField(required=False, allow_null=True, min_value=1)
    fixed_node_id = serializers.UUIDField(required=False, allow_null=True)
    architectures = serializers.ListField(
        child=serializers.ChoiceField(
            choices=("x86_64", "amd64", "arm64", "aarch64", "loongarch64", "loong64")
        ),
        allow_empty=False,
        max_length=6,
    )
    label_selector = serializers.DictField(
        child=serializers.CharField(min_length=1, max_length=128),
        required=False,
        default=dict,
    )
    security_mode = serializers.ChoiceField(
        choices=("trusted_single_tenant", "hostile_multi_tenant")
    )
    storage_mode = serializers.ChoiceField(choices=("node_local", "shared"))
    allowed_image_digests = serializers.ListField(
        child=serializers.RegexField(r"^sha256:[0-9a-f]{64}$"),
        allow_empty=False,
        max_length=128,
    )
    pre_pull_images = serializers.BooleanField()
    cpu_capacity_millicores = serializers.IntegerField(min_value=1)
    memory_capacity_bytes = serializers.IntegerField(min_value=1024**3)
    disk_capacity_bytes = serializers.IntegerField(min_value=1024**3)
    max_running = serializers.IntegerField(min_value=1, max_value=100000)
    max_starting = serializers.IntegerField(min_value=1, max_value=10000)
    network_policy = serializers.DictField(required=False, default=dict)
    allow_fallback = serializers.BooleanField()
    fallback_pool_id = serializers.UUIDField(required=False, allow_null=True)
    dedicated_host_ids = serializers.ListField(
        child=serializers.UUIDField(),
        required=False,
        default=list,
        max_length=4096,
    )

    def validate(self, attrs):
        """跨字段校验：目标类型与节点引用匹配、专用主机绑定、fallback 一致性与列表去重。

        Args:
            attrs: 已通过单字段校验的属性字典。

        Returns:
            校验通过的属性字典。

        Raises:
            serializers.ValidationError: target_kind 与 node_group/fixed_node 引用不匹配、
                非专用主机池绑定了 Host、dedicated_host_ids/architectures/
                allowed_image_digests 含重复值、或 allow_fallback 与 fallback_pool_id
                不一致时。
        """
        attrs = super().validate(attrs)
        target_kind = attrs["target_kind"]
        node_group_id = attrs.get("node_group_id")
        fixed_node_id = attrs.get("fixed_node_id")
        dedicated_host_ids = attrs["dedicated_host_ids"]
        if target_kind == "node_group":
            valid_target = node_group_id is not None and fixed_node_id is None
        elif target_kind == "fixed_node":
            valid_target = fixed_node_id is not None and node_group_id is None
        else:
            valid_target = node_group_id is None and fixed_node_id is None
        if not valid_target:
            raise serializers.ValidationError(
                {"target_kind": "Pool 目标与节点组/固定节点引用不匹配"}
            )
        if target_kind != "dedicated_hosts" and dedicated_host_ids:
            raise serializers.ValidationError(
                {"dedicated_host_ids": "只有专用主机池可以显式绑定 Host"}
            )
        if len(set(dedicated_host_ids)) != len(dedicated_host_ids):
            raise serializers.ValidationError(
                {"dedicated_host_ids": "不能包含重复 Host"}
            )
        if attrs["allow_fallback"] != (attrs.get("fallback_pool_id") is not None):
            raise serializers.ValidationError(
                {"fallback_pool_id": "fallback 开关与目标 Pool 必须一致"}
            )
        if len(set(attrs["architectures"])) != len(attrs["architectures"]):
            raise serializers.ValidationError({"architectures": "不能包含重复值"})
        if len(set(attrs["allowed_image_digests"])) != len(attrs["allowed_image_digests"]):
            raise serializers.ValidationError(
                {"allowed_image_digests": "不能包含重复值"}
            )
        return attrs


class RuntimeDrainSerializer(StrictSerializer):
    """排空请求载荷：draining 开关与可选原因。"""

    draining = serializers.BooleanField()
    reason = serializers.CharField(required=False, allow_blank=True, max_length=255)

    def validate(self, attrs):
        """校验排空原因：开启排空时原因至少 10 个字符并去除首尾空白。

        Args:
            attrs: 已通过单字段校验的属性字典。

        Returns:
            校验通过的属性字典（reason 已 strip）。

        Raises:
            serializers.ValidationError: draining 为真且原因长度不足 10 字符时。
        """
        attrs = super().validate(attrs)
        reason = str(attrs.get("reason", "")).strip()
        if attrs["draining"] and len(reason) < 10:
            raise serializers.ValidationError(
                {"reason": "排空原因至少需要 10 个字符"}
            )
        attrs["reason"] = reason
        return attrs


class RuntimeEnrollmentTokenSerializer(StrictSerializer):
    """注册令牌签发载荷：令牌有效期（秒）。"""

    ttl_seconds = serializers.IntegerField(
        required=False,
        default=600,
        min_value=60,
        max_value=900,
    )


class RuntimeEnrollSerializer(StrictSerializer):
    """宿主注册载荷：注册令牌、CSR PEM 与能力声明。"""

    token = serializers.RegexField(
        r"^wrte_[A-Za-z0-9_-]{32,128}$",
        min_length=37,
        max_length=160,
    )
    csr_pem = serializers.CharField(min_length=64, max_length=16 * 1024)
    capability = serializers.DictField(allow_empty=False)


class RuntimeHostRevokeSerializer(StrictSerializer):
    """宿主撤销载荷：撤销原因。"""

    reason = serializers.CharField(min_length=10, max_length=120)


__all__ = [
    "HostForceReleaseExecuteSerializer",
    "HostForceReleaseRequestSerializer",
    "HostIsolationEvidenceSerializer",
    "StrictSerializer",
    "RuntimeDrainSerializer",
    "RuntimeEnrollmentTokenSerializer",
    "RuntimeEnrollSerializer",
    "RuntimeHostWriteSerializer",
    "RuntimeHostRevokeSerializer",
    "RuntimePoolWriteSerializer",
]
