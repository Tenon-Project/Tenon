from collections.abc import Mapping

from rest_framework import serializers


class StrictSerializer(serializers.Serializer):
    def to_internal_value(self, data):
        if isinstance(data, Mapping):
            unknown = sorted(set(data.keys()) - set(self.fields.keys()))
            if unknown:
                raise serializers.ValidationError(
                    {key: "未知字段" for key in unknown}
                )
        return super().to_internal_value(data)


class HostIsolationEvidenceSerializer(StrictSerializer):
    network_isolated = serializers.BooleanField()
    storage_fenced = serializers.BooleanField()
    power_state_verified = serializers.BooleanField()
    certificate_revocation_requested = serializers.BooleanField()
    evidence_reference = serializers.CharField(min_length=10, max_length=500)


class HostForceReleaseRequestSerializer(StrictSerializer):
    idempotency_key = serializers.RegexField(
        r"^[A-Za-z0-9][A-Za-z0-9._:-]{15,127}$"
    )
    reason = serializers.CharField(min_length=10, max_length=500)
    evidence = HostIsolationEvidenceSerializer()


class HostForceReleaseExecuteSerializer(StrictSerializer):
    pass


class RuntimeHostWriteSerializer(StrictSerializer):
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
    draining = serializers.BooleanField()
    reason = serializers.CharField(required=False, allow_blank=True, max_length=255)

    def validate(self, attrs):
        attrs = super().validate(attrs)
        reason = str(attrs.get("reason", "")).strip()
        if attrs["draining"] and len(reason) < 10:
            raise serializers.ValidationError(
                {"reason": "排空原因至少需要 10 个字符"}
            )
        attrs["reason"] = reason
        return attrs


class RuntimeEnrollmentTokenSerializer(StrictSerializer):
    ttl_seconds = serializers.IntegerField(
        required=False,
        default=600,
        min_value=60,
        max_value=900,
    )


class RuntimeEnrollSerializer(StrictSerializer):
    token = serializers.RegexField(
        r"^wrte_[A-Za-z0-9_-]{32,128}$",
        min_length=37,
        max_length=160,
    )
    csr_pem = serializers.CharField(min_length=64, max_length=16 * 1024)
    capability = serializers.DictField(allow_empty=False)


class RuntimeHostRevokeSerializer(StrictSerializer):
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
