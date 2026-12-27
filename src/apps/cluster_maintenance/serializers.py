from rest_framework import serializers


class ClusterMaintenanceCreateSerializer(serializers.Serializer):
    """校验创建滚动维护任务请求体的序列化器。

    拒绝未知字段与重复节点，要求 ``max_unavailable`` 覆盖生效的单批规模（指定
    ``batch_percentage`` 时据此换算并受 ``max_concurrent`` 限制），并通过集群维护
    校验器规范化 ``action_snapshot`` 与 ``health_policy``。
    """

    node_uuids = serializers.ListField(child=serializers.UUIDField(), min_length=1, max_length=500)
    action_type = serializers.ChoiceField(choices=("system_maintenance", "system_operation", "system_management", "maintenance_preview", "package_cache_preview", "agent_upgrade"))
    action_snapshot = serializers.DictField()
    batch_size = serializers.IntegerField(min_value=1, max_value=100)
    batch_percentage = serializers.IntegerField(min_value=1, max_value=100, required=False, allow_null=True, default=None)
    max_concurrent = serializers.IntegerField(min_value=1, max_value=100, required=False, allow_null=True, default=None)
    batch_interval_seconds = serializers.IntegerField(min_value=0, max_value=3600, required=False, default=0)
    health_policy = serializers.DictField(required=False, default=dict)
    canary = serializers.BooleanField(required=False, default=True)
    max_unavailable = serializers.IntegerField(min_value=1, max_value=100)
    deadline_minutes = serializers.IntegerField(min_value=5, max_value=10080)
    idempotency_key = serializers.RegexField(regex=r"^[A-Za-z0-9][A-Za-z0-9_.:-]{7,95}$")

    def validate(self, attrs):
        """拒绝未知字段与重复节点，并校验单批规模配置。

        指定 ``batch_percentage`` 时按节点总数向上取整（最小为 1）计算生效批次大小，
        若设置了 ``max_concurrent`` 则取较小值，且 ``max_unavailable`` 必须能覆盖该批次。
        同时使用校验器规范化后的结果替换 ``action_snapshot`` 与 ``health_policy``。

        Args:
            attrs: 解析后的滚动维护请求字段字典。

        Returns:
            校验并规范化后的属性字典。

        Raises:
            serializers.ValidationError: 违反上述任意约束时抛出，或透传底层
                ``ClusterMaintenanceError`` 的错误消息。
        """
        unknown = set(self.initial_data) - set(self.fields)
        if unknown:
            raise serializers.ValidationError(f"集群维护请求包含未知字段: {sorted(unknown)}")
        if len(set(attrs["node_uuids"])) != len(attrs["node_uuids"]):
            raise serializers.ValidationError("节点不能重复")
        effective_batch_size = attrs["batch_size"] if attrs["batch_percentage"] is None else max(
            1, (len(attrs["node_uuids"]) * attrs["batch_percentage"] + 99) // 100,
        )
        effective_batch_size = min(effective_batch_size, attrs["max_concurrent"] or effective_batch_size)
        if attrs["max_unavailable"] < min(effective_batch_size, len(attrs["node_uuids"])):
            raise serializers.ValidationError("最大不可用节点数不能小于单批节点数")

        from src.apps.node_manager.services.cluster_maintenance import ClusterMaintenanceError, validate_action_snapshot

        try:
            attrs["action_snapshot"] = validate_action_snapshot(attrs["action_type"], attrs["action_snapshot"])
            from src.apps.node_manager.services.cluster_maintenance import validate_health_policy
            attrs["health_policy"] = validate_health_policy(attrs["health_policy"])
        except ClusterMaintenanceError as exc:
            raise serializers.ValidationError(exc.message) from exc
        return attrs


class ManualReleaseSerializer(serializers.Serializer):
    """校验人工放行已暂停维护批次请求体的序列化器。"""

    reason = serializers.CharField(min_length=1, max_length=512)
    def validate(self, attrs):
        """确保请求载荷仅包含 ``reason`` 字段。

        Args:
            attrs: 包含放行原因的已解析字段字典。

        Returns:
            校验通过的属性字典。

        Raises:
            serializers.ValidationError: 当 ``initial_data`` 缺少 ``reason`` 或包含多余字段时抛出。
        """
        if set(self.initial_data) != {"reason"}:
            raise serializers.ValidationError("人工放行仅接受 reason")
        return attrs
