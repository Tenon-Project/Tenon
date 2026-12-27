import uuid

from django.db import models
from django.db.models import Q


# 已废弃：请改用 NodeGroupMembership/GroupAccessPolicy。
class Node_Group(models.Model):
    """节点组模型。

    已废弃：保留仅为数据库迁移兼容。
    新代码应使用 ``NodeGroupMembership`` 和 ``GroupAccessPolicy``。
    """
    id = models.AutoField("组ID", primary_key=True)
    name = models.CharField("组名", max_length=100, unique=True, null=False)
    description = models.CharField("节点组简介", max_length=100, null=True)
    leader = models.ForeignKey("user_manager.User", on_delete=models.SET_NULL, null=True)
    user_permission = models.ManyToManyField(
        "Group_User_Permission",
        related_name='time_slot_recipient_mappings'
    )

    class Meta:
        """``Node_Group`` 模型元数据。"""
        db_table = 'node_groups'
        db_table_comment = '节点组列表'


# 已废弃：请改用 NodeGroupMembership/GroupAccessPolicy。
class Group_User_Permission(models.Model):
    """用户权限模型。

    已废弃：保留仅为数据库迁移兼容。
    新代码应使用 ``GroupAccessPolicy``。
    """
    id = models.AutoField("ID", primary_key=True)
    monday = models.BooleanField("星期一", null=False)
    tuesday = models.BooleanField("星期二", null=False)
    wednesday = models.BooleanField("星期三", null=False)
    thursday = models.BooleanField("星期四", null=False)
    friday = models.BooleanField("星期五", null=False)
    saturday = models.BooleanField("星期六", null=False)
    sunday = models.BooleanField("星期日", null=False)
    start_time = models.TimeField("开始时间", null=False)
    end_time = models.TimeField("结束时间", null=False)
    user_list = models.ManyToManyField("user_manager.User", related_name='group_user_permission_mapping')

    class Meta:
        """``Group_User_Permission`` 模型元数据。"""
        db_table = 'node_group_user_permission'
        db_table_comment = "集群用户权限"


class NodeGroupMembership(models.Model):
    """v1 节点组成员关系。替代 Node.group 的业务读取。"""
    node = models.ForeignKey("node_manager.Node", on_delete=models.CASCADE, related_name="group_memberships")
    group = models.ForeignKey(Node_Group, on_delete=models.CASCADE, related_name="node_memberships")
    primary = models.BooleanField("是否主组", default=False)
    created_at = models.DateTimeField("创建时间", auto_now_add=True)

    class Meta:
        """``NodeGroupMembership`` 模型元数据。"""
        db_table = "node_group_membership"
        db_table_comment = "v1节点组成员关系"
        constraints = [
            models.UniqueConstraint(fields=["node", "group"], name="uniq_node_group_membership"),
            models.UniqueConstraint(
                fields=["node"],
                condition=Q(primary=True),
                name="uniq_primary_group_per_node",
            ),
        ]
        indexes = [
            models.Index(fields=["node", "primary"], name="node_group_primary_idx"),
        ]


class GroupAccessPolicy(models.Model):
    """v1 节点组访问策略。替代 Group_User_Permission.user_list 业务读取。"""
    group = models.ForeignKey(Node_Group, on_delete=models.CASCADE, related_name="access_policies")
    user = models.ForeignKey("user_manager.User", on_delete=models.CASCADE, related_name="group_access_policies")
    monday = models.BooleanField("星期一", default=True)
    tuesday = models.BooleanField("星期二", default=True)
    wednesday = models.BooleanField("星期三", default=True)
    thursday = models.BooleanField("星期四", default=True)
    friday = models.BooleanField("星期五", default=True)
    saturday = models.BooleanField("星期六", default=True)
    sunday = models.BooleanField("星期日", default=True)
    start_time = models.TimeField("开始时间", null=True, blank=True)
    end_time = models.TimeField("结束时间", null=True, blank=True)
    created_at = models.DateTimeField("创建时间", auto_now_add=True)

    class Meta:
        """``GroupAccessPolicy`` 模型元数据。"""
        db_table = "group_access_policy"
        db_table_comment = "v1节点组访问策略"
        constraints = [
            models.UniqueConstraint(fields=["group", "user"], name="uniq_group_access_policy"),
        ]


class NodeGroupRule(models.Model):
    """节点组动态规则"""
    KIND_CHOICES = [("static", "静态"), ("dynamic", "动态")]
    group = models.OneToOneField(Node_Group, on_delete=models.CASCADE, related_name="dynamic_rule")
    kind = models.CharField("规则类型", max_length=16, choices=KIND_CHOICES, default="static")
    expression = models.JSONField("规则表达式", default=dict, blank=True)
    last_resolved_at = models.DateTimeField("上次解析时间", null=True, blank=True)
    last_resolved_count = models.IntegerField("上次解析节点数", default=0)

    class Meta:
        """``NodeGroupRule`` 模型元数据。"""
        db_table = "node_group_rule"
        db_table_comment = "节点组动态规则"


class NodeGroupResolution(models.Model):
    """节点组动态解析结果"""
    SOURCE_CHOICES = [("rule", "规则"), ("manual", "手动")]
    group = models.ForeignKey(Node_Group, on_delete=models.CASCADE, related_name="resolutions")
    node = models.ForeignKey("node_manager.Node", on_delete=models.CASCADE, related_name="group_resolutions")
    resolved_at = models.DateTimeField("解析时间", auto_now_add=True)
    source = models.CharField("来源", max_length=16, default="rule", choices=SOURCE_CHOICES)

    class Meta:
        """``NodeGroupResolution`` 模型元数据。"""
        db_table = "node_group_resolution"
        db_table_comment = "节点组动态解析结果"
        constraints = [
            models.UniqueConstraint(fields=["group", "node"], name="uniq_group_resolution"),
        ]


class ClusterFederation(models.Model):
    """集群联邦 — 跨集群编排执行单元"""
    uuid = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField("联邦名称", max_length=128, unique=True)
    description = models.TextField("描述", blank=True, default="")
    creator = models.ForeignKey("user_manager.User", on_delete=models.CASCADE, related_name="created_federations")
    created_at = models.DateTimeField("创建时间", auto_now_add=True)
    abort_policy = models.CharField(
        "中止策略", max_length=16, default="on_failure",
        choices=[("on_failure", "成员失败即中止"), ("continue", "继续执行全部成员")],
    )

    class Meta:
        """``ClusterFederation`` 模型元数据。"""
        db_table = "cluster_federation"
        db_table_comment = "集群联邦"


class FederationMember(models.Model):
    """联邦成员 — 关联联邦与节点组，定义执行顺序与角色"""
    federation = models.ForeignKey(ClusterFederation, on_delete=models.CASCADE, related_name="members")
    group = models.ForeignKey(Node_Group, on_delete=models.CASCADE, related_name="federation_memberships")
    role = models.CharField(
        "角色", max_length=16,
        choices=[("canary", "金丝雀"), ("staging", "预发布"), ("production", "生产")],
        default="production",
    )
    order = models.IntegerField("执行顺序", default=0)

    class Meta:
        """``FederationMember`` 模型元数据。"""
        db_table = "federation_member"
        db_table_comment = "联邦成员"
        constraints = [
            models.UniqueConstraint(fields=["federation", "group"], name="uniq_federation_member"),
        ]
        indexes = [models.Index(fields=["federation", "order"], name="federation_member_order_idx")]
