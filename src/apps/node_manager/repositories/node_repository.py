"""节点数据访问仓储：封装 Node 的查询、创建、更新、删除及分组、标签、认证限制与凭据维护。"""
from __future__ import annotations

from django.db.models import QuerySet

from src.apps.group.manager.models import Node_Group
from src.apps.node_manager.models import Node, Node_Tag, Node_AlarmSetting


class NodeRepository:
    """节点仓储：以静态方法提供 Node 及相关模型的数据库读写入口。"""

    @staticmethod
    def exists_by_name(name: str) -> bool:
        """判断是否已存在同名节点。"""
        return Node.objects.filter(name=name).exists()

    @staticmethod
    def exists_by_uuid(node_uuid) -> bool:
        """判断是否已存在指定 UUID 的节点。"""
        return Node.objects.filter(uuid=node_uuid).exists()

    @staticmethod
    def get_by_uuid(node_uuid) -> Node:
        """按 UUID 获取节点。

        Raises:
            Node.DoesNotExist: 不存在该 UUID 的节点。
        """
        return Node.objects.get(uuid=node_uuid)

    @staticmethod
    def get_by_uuid_for_update(node_uuid) -> Node:
        """按 UUID 加行锁获取节点（用于事务内并发安全的更新）。

        Raises:
            Node.DoesNotExist: 不存在该 UUID 的节点。
        """
        return Node.objects.select_for_update().get(uuid=node_uuid)

    @staticmethod
    def group_exists(group_id: int) -> bool:
        """判断指定 ID 的节点组是否存在。"""
        return Node_Group.objects.filter(id=group_id).exists()

    @staticmethod
    def get_group_by_id(group_id: int) -> Node_Group:
        """按 ID 获取节点组。

        Raises:
            Node_Group.DoesNotExist: 不存在该 ID 的节点组。
        """
        return Node_Group.objects.get(id=group_id)

    @staticmethod
    def create_node(
        *,
        name: str,
        description: str,
        token_hash: str,
        token_salt: str,
        creator,
        auth_restrictions_enable: bool,
        auth_restrictions_method: int | None,
        auth_restrictions_value: str | None,
        tls_client_cert_sha256: str = "",
    ) -> Node:
        """创建一条节点记录并落库。

        Args:
            name: 节点名称。
            description: 节点描述。
            token_hash: 节点 token 哈希。
            token_salt: 节点 token 盐值。
            creator: 创建者用户。
            auth_restrictions_enable: 是否启用认证限制。
            auth_restrictions_method: 认证限制方式。
            auth_restrictions_value: 认证限制取值。
            tls_client_cert_sha256: mTLS 客户端证书指纹（可选）。

        Returns:
            新建的 Node 实例。
        """
        return Node.objects.create(
            name=name,
            description=description,
            token_hash=token_hash,
            token_salt=token_salt,
            creator=creator,
            auth_restrictions_enable=auth_restrictions_enable,
            auth_restrictions_method=auth_restrictions_method,
            auth_restrictions_value=auth_restrictions_value,
            tls_client_cert_sha256=tls_client_cert_sha256,
        )

    @staticmethod
    def set_primary_group(node: Node, group: Node_Group | None) -> None:
        """设置节点的主分组，并同步维护 v1 membership 关系。"""
        node.group = group
        node.save(update_fields=["group"])
        # 同步维护 v1 membership
        from src.apps.group.manager.models import NodeGroupMembership
        NodeGroupMembership.objects.filter(node=node, primary=True).delete()
        if group is not None:
            NodeGroupMembership.objects.update_or_create(
                node=node, group=group, defaults={"primary": True}
            )

    @staticmethod
    def replace_tags(node: Node, tag_names: list[str]) -> None:
        """用给定的标签名集合替换节点的标签（缺失的标签自动创建）。"""
        tags = []
        for name in tag_names:
            tag, _ = Node_Tag.objects.get_or_create(tag_name=name)
            tags.append(tag)
        node.tags.set(tags)

    @staticmethod
    def update_auth_restrictions(
        node: Node,
        *,
        enable: bool,
        method: int | None,
        value: str | None,
    ) -> None:
        """更新节点的认证限制配置；禁用时清空方式与取值。"""
        node.auth_restrictions_enable = enable
        node.auth_restrictions_method = method if enable else None
        node.auth_restrictions_value = value if enable else None
        node.save(update_fields=[
            "auth_restrictions_enable",
            "auth_restrictions_method",
            "auth_restrictions_value",
        ])

    @staticmethod
    def update_basic_info(node: Node, *, name: str | None, description: str | None) -> None:
        """按需更新节点名称与描述，仅写入发生变化的字段。"""
        fields = []
        if name is not None and name != node.name:
            node.name = name
            fields.append("name")
        if description is not None and description != node.description:
            node.description = description
            fields.append("description")
        if fields:
            node.save(update_fields=fields)

    @staticmethod
    def update_tls_client_certificate(node: Node, fingerprint: str) -> None:
        """更新或清除节点 mTLS 客户端证书绑定。"""
        node.tls_client_cert_sha256 = str(fingerprint or "").lower()
        node.save(update_fields=["tls_client_cert_sha256"])

    @staticmethod
    def update_token(node: Node, *, token_hash: str, token_salt: str) -> None:
        """更新节点的 token 哈希与盐值。"""
        node.token_hash = token_hash
        node.token_salt = token_salt
        node.save(update_fields=["token_hash", "token_salt"])

    @staticmethod
    def save_token_ciphertext(node: Node, ciphertext: str) -> None:
        """保存节点的 token 密文。"""
        node.token_ciphertext = ciphertext
        node.save(update_fields=["token_ciphertext"])

    @staticmethod
    def delete_node(node: Node) -> None:
        """删除节点记录。"""
        node.delete()

    @staticmethod
    def create_alarm_setting(node: Node) -> Node_AlarmSetting:
        """为节点初始化告警设置并返回。"""
        from src.apps.node_manager.utils.nodeUtil import init_node_alarm_setting
        return init_node_alarm_setting(node)
