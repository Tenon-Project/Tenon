from __future__ import annotations

from django.db.models import QuerySet

from src.apps.group.manager.models import Node_Group
from src.apps.node_manager.models import Node, Node_Tag, Node_AlarmSetting


class NodeRepository:

    @staticmethod
    def exists_by_name(name: str) -> bool:
        return Node.objects.filter(name=name).exists()

    @staticmethod
    def exists_by_uuid(node_uuid) -> bool:
        return Node.objects.filter(uuid=node_uuid).exists()

    @staticmethod
    def get_by_uuid(node_uuid) -> Node:
        return Node.objects.get(uuid=node_uuid)

    @staticmethod
    def get_by_uuid_for_update(node_uuid) -> Node:
        return Node.objects.select_for_update().get(uuid=node_uuid)

    @staticmethod
    def group_exists(group_id: int) -> bool:
        return Node_Group.objects.filter(id=group_id).exists()

    @staticmethod
    def get_group_by_id(group_id: int) -> Node_Group:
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
        node.token_hash = token_hash
        node.token_salt = token_salt
        node.save(update_fields=["token_hash", "token_salt"])

    @staticmethod
    def save_token_ciphertext(node: Node, ciphertext: str) -> None:
        node.token_ciphertext = ciphertext
        node.save(update_fields=["token_ciphertext"])

    @staticmethod
    def delete_node(node: Node) -> None:
        node.delete()

    @staticmethod
    def create_alarm_setting(node: Node) -> Node_AlarmSetting:
        from src.apps.node_manager.utils.nodeUtil import init_node_alarm_setting
        return init_node_alarm_setting(node)
