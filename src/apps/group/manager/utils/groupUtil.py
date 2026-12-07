from src.apps.group.manager.models import Node_Group, Group_User_Permission
from src.apps.group.manager.repositories.node_membership_repository import node_membership_repo
from src.apps.node_manager.models import Node
from src.apps.user_manager.models import User
from src.apps.user_manager.util.userUtils import get_user_by_id, uid_exists
from src.util.logger import Log


def node_group_id_exists(group_id):
    return Node_Group.objects.filter(id=group_id).exists()


def node_group_name_exists(group_name):
    return Node_Group.objects.filter(name=group_name).exists()


def get_node_group_by_id(group_id):
    return Node_Group.objects.get(id=group_id)


def get_node_group_by_name(group_name):
    return Node_Group.objects.get(name=group_name)


def get_group_nodes(group):
    return node_membership_repo.get_nodes_by_group(group)


def get_group_by_node_uuid(node_uuid) -> Node_Group:
    node = Node.objects.filter(uuid=node_uuid).first()
    return node_membership_repo.get_primary_group(node) if node else None


def create_node_group_user_permission_rule(
        week: list,
        start_time: str,
        end_time: str,
        users: list[User]) -> Group_User_Permission:
    """
    创建消息接收人
    :param week: 星期
    :param start_time: 开始时间
    :param end_time: 结束时间
    :param users: 接收用户
    """
    rule = Group_User_Permission.objects.create(
        monday=True if "monday" in week else False,
        tuesday=True if "tuesday" in week else False,
        wednesday=True if "wednesday" in week else False,
        thursday=True if "thursday" in week else False,
        friday=True if "friday" in week else False,
        saturday=True if "saturday" in week else False,
        sunday=True if "sunday" in week else False,
        start_time=start_time,
        end_time=end_time,
    )
    for user in users:
        if not uid_exists(user):
            Log.warning(f"用户ID{user}不存在")
            continue
        rule.user_list.add(get_user_by_id(user))
    return rule


def create_node_group_user_permission_rules(data: list) -> list[Group_User_Permission]:
    """
    根据列表创建消息发送规则
    """
    temp = []
    for item in data:
        temp.append(create_node_group_user_permission_rule(
            item.get("week"),
            item.get("start_time"),
            item.get("end_time"),
            item.get("users")
        ))
    return temp


class GroupUtil:
    __group: Node_Group

    def __init__(self, group: Node_Group):
        self.__group = group

    def get_node_list(self):
        """获取组中的所有节点"""
        return node_membership_repo.get_nodes_by_group(self.__group)

    def add_node(self, node: Node):
        """向组中添加节点"""
        node_membership_repo.add_node_to_group(node, self.__group, primary=True)

    def remove_node(self, node: Node):
        """删除组中的一个节点"""
        node_membership_repo.remove_node_from_group(node, self.__group)

    def remove_all_nodes(self):
        """删除组中所有的节点"""
        nodes = self.get_node_list()
        for node in nodes:
            self.remove_node(node)

    def node_exists(self, node: Node):
        """检查一个节点是否存在于该组中"""
        return node in self.get_node_list()

    def send_event_to_all_nodes(self, event: str, data: dict, exclude: list[Node] = None):
        """已弃用：请改用强类型 RPC 客户端（``src.apps.node_manager.rpc``）。"""
        raise ValueError(f"旧 WS 组播事件 {event!r} 已废弃，请改用强类型 gRPC RPC")


def send_event_to_selection(selection, event: str, data: dict):
    """已弃用：请改用强类型 RPC 客户端（``src.apps.node_manager.rpc``）。"""
    raise ValueError(f"旧 WS 组播事件 {event!r} 已废弃，请改用强类型 gRPC RPC")
