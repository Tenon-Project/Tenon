from src.apps.group.manager.models import Node_Group, Group_User_Permission
from src.apps.group.manager.repositories.node_membership_repository import node_membership_repo
from src.apps.node_manager.models import Node
from src.apps.user_manager.models import User
from src.apps.user_manager.util.userUtils import get_user_by_id, uid_exists
from src.util.logger import Log


def node_group_id_exists(group_id):
    """判断指定 ID 的节点组是否存在。

    Args:
        group_id: 节点组 ID。

    Returns:
        存在返回 ``True``，否则返回 ``False``。
    """
    return Node_Group.objects.filter(id=group_id).exists()


def node_group_name_exists(group_name):
    """判断指定名称的节点组是否存在。

    Args:
        group_name: 节点组名称。

    Returns:
        存在返回 ``True``，否则返回 ``False``。
    """
    return Node_Group.objects.filter(name=group_name).exists()


def get_node_group_by_id(group_id):
    """按 ID 获取节点组实例。

    Args:
        group_id: 节点组 ID。

    Returns:
        匹配的 ``Node_Group`` 实例。
    """
    return Node_Group.objects.get(id=group_id)


def get_node_group_by_name(group_name):
    """按名称获取节点组实例。

    Args:
        group_name: 节点组名称。

    Returns:
        匹配的 ``Node_Group`` 实例。
    """
    return Node_Group.objects.get(name=group_name)


def get_group_nodes(group):
    """获取节点组内的所有节点查询集。

    Args:
        group: 目标节点组实例。

    Returns:
        组内节点查询集。
    """
    return node_membership_repo.get_nodes_by_group(group)


def get_group_by_node_uuid(node_uuid) -> Node_Group:
    """根据节点 UUID 获取其主节点组。

    Args:
        node_uuid: 节点 UUID。

    Returns:
        节点的主组实例；节点不存在或无主组时返回 ``None``。
    """
    node = Node.objects.filter(uuid=node_uuid).first()
    return node_membership_repo.get_primary_group(node) if node else None


def create_node_group_user_permission_rule(
        week: list,
        start_time: str,
        end_time: str,
        users: list[User]) -> Group_User_Permission:
    """创建单条节点组用户权限与消息接收规则。

    Args:
        week: 生效星期名称列表。
        start_time: 开始时间字符串。
        end_time: 结束时间字符串。
        users: 接收用户 ID 列表。

    Returns:
        新建的 ``Group_User_Permission`` 实例。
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
    """根据规则字典列表批量创建消息发送规则。

    Args:
        data: 规则字典列表，每项包含 ``week``、``start_time``、``end_time``、``users``。

    Returns:
        新建的 ``Group_User_Permission`` 实例列表。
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
    """节点组成员操作辅助类。"""
    __group: Node_Group

    def __init__(self, group: Node_Group):
        """初始化节点组工具实例。

        Args:
            group: 目标节点组实例。
        """
        self.__group = group

    def get_node_list(self):
        """获取组中的所有节点。

        Returns:
            组内节点查询集。
        """
        return node_membership_repo.get_nodes_by_group(self.__group)

    def add_node(self, node: Node):
        """向组中添加节点并设为主组。

        Args:
            node: 待添加的节点实例。
        """
        node_membership_repo.add_node_to_group(node, self.__group, primary=True)

    def remove_node(self, node: Node):
        """从组中移除单个节点。

        Args:
            node: 待移除的节点实例。
        """
        node_membership_repo.remove_node_from_group(node, self.__group)

    def remove_all_nodes(self):
        """移除组中所有节点。"""
        nodes = self.get_node_list()
        for node in nodes:
            self.remove_node(node)

    def node_exists(self, node: Node):
        """检查节点是否存在于该组中。

        Args:
            node: 待检查的节点实例。

        Returns:
            存在返回 ``True``，否则返回 ``False``。
        """
        return node in self.get_node_list()

    def send_event_to_all_nodes(self, event: str, data: dict, exclude: list[Node] = None):
        """已弃用：请改用强类型 RPC 客户端（``src.apps.node_manager.rpc``）。

        Args:
            event: 旧事件名称。
            data: 旧事件负载。
            exclude: 需排除的节点列表。

        Raises:
            ValueError: 始终抛出以阻止调用已废弃的组播接口。
        """
        raise ValueError(f"旧 WS 组播事件 {event!r} 已废弃，请改用强类型 gRPC RPC")


def send_event_to_selection(selection, event: str, data: dict):
    """已弃用：请改用强类型 RPC 客户端（``src.apps.node_manager.rpc``）。

    Args:
        selection: 旧节点选择结果。
        event: 旧事件名称。
        data: 旧事件负载。

    Raises:
        ValueError: 始终抛出以阻止调用已废弃的组播接口。
    """
    raise ValueError(f"旧 WS 组播事件 {event!r} 已废弃，请改用强类型 gRPC RPC")
