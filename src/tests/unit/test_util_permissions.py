"""验证节点权限常量未重新引入已废弃的 view_node 权限码。"""

from src.apps.node_manager.permissions import PERMISSIONS as NODE_PERMISSIONS
from src.util import permissions


def test_node_permission_constants_do_not_reintroduce_deprecated_view_node():
    """废弃的 view_node 权限码不在常量与节点权限声明中出现。"""
    assert not hasattr(permissions, "PERM_VIEW_NODE")
    assert permissions.PERM_VIEW_ALL_NODE == "node.view_all"
    codes = {item.code for item in NODE_PERMISSIONS}
    assert "node.view_all" in codes
    assert "viewAllNode" not in codes
    assert "viewNode" not in codes
