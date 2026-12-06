from src.apps.node_manager.permissions import PERMISSIONS as NODE_PERMISSIONS
from src.util import permissions


def test_node_permission_constants_do_not_reintroduce_deprecated_view_node():
    assert not hasattr(permissions, "PERM_VIEW_NODE")
    assert permissions.PERM_VIEW_ALL_NODE == "node.view_all"
    codes = {item.code for item in NODE_PERMISSIONS}
    assert "node.view_all" in codes
    assert "viewAllNode" not in codes
    assert "viewNode" not in codes
