"""节点基础信息模型字段长度约束测试。"""
from src.apps.node_manager.models import Node_BaseInfo


def test_node_base_info_accepts_full_system_build_version_and_hostname() -> None:
    """system_build_version 与 hostname 字段最大长度必须为 255。"""
    assert Node_BaseInfo._meta.get_field('system_build_version').max_length == 255
    assert Node_BaseInfo._meta.get_field('hostname').max_length == 255
