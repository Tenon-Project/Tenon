from src.apps.node_manager.models import Node_BaseInfo


def test_node_base_info_accepts_full_system_build_version_and_hostname() -> None:
    assert Node_BaseInfo._meta.get_field('system_build_version').max_length == 255
    assert Node_BaseInfo._meta.get_field('hostname').max_length == 255
