from dataclasses import asdict

import pytest

from src.apps.core.plugin_services.contracts import PluginInvocationIdentity
from src.apps.node_manager.models import Node, Node_BaseInfo
from src.apps.node_manager.plugin_services import list_online_inventory_nodes
from src.apps.node_manager.workers.gateway_presence_handlers import handle_node_inventory_reported
from src.gen.tenon_proto.tenon.gateway.v1.lifecycle_pb2 import NodeRefreshInfo
from src.plugin_sdk.errors import PluginPermissionError
from src.plugin_sdk.system.nodes import NodeListRequest, _node_summary
from google.protobuf.json_format import MessageToDict


@pytest.mark.django_db
def test_gateway_inventory_summary_is_service_only():
    node = Node.objects.create(name="hardware", token_hash="hash", token_salt="salt")
    Node_BaseInfo.objects.create(node=node, online=True)
    info = NodeRefreshInfo(storage_total_bytes=80 << 30, storage_free_bytes=42 << 30)
    info.cpu.model = "Xeon"
    info.cpu.architecture = "x86_64"
    data = MessageToDict(info, preserving_proto_field_name=True)
    handle_node_inventory_reported(str(node.pk), {"refresh_info": data})
    request = NodeListRequest(online_only=True)
    actor = PluginInvocationIdentity("example", 11, (), "user", "worker")
    with pytest.raises(PluginPermissionError):
        list_online_inventory_nodes(actor, request)
    worker = PluginInvocationIdentity("example", None, (), "service", "worker")
    result = list_online_inventory_nodes(worker, request)
    item = _node_summary(asdict(next(row for row in result.nodes if row.node_id == str(node.pk))))
    assert item.cpu_model == "Xeon"
    assert (item.storage_total_bytes, item.storage_free_bytes) == (80 << 30, 42 << 30)



@pytest.mark.django_db
def test_legacy_gateway_disk_defaults_and_duplicate_mounts():
    node = Node.objects.create(name="old-node", token_hash="legacy", token_salt="legacy")
    info = NodeRefreshInfo()
    info.cpu.architecture = "x86_64"
    info.cpu.model = "x86_64"
    for path in ("/", "/bind"):
        info.disks.add(device="/dev/sda1", mount_point=path, fs_type="ext4", total=100, free=100)
    info.disks.add(device="tmpfs", mount_point="/tmp", fs_type="tmpfs", total=10, free=10)
    handle_node_inventory_reported(str(node.pk), {"refresh_info": MessageToDict(info, preserving_proto_field_name=True)})
    base = Node_BaseInfo.objects.get(node=node)
    assert base.cpu_model == ""
    assert (base.storage_total_bytes, base.storage_free_bytes) == (100, 100)
    assert base.disk_list.get(device="/dev/sda1").used == 0

