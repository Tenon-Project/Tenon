from types import SimpleNamespace
from src.apps.node_manager.utils.nodeUtil import parse_non_negative_uint64, update_hardware


def test_inventory_limits():
    for value in (True, -1, "1e2", 2**63, "９"):
        assert parse_non_negative_uint64(value, None) is None
    assert parse_non_negative_uint64(str(2**63 - 1)) == 2**63 - 1


def test_old_inventory():
    base = SimpleNamespace(architecture="amd64", cpu_model="")
    disk = dict(device="a", total="50", used="20", fs_type="ext4")
    update_hardware(base, "x86_64", None, None, [disk, disk, dict(disk, device="b", fs_type="tmpfs")])
    assert (base.cpu_model, base.storage_total_bytes, base.storage_free_bytes) == ("", 50, 30)
    update_hardware(base, "Xeon", "50", 0, [disk])
    assert (base.cpu_model, base.storage_free_bytes) == ("Xeon", 0)
