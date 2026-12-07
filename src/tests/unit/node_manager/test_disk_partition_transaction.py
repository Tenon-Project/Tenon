import asyncio

from django.test import TransactionTestCase

from src.apps.node_manager.models import Node, Node_BaseInfo, Node_DiskPartition
from src.apps.node_manager.services.telemetry_ingest import TelemetryIngestService
from src.apps.node_manager.utils.nodeUtil import update_disk_partition


class DiskPartitionTransactionTests(TransactionTestCase):
    def setUp(self):
        self.node = Node.objects.create(name='transaction-node', token_hash='hash', token_salt='salt')
        self.base_info = Node_BaseInfo.objects.create(node=self.node)
        self.original = Node_DiskPartition.objects.create(
            node=self.node,
            device='/dev/original',
            mount_point='/',
            fs_type='ext4',
            total=100,
            used=10,
        )
        self.base_info.disk_list.add(self.original)

    def test_invalid_later_partition_rolls_back_all_partition_changes(self):
        partitions = [
            {
                'device': '/dev/new',
                'mount_point': '/data',
                'fs_type': 'ext4',
                'total': 200,
                'used': 20,
            },
            {
                'device': '/dev/bad',
                'fs_type': 'ext4',
                'total': 300,
                'used': 30,
            },
        ]

        with self.assertRaises(KeyError):
            asyncio.run(update_disk_partition(self.node, partitions))

        self.assertTrue(Node_DiskPartition.objects.filter(node=self.node, device='/dev/original').exists())
        self.assertFalse(Node_DiskPartition.objects.filter(node=self.node, device='/dev/new').exists())

    def test_refresh_service_commits_base_info_and_partitions_together(self):
        from types import SimpleNamespace

        consumer = SimpleNamespace(
            _node_client__node=self.node,
            _node_client__node_base_info=self.base_info,
        )

        asyncio.run(TelemetryIngestService(consumer, str(self.node.pk)).handle_refresh_info({
            'system': 'Linux',
            'system_release': '6.12',
            'system_build_version': 'build-1',
            'hostname': 'node-transaction',
            'boot_time': '2025-01-15T14:30:00+00:00',
            'cpu': {'architecture': 'x86_64', 'processor': 16, 'core': 8},
            'memory_total': 1024,
            'disks': [{
                'device': '/dev/new',
                'mount_point': '/data',
                'fs_type': 'ext4',
                'total': 200,
                'used': 20,
            }],
        }))

        self.base_info.refresh_from_db()
        self.assertEqual(self.base_info.hostname, 'node-transaction')
        self.assertEqual(self.base_info.boot_time.isoformat(), '2025-01-15T14:30:00+00:00')
        self.assertFalse(Node_DiskPartition.objects.filter(node=self.node, device='/dev/original').exists())
        self.assertTrue(Node_DiskPartition.objects.filter(node=self.node, device='/dev/new').exists())

    def test_repeated_device_with_bind_mounts_is_deduplicated(self):
        """同一设备多次挂载（bind mount）不应报错，且每设备只保留一行。

        真机在容器内会把 NVIDIA 驱动文件按 bind mount 逐个列为分区，全部落在
        同一 /dev/md0p2 上；旧实现直接抛 ValueError，导致整包遥测被丢弃。
        """
        partitions = [
            {
                'device': '/dev/md0p2',
                'mount_point': '/',
                'fs_type': 'xfs',
                'total': 1000,
                'used': 100,
            },
            {
                'device': '/dev/md0p2',
                'mount_point': '/usr/bin/nvidia-smi',
                'fs_type': 'xfs',
                'total': 1000,
                'used': 100,
            },
            {
                'device': '/dev/md0p2',
                'mount_point': '/usr/bin/nvidia-debugdump',
                'fs_type': 'xfs',
                'total': 1000,
                'used': 100,
            },
            {
                'device': '/dev/sdb1',
                'mount_point': '/data',
                'fs_type': 'xfs',
                'total': 2000,
                'used': 200,
            },
        ]

        asyncio.run(update_disk_partition(self.node, partitions))

        rows = {row.device: row for row in Node_DiskPartition.objects.filter(node=self.node)}
        assert set(rows) == {'/dev/md0p2', '/dev/sdb1'}
        assert rows['/dev/md0p2'].mount_point == '/'
        assert rows['/dev/md0p2'].total == 1000
        assert rows['/dev/sdb1'].mount_point == '/data'


class DiskPartitionDedupeTests(TransactionTestCase):
    def setUp(self):
        self.node = Node.objects.create(name='dedupe-node', token_hash='hash', token_salt='salt')
        self.base_info = Node_BaseInfo.objects.create(node=self.node)

    def test_dedupe_keeps_one_row_per_device(self):
        from src.apps.node_manager.utils.nodeUtil import dedupe_disk_partitions

        deduped = dedupe_disk_partitions([
            {'device': '/dev/md0p2', 'mount_point': '/usr/bin/nvidia-smi'},
            {'device': '/dev/md0p2', 'mount_point': '/'},
            {'device': '/dev/md0p2', 'mount_point': '/usr/bin/nvidia-debugdump'},
            {'device': '/dev/sdb1', 'mount_point': '/data'},
            {'device': '', 'mount_point': '/broken'},
        ])

        by_device = {item['device']: item['mount_point'] for item in deduped}
        assert by_device == {'/dev/md0p2': '/', '/dev/sdb1': '/data'}
