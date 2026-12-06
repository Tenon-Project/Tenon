"""0067 迁移测试：建新唯一约束前必须先收敛历史重复预留。

旧约束只覆盖 ``state='active'``，所以历史上同一槽位可能存在 ``active`` 与
``violated`` 两条（上一版 ``create_reservation`` 没有存在性检查，超限行不
占槽就能再建一条）。本用例在 0066 的库形状上真实插入这两条，再执行真正的
``migrate`` 到最新，断言迁移不再 ``IntegrityError``，且最终只剩一条未释放行。
"""
from __future__ import annotations

import uuid

from django.db import connection
from django.db.migrations.executor import MigrationExecutor
from django.test import TransactionTestCase
from django.utils import timezone

_TARGET_0066: list[tuple[str, str]] = [
    ("node_manager", "0066_nodestorageconfig_applied_change_at"),
]
_SLOT: dict[str, str] = {
    "mount_point": "/mnt/data",
    "owner_plugin": "training",
    "owner_ref": "job-1",
}


class StorageMigration0067Tests(TransactionTestCase):
    """校验 0067 迁移能收敛同槽重复未释放预留。"""

    def test_duplicate_unreleased_rows_are_collapsed_before_unique_constraint(self) -> None:
        """同槽 active + violated 两条历史数据，迁移到最新后只留 active 一条。"""
        latest_leaf_nodes = MigrationExecutor(connection).loader.graph.leaf_nodes()
        executor = MigrationExecutor(connection)
        try:
            executor.migrate(_TARGET_0066)
            historical_apps = executor.loader.project_state(_TARGET_0066).apps
            HistoricalNode = historical_apps.get_model("node_manager", "Node")
            HistoricalReservation = historical_apps.get_model(
                "node_manager", "NodeStorageReservation"
            )

            node = HistoricalNode.objects.create(
                uuid=uuid.uuid4(),
                name="migration-0067-node",
                token_hash="migration-0067-token-hash",
                token_salt="migration-0067-token-salt",
            )
            HistoricalReservation.objects.create(
                node=node,
                reserved_bytes=1024,
                state="active",
                **_SLOT,
            )
            # 旧约束不管 violated，所以这一步在 0066 上是合法的。
            HistoricalReservation.objects.create(
                node=node,
                reserved_bytes=2048,
                state="violated",
                **_SLOT,
            )

            # 迁移失败会从这里抛出 IntegrityError —— 这正是回归点。
            MigrationExecutor(connection).migrate(latest_leaf_nodes)

            from src.apps.node_manager.models import Node, NodeStorageReservation

            current_node = Node.objects.get(name="migration-0067-node")
            unreleased = NodeStorageReservation.objects.filter(
                node=current_node, state__in=("active", "violated")
            )
            self.assertEqual(unreleased.count(), 1)
            survivor = unreleased.get()
            self.assertEqual(survivor.state, "active")
            self.assertEqual(survivor.reserved_bytes, 1024)
        finally:
            # 必须用「新建的」executor 恢复最新 schema：上面那个 executor 的
            # loader 状态已停在 0066，复用它会静默把旧 schema 留给同进程后续
            # 测试。
            MigrationExecutor(connection).migrate(latest_leaf_nodes)

    def test_multiple_violated_rows_keep_latest_and_released_rows_vacate_slot(self) -> None:
        """多 violated 无 active 时赢家必须确定，released 行必须让出槽位键。

        回归来源（Codex 第 36 轮 MAJOR-6）：
        1. 原去重 ``rows[0]`` 依赖数据库返回顺序——没有 active 时"谁活下来"
           在 PostgreSQL/SQLite/OceanBase 上各不相同；
        2. 新唯一约束是**无条件**的（OceanBase 不支持 partial index，条件
           唯一会被 Django MySQL 后端静默丢弃），历史 released 行若不让出
           ``owner_ref`` 槽位键，同 owner_ref 的新预留会撞唯一约束。
        """
        latest_leaf_nodes = MigrationExecutor(connection).loader.graph.leaf_nodes()
        executor = MigrationExecutor(connection)
        try:
            executor.migrate(_TARGET_0066)
            historical_apps = executor.loader.project_state(_TARGET_0066).apps
            HistoricalNode = historical_apps.get_model("node_manager", "Node")
            HistoricalReservation = historical_apps.get_model(
                "node_manager", "NodeStorageReservation"
            )

            node = HistoricalNode.objects.create(
                uuid=uuid.uuid4(),
                name="migration-0067-multi-node",
                token_hash="migration-0067-multi-hash",
                token_salt="migration-0067-multi-salt",
            )
            # **同槽**三条 violated（四元组一致，只有主键与创建时间不同）：
            # 旧约束只管 active，这在 0066 上合法；最晚创建的必须活下来。
            base_time = timezone.now() - timezone.timedelta(hours=4)
            for index in range(3):
                row = HistoricalReservation.objects.create(
                    node=node,
                    reserved_bytes=1024 * (index + 1),
                    state="violated",
                    mount_point="/mnt/multi",
                    owner_plugin="training",
                    owner_ref="job-multi",
                )
                # auto_now_add 由 ORM 管不了 create 的显式值，按主键回填。
                HistoricalReservation.objects.filter(
                    reservation_id=row.reservation_id,
                ).update(created_at=base_time + timezone.timedelta(hours=index))
            # 一条已释放的行：owner_ref 必须被改写成哨兵值（让出槽位键）。
            HistoricalReservation.objects.create(
                node=node,
                reserved_bytes=64,
                state="released",
                mount_point="/mnt/multi",
                owner_plugin="training",
                owner_ref="job-old",
            )

            MigrationExecutor(connection).migrate(latest_leaf_nodes)

            from src.apps.node_manager.models import Node, NodeStorageReservation

            current_node = Node.objects.get(name="migration-0067-multi-node")
            # 无 active：三条全部转 released 且让出槽位键（owner_ref 变哨兵值）。
            survivors = NodeStorageReservation.objects.filter(
                node=current_node,
                owner_ref__startswith="__released__",
                mount_point="/mnt/multi",
                owner_plugin="training",
                reserved_bytes__in=(1024, 2048, 3072),
            )
            self.assertEqual(survivors.count(), 3, "三条都应转 released 并改写 owner_ref")
            latest = survivors.get(reserved_bytes=3072)
            self.assertEqual(latest.state, "released", "活下来的最新一条也转 released")
            # 历史 job-old 行同样改写为哨兵值（哨兵含 reservation_id，无法
            # 按原名找，用 reserved_bytes=64 定位），同 owner_ref 新预留可建
            # 进去（无条件唯一约束下不再撞键）。
            old_row = NodeStorageReservation.objects.get(
                node=current_node,
                reserved_bytes=64,
            )
            self.assertEqual(old_row.state, "released")
            self.assertTrue(old_row.owner_ref.startswith("__released__:"))
            NodeStorageReservation.objects.create(
                node=current_node,
                reserved_bytes=4096,
                state="active",
                mount_point="/mnt/multi",
                owner_plugin="training",
                owner_ref="job-old",
            )
        finally:
            MigrationExecutor(connection).migrate(latest_leaf_nodes)
