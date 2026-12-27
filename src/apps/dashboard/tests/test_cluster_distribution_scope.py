"""仪表盘集群分布必须按当前用户可见节点统计。

``screen_data.get_cluster_distribution`` 供大屏使用，是全局面板口径。若仪表盘
直接复用它，没有全节点权限的用户会看到「节点健康列表：共 0 台节点」与
「集群分布：2」并存——同一页两个数字互相矛盾，同时泄露了用户无权查看的
节点数量。

注意：``_request_user`` 通过 ``get_user_id_from_request`` 解析身份（测试环境
由 ``BaseTestCase`` patch 成解析 Authorization 头里的 JWT），所以请求必须带
真实 Bearer token；只设置 ``request.user`` 不会被读取，会让用例在「空 = 空」
的假绿状态下通过。
"""
from __future__ import annotations

from django.db import connection
from django.test import RequestFactory
from django.test.utils import CaptureQueriesContext

from src.tests.base import BaseTestCase


class ClusterDistributionScopeTests(BaseTestCase):
    """集群分布的数据范围跟随当前用户可见节点。"""

    def _payload(self, token: str) -> dict:
        """使用携带认证令牌的合成请求调用 ``cluster_distribution``。

        Args:
            token: 请求用户的 Bearer JWT 令牌。

        Returns:
            ``cluster_distribution`` 返回的字典负载。
        """
        from src.apps.dashboard.modules.sources import cluster_distribution

        request = RequestFactory().get(
            '/api/dashboard/data', HTTP_AUTHORIZATION=f'Bearer {token}',
        )
        return cluster_distribution(request, {'limit': 10}, {})

    def test_user_without_node_access_sees_zero(self) -> None:
        """无节点权限也无归属的用户看不到任何节点数量。"""
        self.create_node(name='scope-node-a')
        self.create_node(name='scope-node-b')

        payload = self._payload(self.regular_token)

        self.assertEqual(sum(int(item['count']) for item in payload['items']), 0)
        self.assertEqual(payload['summary']['total'], 0)

    def test_owner_only_counts_owned_nodes(self) -> None:
        """节点归属用户可见自己的节点，中心总数与可见集合一致。"""
        from src.apps.node_manager.dashboard import _visible_nodes

        self.create_node(name='owned-node-a', creator=self.regular_user)
        self.create_node(name='owned-node-b', creator=self.regular_user)
        self.create_node(name='other-node-c', creator=self.admin_user)

        payload = self._payload(self.regular_token)
        expected = _visible_nodes(self.regular_user).count()

        # 分项按「组内节点数」统计，节点可多组因此分项之和可能大于总数；
        # 中心显示的总数必须等于去重后的可见节点数。
        self.assertEqual(payload['summary']['total'], expected)
        self.assertEqual(expected, 2, '前置条件：ordinary 用户应恰好看到自己创建的 2 台')

    def test_multi_group_node_is_not_double_counted_in_total(self) -> None:
        """一个节点属于两个组时，中心总数仍应是 1 台。"""
        from src.apps.group.manager.models import NodeGroupMembership

        node = self.create_node(name='multi-group-node', creator=self.regular_user)
        for name in ('multi-a', 'multi-b'):
            group = self.create_group(name)
            NodeGroupMembership.objects.create(node=node, group=group)

        payload = self._payload(self.regular_token)

        self.assertEqual(
            payload['summary']['total'],
            1,
            '节点可多组，各组求和会把同一台节点重复计入总数',
        )
        self.assertEqual(
            sorted(item['name'] for item in payload['items']),
            ['multi-a', 'multi-b'],
            '分项仍应保留每个组的归属',
        )

    def test_distribution_query_count_does_not_grow_with_group_count(self) -> None:
        """查询数不随分组数增长（分组聚合必须一条 SQL）。

        早期按组逐个 filter 的写法会产生 N+1。这里必须让当前用户确实能看到
        节点，否则分组循环体为空、测试会假绿。
        """
        from src.apps.group.manager.models import NodeGroupMembership

        group = self.create_group('query-group')
        for index in range(3):
            node = self.create_node(
                name=f'query-node-a{index}', creator=self.regular_user,
            )
            NodeGroupMembership.objects.create(node=node, group=group)

        with CaptureQueriesContext(connection) as ctx:
            payload = self._payload(self.regular_token)
        baseline = len(ctx.captured_queries)
        self.assertGreaterEqual(
            sum(int(item['count']) for item in payload['items']),
            3,
            '前置条件：当前用户必须能看到已建节点，否则该用例无意义',
        )

        for index in range(6):
            extra_group = self.create_group(f'query-group-b{index}')
            node = self.create_node(
                name=f'query-node-b{index}', creator=self.regular_user,
            )
            NodeGroupMembership.objects.create(node=node, group=extra_group)

        with CaptureQueriesContext(connection) as ctx_two:
            self._payload(self.regular_token)
        grown = len(ctx_two.captured_queries) - baseline
        # 分组从 1 个增加到 7 个。若实现是「每组一条 SQL」，增量应接近 6；
        # 实测固定开销为 2 条（与分组数无关的可见性求值），因此用「远小于
        # 分组增量」作为判据，而不是要求严格相等。
        self.assertLess(
            grown,
            3,
            f'分组数 +6 却多出 {grown} 条查询，疑似 N+1',
        )
