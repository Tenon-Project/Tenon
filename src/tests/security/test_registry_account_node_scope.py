"""Docker 私库凭据跨节点 IDOR 回归（H-4）。

``resolve_registry_auth_by_account_id`` 在传入目标节点时必须只匹配全局账户
或绑定该节点的专属账户，禁止把其他节点的私库明文凭据下发给当前节点。
"""
import pytest

from src.apps.container_image.api import registry_account_manager
from src.apps.container_image.models import DockerRegistryAccount
from src.apps.node_manager.models import Node


def _create_node(name: str) -> Node:
    return Node.objects.create(
        name=name,
        token_hash=f"{name}-hash",
        token_salt=f"{name}-salt",
    )


def _create_account(name: str, scope: str, node: Node | None = None) -> DockerRegistryAccount:
    return DockerRegistryAccount.objects.create(
        name=name,
        registry_url=f"{name}.example.com",
        scope=scope,
        node=node,
        auth_enabled=True,
        status="active",
        username="robot",
        encrypted_password="",
    )


@pytest.mark.security
@pytest.mark.django_db
class TestRegistryAccountNodeScope:
    """仓库账户解析必须按节点作用域收窄。"""

    def setup_method(self):
        self.node_a = _create_node("registry-node-a")
        self.node_b = _create_node("registry-node-b")
        self.global_account = _create_account("global-account", "global")
        self.node_a_account = _create_account("node-a-account", "node", self.node_a)
        self.node_b_account = _create_account("node-b-account", "node", self.node_b)
        # 避免真实解密：凭据解析只用于证明作用域过滤生效。
        self._orig_get_auth = registry_account_manager._get_registry_auth_config

        def _fake_auth(account):
            return {"username": account.username, "password": "secret", "serveraddress": account.registry_url}

        registry_account_manager._get_registry_auth_config = _fake_auth

    def teardown_method(self):
        registry_account_manager._get_registry_auth_config = self._orig_get_auth

    def test_global_account_is_available_to_any_node(self):
        auth = registry_account_manager.resolve_registry_auth_by_account_id(
            self.global_account.id, node_uuid=str(self.node_a.uuid)
        )

        assert auth is not None
        assert auth["username"] == "robot"

    def test_node_account_is_available_to_its_own_node(self):
        auth = registry_account_manager.resolve_registry_auth_by_account_id(
            self.node_a_account.id, node_uuid=str(self.node_a.uuid)
        )

        assert auth is not None

    def test_node_account_is_rejected_for_other_node(self):
        auth = registry_account_manager.resolve_registry_auth_by_account_id(
            self.node_b_account.id, node_uuid=str(self.node_a.uuid)
        )

        assert auth is None

    def test_without_node_scope_keeps_legacy_lookup(self):
        """未传 node_uuid 的调用方行为保持不变（兼容旧调用点）。"""
        auth = registry_account_manager.resolve_registry_auth_by_account_id(
            self.node_b_account.id
        )

        assert auth is not None
