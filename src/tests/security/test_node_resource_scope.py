"""节点维度资源的作用域与权限回归测试（C-3 / H-5）。

覆盖终端录像回放整套端点与节点事件/告警配置端点：
- 无节点可见性的普通用户不得枚举节点、用户、会话，也不得下载录屏；
- 终端录像是只读审计数据：``viewAudit`` + ``viewAllNode`` 的审计角色可读任意
  可见节点（与节点列表口径一致），不再出现「树里看得到、点进去 403」的断链；
- 事件详情按事件所属节点判定，告警配置读写同样校验节点归属（操作口径）。
"""
from types import SimpleNamespace

import pytest

from src.apps.node_manager.models import Node, Node_Event
from src.apps.user_manager.models import User
from src.tests.security.fixtures import (
    create_security_fixtures,
    grant_user_codes,
    set_group_codes,
)


def _fake_request(user, validated=None, query=None):
    """构造仅含权限判定所需字段的最小 DRF 请求替身。"""
    return SimpleNamespace(
        jwt_payload=None,
        principal=SimpleNamespace(user_id=user.id),
        validated_data=validated or {},
        validated_query_params=query or {},
        query_params=query or {},
        META={},
    )


def _create_node(name: str, creator=None) -> Node:
    """创建一个带占位凭据哈希的节点。"""
    return Node.objects.create(
        name=name,
        token_hash=f"{name}-token-hash",
        token_salt=f"{name}-token-salt",
        creator=creator,
    )


def _create_auditor() -> User:
    """创建只读审计角色（viewAudit + viewAllNode）的用户。"""
    from src.util.passwordUtils import encrypt_password

    hashed, salt = encrypt_password("TestPass123!")
    user, _ = User.objects.get_or_create(
        userName="sec_audit_reader",
        defaults={
            "realName": "Audit Reader",
            "email": "audit_reader@test.local",
            "password": hashed,
            "passwordSalt": salt,
            "isNewUser": False,
        },
    )
    group = grant_user_codes(
        user,
        "viewAudit",
        "viewAllNode",
        group_key="audit_reader_role",
        group_name="audit_reader_role",
    )
    set_group_codes(group, "viewAudit", "viewAllNode")
    return user


@pytest.mark.security
@pytest.mark.django_db
class TestTerminalRecordNodeScope:
    """终端录像端点必须同时校验权限与节点归属。"""

    def setup_method(self):
        """准备普通用户、超管及其各自的节点归属关系。"""
        users, groups = create_security_fixtures()
        self.users = users
        self.groups = groups
        self.owner = users["sec_super_admin"]
        self.ordinary = users["sec_ordinary_user"]
        self.owned_node = _create_node("scope-owned-node", creator=self.owner)
        self.foreign_node = _create_node("scope-foreign-node", creator=self.users["sec_node_viewer"])

    def test_ordinary_user_cannot_list_users_of_foreign_node(self):
        """普通用户不得枚举无关节点上的终端用户。"""
        from src.apps.node_manager.api import terminal_record

        response = terminal_record.load_terminal_user_list.__wrapped__(
            _fake_request(self.ordinary, query={"node_uuid": str(self.foreign_node.uuid)}),
        )

        assert response.status_code == 403, response.data
        assert response.data["code"] == "PERMISSION_DENIED"

    def test_ordinary_user_cannot_list_sessions_of_foreign_node(self):
        """普通用户不得枚举无关节点上的终端会话。"""
        from src.apps.node_manager.api import terminal_record

        response = terminal_record.load_terminal_session_list.__wrapped__(
            _fake_request(
                self.ordinary,
                query={"node_uuid": str(self.foreign_node.uuid), "user_id": str(self.owner.id)},
            ),
        )

        assert response.status_code == 403, response.data

    def test_ordinary_user_cannot_download_session_record(self):
        """普通用户不得下载无关节点的会话录像。"""
        from src.apps.node_manager.api import terminal_record

        response = terminal_record.load_terminal_session_record.__wrapped__(
            _fake_request(
                self.ordinary,
                query={
                    "node_uuid": str(self.foreign_node.uuid),
                    "session_uuid": "11111111-1111-1111-1111-111111111111",
                },
            ),
        )

        assert response.status_code == 403, response.data

    def test_ordinary_user_cannot_read_session_cast(self):
        """普通用户不得读取无关节点的会话回放流。"""
        from src.apps.node_manager.api import terminal_record

        response = terminal_record.get_session_cast.__wrapped__(
            _fake_request(
                self.ordinary,
                query={"node_uuid": str(self.foreign_node.uuid)},
            ),
            session_uuid="11111111-1111-1111-1111-111111111111",
        )

        assert response.status_code == 403, response.data

    def test_owner_can_list_nodes_visible_to_self(self):
        """节点创建者可列出自己可见的节点。"""
        from src.apps.node_manager.api import terminal_record

        response = terminal_record.load_node_list.__wrapped__(_fake_request(self.owner))

        assert response.data["status"] == 1
        node_ids = {item["id"] for item in response.data["data"]}
        assert self.owned_node.uuid in node_ids

    def test_auditor_with_view_all_node_can_read_foreign_node(self):
        """viewAudit + viewAllNode 的审计角色可读任意可见节点（与节点树口径一致）。"""
        from src.apps.node_manager.api import terminal_record

        auditor = _create_auditor()
        listing = terminal_record.load_node_list.__wrapped__(_fake_request(auditor))
        node_ids = {item["id"] for item in listing.data["data"]}
        assert self.foreign_node.uuid in node_ids

        users_resp = terminal_record.load_terminal_user_list.__wrapped__(
            _fake_request(auditor, query={"node_uuid": str(self.foreign_node.uuid)}),
        )
        assert users_resp.data["status"] == 1

        sessions_resp = terminal_record.load_terminal_session_list.__wrapped__(
            _fake_request(
                auditor,
                query={"node_uuid": str(self.foreign_node.uuid), "user_id": str(self.owner.id)},
            ),
        )
        assert sessions_resp.data["status"] == 1

    def test_view_audit_only_without_node_visibility_is_denied(self):
        """只有 viewAudit、无任何节点可见性的用户仍被拒绝。"""
        from src.apps.node_manager.api import terminal_record
        from src.apps.user_manager.models import User
        from src.util.passwordUtils import encrypt_password

        hashed, salt = encrypt_password("TestPass123!")
        user, _ = User.objects.get_or_create(
            userName="sec_audit_only",
            defaults={
                "realName": "Audit Only",
                "email": "audit_only@test.local",
                "password": hashed,
                "passwordSalt": salt,
                "isNewUser": False,
            },
        )
        group = grant_user_codes(
            user,
            "viewAudit",
            group_key="audit_only_role",
            group_name="audit_only_role",
        )
        set_group_codes(group, "viewAudit")

        response = terminal_record.load_terminal_user_list.__wrapped__(
            _fake_request(user, query={"node_uuid": str(self.foreign_node.uuid)}),
        )

        assert response.status_code == 403, response.data

    def test_unknown_node_returns_404(self):
        """节点不存在时返回 404 而不是权限错误。"""
        from src.apps.node_manager.api import terminal_record

        response = terminal_record.load_terminal_user_list.__wrapped__(
            _fake_request(self.owner, query={"node_uuid": "00000000-0000-0000-0000-0000000000ff"}),
        )

        assert response.status_code == 404


@pytest.mark.security
@pytest.mark.django_db
class TestNodeEventAndAlarmScope:
    """节点事件与告警配置端点必须校验节点归属。"""

    def setup_method(self):
        """准备事件所属节点、普通用户与一条 Warning 级事件。"""
        users, _ = create_security_fixtures()
        self.users = users
        self.owner = users["sec_super_admin"]
        self.ordinary = users["sec_ordinary_user"]
        self.foreign_node = _create_node("event-foreign-node", creator=self.owner)
        self.event = Node_Event.objects.create(
            node=self.foreign_node,
            type="cpu_high",
            description="CPU 使用率过高",
            level="Warning",
        )

    def test_ordinary_user_cannot_list_foreign_node_events(self):
        """普通用户不得列出无关节点的事件。"""
        from src.apps.node_manager.api import node_event

        response = node_event.get_node_events(
            _fake_request(self.ordinary),
            node_uuid=str(self.foreign_node.uuid),
        )

        assert response.status_code == 403, response.data
        assert response.data["code"] == "PERMISSION_DENIED"

    def test_ordinary_user_cannot_read_foreign_event_detail(self):
        """普通用户不得读取无关节点的事件详情。"""
        from src.apps.node_manager.api import node_event

        response = node_event.get_event_info(
            _fake_request(self.ordinary),
            event_id=self.event.id,
        )

        assert response.status_code == 403, response.data

    def test_ordinary_user_cannot_read_foreign_alarm_setting(self):
        """普通用户不得读取无关节点的告警配置。"""
        from src.apps.node_manager.api import node_info

        response = node_info.get_alarm_setting(
            _fake_request(self.ordinary),
            node_uuid=str(self.foreign_node.uuid),
        )

        assert response.status_code == 403, response.data

    def test_owner_with_edit_permission_cannot_write_foreign_alarm_setting(self):
        """拥有 editNode 的受限用户仍不能改写无关节点的告警规则。"""
        from src.apps.node_manager.api import node_info

        limited = self.users["sec_admin_limited"]
        response = node_info.save_alarm_setting(
            _fake_request(limited, validated={
                "node_uuid": str(self.foreign_node.uuid),
                "setting": {"cpu_usage": {"enabled": True, "threshold": 90}},
            }),
            node_uuid=str(self.foreign_node.uuid),
        )

        assert response.status_code == 403, response.data

    def test_node_owner_can_read_event_detail(self):
        """节点归属者可读取该节点的事件详情。"""
        from src.apps.node_manager.api import node_event

        response = node_event.get_event_info(
            _fake_request(self.owner),
            event_id=self.event.id,
        )

        assert response.data["status"] == 1
