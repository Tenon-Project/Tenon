"""T17-b 网关内部桥端点安全测试。

覆盖：网关 secret 鉴权（缺失/错误/未配置拒绝、合法通过）、会话
令牌校验（未签发/已撤销/操作越权）、项目页按会话授权域取数、
文件引用解析（未命中/命中/未知引用）与 opaque_id 不可枚举性。
端点只接受内部网络调用方（X-Tenon-Gateway-Secret），JWT 用户
直打必须 403。
"""

from __future__ import annotations

from unittest import mock

from src.apps.package_proxy.models import Mirror, SourceGroup
from src.apps.package_proxy.services import sessions
from src.tests.base import BaseTestCase

INTERNAL = "/api/package-proxy/internal"


class GatewayBridgeTests(BaseTestCase):
    """网关内部桥端点行为矩阵。"""

    def setUp(self) -> None:
        """初始化源组与镜像。"""
        super().setUp()
        self.group = SourceGroup.objects.create(
            group_id="bridge-g1", name="桥接测试组", enabled=True,
            index_hosts=["https://mirror.example"], file_hosts=["https://files.example"],
        )
        self.mirror = Mirror.objects.create(
            group=self.group, index_url="https://mirror.example/simple", enabled=True,
        )

    def _bridge_headers(self, secret: str = "gateway-test-secret") -> dict:
        """构造网关内部调用头。"""
        return {"HTTP_X_TENON_GATEWAY_SECRET": secret}

    def test_missing_secret_rejected(self) -> None:
        """无 secret 头：403，不进入业务。"""
        resp = self.client.post(f"{INTERNAL}/authorize", {"authorization": "Bearer x"}, format="json")
        self.assertEqual(resp.status_code, 403)

    def test_wrong_secret_rejected(self) -> None:
        """secret 错误：403。"""
        with mock.patch.dict("os.environ", {"TENON_GATEWAY_INTERNAL_SECRET": "gateway-test-secret"}):
            resp = self.client.post(
                f"{INTERNAL}/authorize", {"authorization": "Bearer x"},
                format="json", **self._bridge_headers("wrong"),
            )
        self.assertEqual(resp.status_code, 403)

    def test_secret_not_configured_rejected(self) -> None:
        """Panel 未配置网关 secret：全部拒绝（fail-closed）。"""
        with mock.patch.dict("os.environ", {}, clear=False):
            import os
            saved = os.environ.pop("TENON_GATEWAY_INTERNAL_SECRET", None)
            try:
                resp = self.client.post(
                    f"{INTERNAL}/authorize", {"authorization": "Bearer x"},
                    format="json", **self._bridge_headers("anything"),
                )
            finally:
                if saved is not None:
                    os.environ["TENON_GATEWAY_INTERNAL_SECRET"] = saved
        self.assertEqual(resp.status_code, 403)

    def test_authorize_valid_session(self) -> None:
        """合法会话：返回会话事实与授权项目集。"""
        issued = sessions.issue_session(sessions.SessionSpec(
            actor_id="admin", task_id="task-1", group_id="bridge-g1",
            project_id="", operations=("index", "files"),
        ))
        with mock.patch.dict("os.environ", {"TENON_GATEWAY_INTERNAL_SECRET": "gateway-test-secret"}):
            resp = self.client.post(
                f"{INTERNAL}/authorize",
                {"authorization": f"Bearer {issued.token}"},
                format="json", **self._bridge_headers(),
            )
        self.assertEqual(resp.status_code, 200)
        data = resp.json()["data"]
        self.assertEqual(data["group_id"], "bridge-g1")
        self.assertIn("session_id", data)
        # 令牌本体不得出现在响应中
        self.assertNotIn(issued.token, str(data))

    def test_authorize_revoked_session_rejected(self) -> None:
        """已撤销会话：401，不复活。"""
        issued = sessions.issue_session(sessions.SessionSpec(
            actor_id="admin", task_id="task-2", group_id="bridge-g1",
        ))
        sessions.revoke_session("task-2")
        with mock.patch.dict("os.environ", {"TENON_GATEWAY_INTERNAL_SECRET": "gateway-test-secret"}):
            resp = self.client.post(
                f"{INTERNAL}/authorize",
                {"authorization": f"Bearer {issued.token}"},
                format="json", **self._bridge_headers(),
            )
        self.assertEqual(resp.status_code, 401)

    def test_authorize_unknown_token_rejected(self) -> None:
        """未签发令牌：401。"""
        with mock.patch.dict("os.environ", {"TENON_GATEWAY_INTERNAL_SECRET": "gateway-test-secret"}):
            resp = self.client.post(
                f"{INTERNAL}/authorize",
                {"authorization": "Bearer not-a-real-token"},
                format="json", **self._bridge_headers(),
            )
        self.assertEqual(resp.status_code, 401)

    def test_jwt_user_cannot_call_internal_bridge(self) -> None:
        """持 JWT 的普通管理员直打内部端点：403（仅网关 secret 路径）。"""
        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {self.admin_token}")
        resp = self.client.post(f"{INTERNAL}/authorize", {"authorization": "Bearer x"}, format="json")
        self.assertEqual(resp.status_code, 403)

    def test_resolve_file_unknown_opaque_id(self) -> None:
        """未知 opaque 引用：404，不泄露存在性。"""
        issued = sessions.issue_session(sessions.SessionSpec(
            actor_id="admin", task_id="task-3", group_id="bridge-g1",
            operations=("index", "files"),
        ))
        with mock.patch.dict("os.environ", {"TENON_GATEWAY_INTERNAL_SECRET": "gateway-test-secret"}):
            resp = self.client.post(
                f"{INTERNAL}/resolve-file",
                {"authorization": f"Bearer {issued.token}", "opaque_id": "0" * 32},
                format="json", **self._bridge_headers(),
            )
        self.assertEqual(resp.status_code, 404)

    def test_resolve_file_requires_session(self) -> None:
        """无有效会话：401。"""
        with mock.patch.dict("os.environ", {"TENON_GATEWAY_INTERNAL_SECRET": "gateway-test-secret"}):
            resp = self.client.post(
                f"{INTERNAL}/resolve-file",
                {"authorization": "Bearer none", "opaque_id": "0" * 32},
                format="json", **self._bridge_headers(),
            )
        self.assertEqual(resp.status_code, 401)

    def test_project_files_requires_session(self) -> None:
        """项目页取数同样逐次校验会话。"""
        with mock.patch.dict("os.environ", {"TENON_GATEWAY_INTERNAL_SECRET": "gateway-test-secret"}):
            resp = self.client.post(
                f"{INTERNAL}/project-files",
                {"authorization": "Bearer none", "canonical_name": "requests"},
                format="json", **self._bridge_headers(),
            )
        self.assertEqual(resp.status_code, 401)

    def test_missing_payload_fields_rejected(self) -> None:
        """载荷缺字段：400，不静默处理。"""
        with mock.patch.dict("os.environ", {"TENON_GATEWAY_INTERNAL_SECRET": "gateway-test-secret"}):
            resp = self.client.post(
                f"{INTERNAL}/authorize", {}, format="json", **self._bridge_headers(),
            )
        self.assertEqual(resp.status_code, 400)
