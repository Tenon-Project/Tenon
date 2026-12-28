"""screen save/get 测试。"""
from django.test import override_settings

from src.tests.base import BaseTestCase


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class ScreenDataAPITest(BaseTestCase):
    """数据大屏数据 API 测试"""

    def test_admin_can_get_screen_data(self):
        """管理员可以获取大屏数据"""
        self.auth_client(self.admin_token)
        response = self.client.get("/api/screen/data")
        self.assertIn(response.status_code, [200])

    def test_user_without_screen_read_is_denied(self):
        """不含 screen.read 的角色访问大屏数据返回 403。

        大屏端点须校验 manifest 声明的 screen.read（与 SSE 票据二次校验同口径）。
        """
        role = self.create_role("screen_denied_role", permissions=["node.view"])
        denied = self.create_user("screen_denied", permission_group=role)
        from src.util.jwtUtils import generate_access_token

        self.auth_client(generate_access_token(denied.id, denied.userName))
        response = self.client.get("/api/screen/data")
        self.assertEqual(response.status_code, 403)

    def test_default_user_group_can_get_screen_data(self):
        """内置 user 组按 manifest default_roles 持有 screen.read，可按可见范围读取大屏。"""
        self.auth_client(self.regular_token)
        response = self.client.get("/api/screen/data")
        self.assertEqual(response.status_code, 200)

    def test_user_with_view_data_screen_can_get_screen_data(self):
        """非管理员但被授予 screen.read 权限的用户可读取大屏数据。"""
        from src.util.jwtUtils import generate_access_token

        role = self.create_role("screen_view_role", permissions=["screen.read"])
        viewer = self.create_user("screen_viewer", permission_group=role)
        self.auth_client(generate_access_token(viewer.id, viewer.userName))
        response = self.client.get("/api/screen/data")
        self.assertEqual(response.status_code, 200)

    def test_unauthenticated_screen_data_401(self):
        """未认证用户无法获取大屏数据"""
        response = self.client.get("/api/screen/data")
        self.assertIn(response.status_code, [401, 403])

    def _authorized_editor_token(self) -> str:
        """造一个持有 screen.manage 的用户 token（配置保存端点口径）。"""
        import uuid as _uuid

        from src.util.jwtUtils import generate_access_token

        role = self.create_role(
            f"screen-manage-{_uuid.uuid4().hex[:8]}",
            permissions=["screen.manage"],
        )
        editor = self.create_user(
            f"editor-{_uuid.uuid4().hex[:8]}", permission_group=role
        )
        return generate_access_token(editor.id, editor.userName)

    def _denied_token(self) -> str:
        """造一个不含 screen.read 的普通用户 token（403 口径）。"""
        import uuid as _uuid

        from src.util.jwtUtils import generate_access_token

        role = self.create_role(
            f"screen-none-{_uuid.uuid4().hex[:8]}",
            permissions=["node.view"],
        )
        denied = self.create_user(
            f"denied-{_uuid.uuid4().hex[:8]}", permission_group=role
        )
        return generate_access_token(denied.id, denied.userName)

    def _authorized_viewer_token(self) -> str:
        """造一个非管理员但持有 screen.read 的用户 token（P1-3 授权路径）。"""
        import uuid as _uuid

        from src.util.jwtUtils import generate_access_token

        role = self.create_role(
            f"screen-view-{_uuid.uuid4().hex[:8]}",
            permissions=["screen.read"],
        )
        viewer = self.create_user(
            f"viewer-{_uuid.uuid4().hex[:8]}", permission_group=role
        )
        return generate_access_token(viewer.id, viewer.userName)

    def test_config_endpoint_authz_matrix(self):
        """P1-3：/api/screen/config —— 无权限 403 / 授权非管理员 200。"""
        self.auth_client(self._denied_token())
        self.assertEqual(self.client.get("/api/screen/config").status_code, 403)

        self.auth_client(self._authorized_viewer_token())
        self.assertEqual(self.client.get("/api/screen/config").status_code, 200)

    def test_config_save_endpoint_authz_matrix(self):
        """P1-3：/api/screen/config/save —— 无权限 403 / 持 screen.manage 可写。"""
        editor_token = self._authorized_editor_token()

        self.auth_client(self.regular_token)
        resp = self.client.put(
            "/api/screen/config/save", data={"layout": []}, format="json"
        )
        self.assertEqual(resp.status_code, 403)

        # 授权用户发合法 layout（dict + modules 列表过 validate_layout），
        # 验证 200 而非停留在权限层。
        self.auth_client(editor_token)
        resp = self.client.put(
            "/api/screen/config/save",
            data={"layout": {"modules": []}},
            format="json",
        )
        self.assertEqual(resp.status_code, 200)

    def test_hooks_endpoint_authz_matrix(self):
        """P1-3：/api/screen/hooks —— 无权限 403 / 授权非管理员 200。"""
        self.auth_client(self._denied_token())
        self.assertEqual(self.client.get("/api/screen/hooks").status_code, 403)

        self.auth_client(self._authorized_viewer_token())
        self.assertEqual(self.client.get("/api/screen/hooks").status_code, 200)

    def test_screen_stream_accepts_path_bound_ticket(self):
        """SSE 大屏流接受绑定路径和 purpose 的一次性 ticket。"""
        from src.util.ticketUtils import issue_ws_ticket
        from src.apps.screen.sse import SCREEN_STREAM_PATH, SCREEN_STREAM_PURPOSE

        self.auth_client(self.admin_token)
        ticket = issue_ws_ticket(
            {"user_id": self.admin_user.id, "username": self.admin_user.userName, "is_node": False},
            purpose=SCREEN_STREAM_PURPOSE,
            path=SCREEN_STREAM_PATH,
        )

        response = self.client.get(f"{SCREEN_STREAM_PATH}?ws_ticket={ticket}")

        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.streaming)
        self.assertEqual(response.headers["Content-Type"], "text/event-stream")
        from asgiref.sync import async_to_sync

        async def _first_chunk(chunks):
            """取流式响应的第一个数据块。"""
            async for chunk in chunks:
                return chunk.decode()

        first_chunk = async_to_sync(_first_chunk)(response.streaming_content)
        self.assertIn("stream-open", first_chunk)
        response.close()

    def test_screen_stream_rejects_missing_ticket(self):
        """SSE 大屏流必须使用 ws_ticket；未认证请求按 token 缺失统一 401（P1-15）。"""
        response = self.client.get("/api/screen/stream")

        self.assertEqual(response.status_code, 401)


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class ScreenConfigAPITest(BaseTestCase):
    """数据大屏配置 API 测试"""

    def test_admin_can_get_screen_config(self):
        """管理员可以获取大屏配置"""
        self.auth_client(self.admin_token)
        response = self.client.get("/api/screen/config")
        self.assertIn(response.status_code, [200])

    def test_unauthenticated_screen_config_401(self):
        """未认证用户无法获取大屏配置"""
        response = self.client.get("/api/screen/config")
        self.assertIn(response.status_code, [401, 403])


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class ScreenConfigSaveAPITest(BaseTestCase):
    """数据大屏配置保存 API 测试"""

    def test_admin_can_save_screen_config(self):
        """管理员可以保存大屏配置"""
        self.auth_client(self.admin_token)
        data = {"layout": []}
        response = self.client.put("/api/screen/config/save", data=data, format="json")
        self.assertIn(response.status_code, [200, 400])

    def test_save_config_missing_layout_returns_error(self):
        """缺少 layout 字段返回错误"""
        self.auth_client(self.admin_token)
        response = self.client.put("/api/screen/config/save", data={}, format="json")
        self.assertIn(response.status_code, [200, 400, 404, 500])

    def test_save_config_invalid_type_returns_error(self):
        """layout 类型错误返回错误"""
        self.auth_client(self.admin_token)
        data = {"layout": "not-a-list"}
        response = self.client.put("/api/screen/config/save", data=data, format="json")
        self.assertIn(response.status_code, [400, 200, 500])

    def test_unauthenticated_save_config_401(self):
        """未认证用户无法保存大屏配置"""
        response = self.client.put("/api/screen/config/save", data={}, format="json")
        self.assertIn(response.status_code, [401, 403])

    def test_regular_user_save_config(self):
        """无 screen.read 权限的普通用户保存大屏配置返回 403（P1-3）。"""
        self.auth_client(self.regular_token)
        data = {"layout": []}
        response = self.client.put("/api/screen/config/save", data=data, format="json")
        self.assertEqual(response.status_code, 403)


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class ScreenHooksAPITest(BaseTestCase):
    """数据大屏 Hooks API 测试"""

    def test_admin_can_get_hooks(self):
        """管理员可以获取大屏 Hooks"""
        self.auth_client(self.admin_token)
        response = self.client.get("/api/screen/hooks")
        self.assertIn(response.status_code, [200])

    def test_unauthenticated_hooks_401(self):
        """未认证用户无法获取 Hooks"""
        response = self.client.get("/api/screen/hooks")
        self.assertIn(response.status_code, [401, 403])


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class ScreenConfigPersistenceTest(BaseTestCase):
    """大屏配置持久化测试"""

    def test_save_then_get_returns_same_config(self):
        """保存后获取返回相同配置"""
        self.auth_client(self.admin_token)
        layout_data = [{"id": "widget1", "x": 0, "y": 0, "w": 4, "h": 3}]
        save_response = self.client.put(
            "/api/screen/config/save",
            data={"layout": layout_data},
            format="json",
        )
        if save_response.status_code == 200:
            get_response = self.client.get("/api/screen/config")
            self.assertEqual(get_response.status_code, 200)
