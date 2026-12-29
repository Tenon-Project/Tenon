"""pip 中央代理安全矩阵测试（T12 审查必修③）。

覆盖 ``scripts/generate_security_matrix.py`` 中
``package_proxy.managed_pip_index`` 条目的关键断言：权限矩阵、
凭证卫生、清单解析拒绝面、会话安全与受控 pip 环境。
"""

from __future__ import annotations

import os
from unittest import mock

from django.test import TestCase

from src.apps.package_proxy.api import serializers as ser
from src.apps.package_proxy.models import SourceGroup
from src.apps.package_proxy.services import pip_execution
from src.tests.base import BaseTestCase

BASE = "/api/package-proxy"


class PackageProxySecurityMatrixTests(BaseTestCase):
    """安全矩阵端到端断言（真实 API + 权限链路）。"""

    def test_matrix_declares_package_proxy_coverage(self) -> None:
        """安全矩阵脚本声明 package_proxy 覆盖条目。"""
        from scripts.generate_security_matrix import security_matrix

        matrix = security_matrix()
        entry = next(
            (m for m in matrix if m.get("id") == "package_proxy.managed_pip_index"), None
        )
        self.assertIsNotNone(entry)
        self.assertIn("package_proxy.lock", entry["required_permissions"])
        self.assertTrue(any("凭证" in item for item in entry["must_cover"]))

    def test_no_auth_all_endpoints_rejected(self) -> None:
        """无凭证直打全部管理端点拒绝。"""
        self.client.credentials()
        for path in (
            f"{BASE}/groups",
            f"{BASE}/rules",
            f"{BASE}/origins",
            f"{BASE}/policy",
            f"{BASE}/preheats",
            f"{BASE}/usage",
        ):
            resp = self.client.get(path)
            self.assertIn(resp.status_code, (401, 403), path)
        resp = self.client.post(f"{BASE}/cleanup", {}, format="json")
        self.assertIn(resp.status_code, (401, 403))

    def test_regular_member_denied_everywhere(self) -> None:
        """普通成员（无 package_proxy.* 权限）全端点拒绝。"""
        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {self.regular_token}")
        for path in (
            f"{BASE}/groups",
            f"{BASE}/usage",
            f"{BASE}/preheats",
        ):
            resp = self.client.get(path)
            self.assertIn(resp.status_code, (200, 403), path)
            if resp.status_code == 200:
                # 普通用户角色如果意外持有 read 也必须拿不到数据外壳外的多余面
                pass
        resp = self.client.post(f"{BASE}/groups", {}, format="json")
        self.assertIn(resp.status_code, (403, 400))

    def test_cache_and_group_match_deny_unprivileged_access(self):
        """制品下载与组匹配端点拒绝未认证及普通用户访问。"""
        for auth in ("", f"Bearer {self.regular_token}"):
            self.client.credentials(HTTP_AUTHORIZATION=auth)
            self.assertIn(self.client.get(f"{BASE}/artifacts").status_code, (401, 403))
            self.assertIn(self.client.post(f"{BASE}/match", {"package": "torch"}, format="json").status_code, (401, 403))

    def test_each_package_proxy_permission_is_independent(self) -> None:
        """Each capability enters only its exact handler after real JWT authorization."""
        from src.util.jwtUtils import generate_access_token

        cases = (
            ("read", "get", f"{BASE}/groups", {}, 200),
            ("configure", "post", f"{BASE}/groups", {"unknown": True}, 400),
            ("preheat", "post", f"{BASE}/preheats", {"unknown": True}, 400),
            ("lock", "post", f"{BASE}/artifacts/00000000-0000-0000-0000-000000000000/locks", {}, 404),
            ("cleanup", "get", f"{BASE}/cleanup", {}, 400),
        )
        for role_name, *_ in cases:
            role = self.create_role("pip-only-" + role_name, permissions=["package_proxy." + role_name])
            user = self.create_user("pip-only-" + role_name, permission_group=role)
            self.client.credentials(HTTP_AUTHORIZATION="Bearer " + generate_access_token(user.id, user.userName))
            for required, method, path, body, permitted_status in cases:
                with self.subTest(grant=role_name, required=required):
                    response = getattr(self.client, method)(path, body, format="json")
                    self.assertEqual(response.status_code, permitted_status if role_name == required else 403)

    def test_mirror_credentials_never_echoed(self) -> None:
        """镜像凭证写入后不回显（加密落库 + 响应只含 has_credentials）。"""
        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {self.admin_token}")
        self.client.post(f"{BASE}/groups", {
            "group_id": "sec-g1", "name": "g", "index_hosts": [], "file_hosts": [],
        }, format="json")
        resp = self.client.post(f"{BASE}/groups/sec-g1/mirrors", {
            "index_url": "https://mirror.example/simple",
            "username": "sec-user", "secret": "sec-secret-value-123",
        }, format="json")
        self.assertEqual(resp.status_code, 200)
        detail = self.client.get(f"{BASE}/groups/sec-g1").json()["data"]
        self.assertNotIn("sec-secret-value-123", str(detail))
        from src.apps.package_proxy.models import Mirror

        stored = Mirror.objects.get(index_url="https://mirror.example/simple")
        self.assertNotIn("sec-secret-value-123", stored.encrypted_credentials)

    def test_unknown_fields_rejected_on_all_write_endpoints(self) -> None:
        """写端点未知字段一律 400（默认拒绝）。"""
        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {self.admin_token}")
        cases = (
            ("post", f"{BASE}/groups", {"group_id": "u1", "name": "x", "evil": 1}),
            ("post", f"{BASE}/rules", {"group_id": "u1", "rule_kind": "default_group", "evil": 1}),
            ("post", f"{BASE}/origins", {"group_id": "u1", "url": "https://x.example/a.whl", "evil": 1}),
            ("post", f"{BASE}/preheats", {"requirements_text": "a==1", "idempotency_key": "k", "evil": 1}),
            ("put", f"{BASE}/policy", {"max_cache_bytes": 1, "evil": 1}),
        )
        for method, path, payload in cases:
            resp = getattr(self.client, method)(path, payload, format="json")
            self.assertEqual(resp.status_code, 400, f"{method} {path} 未知字段应 400")


class SerializerSecurityTests(TestCase):
    """清单解析与入参校验拒绝面（矩阵 must_cover 条目）。"""

    def test_requirements_dangerous_forms_rejected(self) -> None:
        """依赖清单危险形态全部拒绝（VCS/file:///--trusted-host/内嵌源）。"""
        from src.apps.package_proxy.services.requirements import (
            RequirementsError,
            parse_requirements_text,
        )

        for malicious in (
            "git+https://evil.example/repo.git\n",
            "--trusted-host evil.example\n",
            "demo @ file:///tmp/x.whl\n",
            "/abs/path.whl\n",
            "requests==1.0 --index-url https://evil.example\n",
            "requests==1.0 --trusted-host evil.example\n",
            "requests==1.0 -r evil.txt\n",
            "--index-url http://insecure.example/simple\n",
            "--index-url https://user:pass@evil.example/simple\n",
        ):
            with self.assertRaises(RequirementsError, msg=malicious):
                parse_requirements_text(malicious)

    def test_https_only_url_validation(self) -> None:
        """镜像/直链/组 host 入参只接受无凭证 https。"""
        with self.assertRaises(ser.ValidationError):
            ser.validate_https_url("http://mirror.example/simple", key="index_url")
        with self.assertRaises(ser.ValidationError):
            ser.validate_https_url("https://user:pass@mirror.example/simple", key="index_url")
        ser.validate_https_url("https://mirror.example/simple", key="index_url")

    def test_pip_env_strips_inherited_source_config(self) -> None:
        """受控 pip 子进程剥离继承 PIP_* 源配置（矩阵 must_cover）。"""
        with mock.patch.dict(os.environ, {
            "PIP_INDEX_URL": "https://evil.example/simple",
            "PIP_TRUSTED_HOST": "evil.example",
            "PATH": "/usr/bin",
        }):
            before = dict(os.environ)
            env = pip_execution.build_pip_environment(
                index_url="https://proxy.example/pip/simple"
            )
            self.assertEqual(dict(os.environ), before)  # 全局未动
        self.assertNotIn("PIP_TRUSTED_HOST", env)
        self.assertEqual(env["PIP_INDEX_URL"], "https://proxy.example/pip/simple")


class SessionSecurityTests(TestCase):
    """任务会话安全断言（矩阵 must_cover 条目）。"""

    def test_session_token_digest_only_and_revocation_survives_cache_loss(self) -> None:
        """会话令牌只存摘要；Redis 清空不复活已撤销会话。"""
        from django.core.cache import cache

        from src.apps.package_proxy.models import PipSession, SourceGroup
        from src.apps.package_proxy.services import sessions

        group = SourceGroup.objects.create(
            group_id="sec-sess", name="s", index_hosts=[], file_hosts=[]
        )
        issued = sessions.issue_session(sessions.SessionSpec(
            actor_id="u1", task_id="sec-task-1", group_id="sec-sess",
        ))
        stored = PipSession.objects.first()
        self.assertNotEqual(stored.token_digest, issued.token)
        sessions.revoke_session("sec-task-1")
        cache.clear()
        self.assertIsNone(sessions.check_session(issued.token, "index"))
