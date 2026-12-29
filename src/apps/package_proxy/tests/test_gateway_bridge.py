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

    # ---- 冷缓存与在线回源写缓存（T18 返工新增） ----

    def _issued_files_session(self, task: str):
        """签发带 files 操作的会话并返回令牌。"""
        issued = sessions.issue_session(sessions.SessionSpec(
            actor_id="admin", task_id=task, group_id="bridge-g1",
            operations=("index", "files"),
        ))
        return issued

    def test_cold_reference_ensured_from_upstream(self) -> None:
        """冷缓存引用无登记：按上游项目页自动登记 Artifact 不再 404。"""
        import hashlib

        from src.apps.package_proxy.models import Artifact, ProjectSnapshot
        from src.apps.package_proxy.services import catalog as catalog_svc

        issued = self._issued_files_session("task-cold")
        snapshot = catalog_svc.ensure_snapshot(self.group, "demo")
        # 引用公式与网关一致：sha256(canonical \x00 filename) 前 32 hex
        opaque = hashlib.sha256(b"demo\x00demo-1.0-py3-none-any.whl").hexdigest()[:32]
        fake_page = mock.MagicMock()
        fake_entry = mock.MagicMock()
        fake_entry.filename = "demo-1.0-py3-none-any.whl"
        fake_entry.url = "https://files.example/demo/demo-1.0-py3-none-any.whl"
        fake_entry.hashes = {"sha256": "b" * 64}
        fake_page.files = (fake_entry,)
        fake_fetch = mock.MagicMock()
        fake_fetch.page = fake_page
        with mock.patch.dict("os.environ", {"TENON_GATEWAY_INTERNAL_SECRET": "gateway-test-secret"}), mock.patch(
            "src.apps.package_proxy.services.upstream.fetch_project_page",
            return_value=fake_fetch,
        ), mock.patch(
            "src.apps.package_proxy.services.health.select_mirror",
            return_value=self.mirror,
        ), self.settings(S3={"ENDPOINT": ""}):
            fake_entry.requires_python = ""
            fake_entry.yanked = False
            fake_entry.yanked_reason = ""
            from src.apps.package_proxy.tasks import handle_index
            with mock.patch("src.apps.workers.task_queue.TaskQueue.enqueue") as enqueue:
                with self.captureOnCommitCallbacks(execute=True):
                    queued = self.client.post(
                        f"{INTERNAL}/project-files", {"authorization": f"Bearer {issued.token}", "canonical_name": "demo"},
                        format="json", **self._bridge_headers(),
                    )
            self.assertTrue(queued.json()["data"]["pending"])
            enqueue.assert_called_once()
            self.assertEqual(handle_index(enqueue.call_args.args[2]), {"count": 1})
            page = self.client.post(
                f"{INTERNAL}/project-files", {"authorization": f"Bearer {issued.token}", "canonical_name": "demo"},
                format="json", **self._bridge_headers(),
            )
            self.assertEqual(page.status_code, 200)
            resp = self.client.post(
                f"{INTERNAL}/resolve-file",
                {"authorization": f"Bearer {issued.token}", "opaque_id": opaque},
                format="json", **self._bridge_headers(),
            )
        # 无同步回源（mock 掉网络）时应返回转发决策：source_url 来自上游登记
        self.assertEqual(resp.status_code, 200)
        data = resp.json()["data"]
        self.assertFalse(data["cached"])
        self.assertEqual(data["source_url"], "https://files.example/demo/demo-1.0-py3-none-any.whl")
        # 冷引用已物化为登记
        self.assertTrue(
            Artifact.objects.filter(
                snapshot__canonical_name="demo", original_filename="demo-1.0-py3-none-any.whl"
            ).exists()
        )

    def test_evicted_file_reuses_existing_index_link(self):
        """已逐出文件复用既有索引链接重新解析。"""
        import hashlib
        from src.apps.package_proxy.models import Artifact
        from src.apps.package_proxy.services import catalog, maintenance

        issued = self._issued_files_session("evicted")
        snapshot = catalog.ensure_snapshot(self.group, "demo")
        filename = "demo-1.0-py3-none-any.whl"
        artifact = catalog.ensure_artifact(
            snapshot, kind=Artifact.KIND_WHEEL, original_filename=filename,
            source_url="https://files.example/" + filename, sha256="c" * 64,
        )
        opaque = hashlib.sha256(("demo\x00" + filename).encode()).hexdigest()[:32]
        Artifact.objects.filter(pk=artifact.pk).update(status="ready", size_bytes=129, object_key="ready/demo")
        with mock.patch.object(maintenance.storage, "delete_artifact_object", return_value=True) as remove:
            self.assertEqual(maintenance.run_lru_cleanup(target_free_bytes=1).evicted, 1)
            remove.assert_called_once()
        artifact.refresh_from_db()
        self.assertEqual((artifact.status, artifact.size_bytes, artifact.object_key), ("missing", 0, ""))
        with mock.patch.dict("os.environ", {"TENON_GATEWAY_INTERNAL_SECRET": "gateway-test-secret"}), \
                self.settings(S3={"ENDPOINT": "objects.example", "BUCKET": "test"}), \
                mock.patch("src.apps.workers.task_queue.TaskQueue.enqueue") as enqueue:
            with self.captureOnCommitCallbacks(execute=True):
                response = self.client.post(
                    f"{INTERNAL}/resolve-file",
                    {"authorization": f"Bearer {issued.token}", "opaque_id": opaque, "filename": filename},
                    format="json", **self._bridge_headers(),
                )
            self.assertEqual(response.status_code, 200)
            self.assertIn("stream", response.json()["data"])
            enqueue.assert_called_once()
            self.assertEqual(enqueue.call_args.args[:2], ("package_download", "package_proxy:stream"))

    def test_gateway_reads_internal_objects_even_when_public_tls_is_untrusted(self):
        """公网 TLS 不受信时网关仍读内部对象（直连内部端点）。"""
        import hashlib
        from src.apps.package_proxy.services import catalog, streams

        issued = self._issued_files_session("internal-object")
        filename = "torch-2.6.0-cp312-cp312-manylinux1_x86_64.whl"
        artifact = catalog.ensure_artifact(
            catalog.ensure_snapshot(self.group, "torch"), kind="wheel", original_filename=filename,
            source_url="https://files.example/" + filename, sha256="c" * 64,
        )
        claim = catalog.claim_download(artifact, holder="worker")
        claim.attempt.available_bytes = streams.PART_SIZE
        claim.attempt.save(update_fields=["available_bytes"])
        payload = {"authorization": f"Bearer {issued.token}", "filename": filename,
                   "opaque_id": hashlib.sha256(("torch\0" + filename).encode()).hexdigest()[:32]}

        def resolve(offset=0):
            """按偏移量请求内部 resolve-file 端点并返回响应数据。"""
            response = self.client.post(f"{INTERNAL}/resolve-file", payload | {"offset": offset},
                                        format="json", **self._bridge_headers())
            self.assertEqual(response.status_code, 200)
            return response.json()["data"]

        with mock.patch.dict("os.environ", {"TENON_GATEWAY_INTERNAL_SECRET": "gateway-test-secret",
                                            "TENON_PIP_PROXY_DIRECT_DOWNLOAD": "false"}), \
                self.settings(S3={"ENDPOINT": "rustfs:9000", "BUCKET": "test"}), \
                mock.patch("src.util.s3Utils.get_s3_client") as private, \
                mock.patch("src.util.s3Utils.get_s3_presign_client") as public:
            private.return_value.presigned_get_object.return_value = "http://rustfs:9000/internal"
            public.return_value.presigned_get_object.return_value = "https://public.example/file"
            self.assertEqual(resolve()["chunk_url"], "http://rustfs:9000/internal")
            catalog.publish_artifact(artifact, generation=claim.generation, object_key="done",
                                     sha256="c" * 64, size_bytes=streams.PART_SIZE + 1)
            hit = resolve()
            self.assertNotIn("cached_url", hit)
            self.assertEqual(hit["source_url"], "http://rustfs:9000/internal")
            public.assert_not_called()
            with mock.patch.dict("os.environ", {"TENON_PIP_PROXY_DIRECT_DOWNLOAD": "true"}):
                self.assertEqual(resolve()["cached_url"], "https://public.example/file")
                self.assertEqual(resolve(streams.PART_SIZE)["cached_url"], "http://rustfs:9000/internal")

    def test_online_fill_writes_shared_cache(self) -> None:
        """在线回源写共享缓存：未命中 → 同步下载发布 → 命中决策。"""
        import hashlib

        from src.apps.package_proxy.models import Artifact
        from src.apps.package_proxy.services import catalog as catalog_svc

        issued = self._issued_files_session("task-online")
        snapshot = catalog_svc.ensure_snapshot(self.group, "demo2")
        content = b"real-wheel-bytes"
        artifact = catalog_svc.ensure_artifact(
            snapshot, kind=Artifact.KIND_WHEEL,
            original_filename="demo2-1.0-py3-none-any.whl",
            source_url="https://files.example/demo2/demo2-1.0-py3-none-any.whl",
            sha256=hashlib.sha256(content).hexdigest(),
        )
        opaque = hashlib.sha256(b"demo2\x00demo2-1.0-py3-none-any.whl").hexdigest()[:32]
        from src.apps.package_proxy.tasks import handle_stream
        from src.apps.package_proxy.services import catalog, streams
        from unittest.mock import MagicMock
        client = MagicMock()
        client.presigned_get_object.return_value = "https://objects.example/signed"
        with mock.patch.dict("os.environ", {"TENON_GATEWAY_INTERNAL_SECRET": "gateway-test-secret"}), \
                self.settings(S3={"ENDPOINT": "objects.example", "BUCKET": "test"}), \
                mock.patch("src.util.s3Utils.get_s3_client", return_value=client), \
                mock.patch("src.util.s3Utils.get_s3_presign_client", return_value=client), \
                mock.patch.object(streams, "get_s3_client", return_value=client), \
                mock.patch.object(streams, "_chunks", side_effect=lambda a, **kwargs: (part for part in (len(content), content))), \
                mock.patch.object(streams, "notify"), \
                mock.patch("src.apps.workers.task_queue.TaskQueue.enqueue") as enqueue:
            with self.captureOnCommitCallbacks(execute=True):
                first = self.client.post(
                    f"{INTERNAL}/resolve-file",
                    {"authorization": f"Bearer {issued.token}", "opaque_id": opaque},
                    format="json", **self._bridge_headers(),
                )
            self.assertIn("stream", first.json()["data"])
            enqueue.assert_called_once()
            payload = enqueue.call_args.args[2]
            if hashlib.sha256(content).hexdigest() != artifact.sha256:
                with self.assertRaises(catalog.CatalogError):
                    handle_stream(payload)
            else:
                handle_stream(payload)
            resp = self.client.post(
                f"{INTERNAL}/resolve-file",
                {"authorization": f"Bearer {issued.token}", "opaque_id": opaque},
                format="json", **self._bridge_headers(),
            )
        self.assertEqual(resp.status_code, 200)
        data = resp.json()["data"]
        self.assertTrue(data["cached"])
        artifact.refresh_from_db()
        self.assertEqual(artifact.status, Artifact.STATUS_READY)
        self.assertEqual(artifact.sha256, hashlib.sha256(content).hexdigest())

    def test_online_fill_rejects_digest_mismatch(self) -> None:
        """上游摘要不符时拒绝发布及转发。"""
        import hashlib

        from src.apps.package_proxy.models import Artifact
        from src.apps.package_proxy.services import catalog as catalog_svc

        issued = self._issued_files_session("task-online-bad")
        snapshot = catalog_svc.ensure_snapshot(self.group, "demo3")
        content = b"tampered-or-wrong-content"
        artifact = catalog_svc.ensure_artifact(
            snapshot, kind=Artifact.KIND_WHEEL,
            original_filename="demo3-1.0-py3-none-any.whl",
            source_url="https://files.example/demo3/demo3-1.0-py3-none-any.whl",
            sha256="d" * 64,  # 与真实内容摘要不符
        )
        opaque = hashlib.sha256(b"demo3\x00demo3-1.0-py3-none-any.whl").hexdigest()[:32]
        from src.apps.package_proxy.tasks import handle_stream
        from src.apps.package_proxy.services import catalog, streams
        from unittest.mock import MagicMock
        client = MagicMock()
        client.presigned_get_object.return_value = "https://objects.example/signed"
        with mock.patch.dict("os.environ", {"TENON_GATEWAY_INTERNAL_SECRET": "gateway-test-secret"}), \
                self.settings(S3={"ENDPOINT": "objects.example", "BUCKET": "test"}), \
                mock.patch("src.util.s3Utils.get_s3_presign_client", return_value=client), \
                mock.patch.object(streams, "get_s3_client", return_value=client), \
                mock.patch.object(streams, "_chunks", side_effect=lambda a, **kwargs: (part for part in (len(content), content))), \
                mock.patch.object(streams, "notify"), \
                mock.patch("src.apps.workers.task_queue.TaskQueue.enqueue") as enqueue:
            with self.captureOnCommitCallbacks(execute=True):
                first = self.client.post(
                    f"{INTERNAL}/resolve-file",
                    {"authorization": f"Bearer {issued.token}", "opaque_id": opaque},
                    format="json", **self._bridge_headers(),
                )
            self.assertIn("stream", first.json()["data"])
            enqueue.assert_called_once()
            payload = enqueue.call_args.args[2]
            if hashlib.sha256(content).hexdigest() != artifact.sha256:
                with self.assertRaises(catalog.CatalogError):
                    handle_stream(payload)
            else:
                handle_stream(payload)
            resp = self.client.post(
                f"{INTERNAL}/resolve-file",
                {"authorization": f"Bearer {issued.token}", "opaque_id": opaque},
                format="json", **self._bridge_headers(),
            )
        self.assertEqual(resp.status_code, 503)
        self.assertNotIn("source_url", resp.json().get("data", {}))
        artifact.refresh_from_db()
        self.assertNotEqual(artifact.status, Artifact.STATUS_READY)

    def test_authorize_accepts_pip_basic_form(self) -> None:
        """pip netrc 形态：Basic base64(pip:<token>) 可通过会话校验。"""
        import base64

        issued = sessions.issue_session(sessions.SessionSpec(
            actor_id="admin", task_id="task-basic", group_id="bridge-g1",
            operations=("index", "files"),
        ))
        basic = base64.b64encode(f"pip:{issued.token}".encode()).decode()
        with mock.patch.dict("os.environ", {"TENON_GATEWAY_INTERNAL_SECRET": "gateway-test-secret"}):
            resp = self.client.post(
                f"{INTERNAL}/authorize",
                {"authorization": f"Basic {basic}"},
                format="json", **self._bridge_headers(),
            )
        self.assertEqual(resp.status_code, 200)

    def test_authorize_rejects_foreign_basic_user(self) -> None:
        """Basic 用户名非 pip（凭证借用形态）拒绝。"""
        import base64

        issued = sessions.issue_session(sessions.SessionSpec(
            actor_id="admin", task_id="task-basic-2", group_id="bridge-g1",
        ))
        basic = base64.b64encode(f"other:{issued.token}".encode()).decode()
        with mock.patch.dict("os.environ", {"TENON_GATEWAY_INTERNAL_SECRET": "gateway-test-secret"}):
            resp = self.client.post(
                f"{INTERNAL}/authorize",
                {"authorization": f"Basic {basic}"},
                format="json", **self._bridge_headers(),
            )
        self.assertEqual(resp.status_code, 401)
