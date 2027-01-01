from base64 import b64encode
from datetime import timedelta
from io import BytesIO
from types import SimpleNamespace
from unittest.mock import patch
import json
import threading

from django.db import connection, connections
from django.test import RequestFactory, TransactionTestCase
from django.utils import timezone

from src.apps.container_image.api import image_manager
from src.apps.container_image.models import ContainerImage, ContainerImagePushSession
from src.apps.container_image.services import auto_push
from src.apps.container_image.utils.registry_storage import digest_for_bytes, registry_blob_object, repository_manifest_revision_link, repository_manifest_tag_current_link
from src.apps.user_manager.models import User
from src.tests.base import BaseTestCase, TransactionBaseTestCase


def _request(method, uri, password="secret", username="auto_push"):
    token = b64encode(f"{username}:{password}".encode()).decode()
    return RequestFactory().get("/api/container-images/registry-auth", HTTP_AUTHORIZATION="Basic " + token,
                                HTTP_X_ORIGINAL_METHOD=method, HTTP_X_ORIGINAL_URI=uri)


def _session(user):
    return ContainerImagePushSession.objects.create(repository="", tag="latest", auto_scope=True,
        username="auto_push", creator=user, purpose="push", password_salt="salt",
        password_hash=image_manager._hash_push_password("secret", "salt"),
        expires_at=timezone.now() + timedelta(hours=1))


def _head(repo):
    return "/v2/" + repo + "/blobs/sha256:" + "a" * 64


class AutoPushTests(BaseTestCase):
    def setUp(self):
        super().setUp()
        self.session = _session(self.admin_user)

    def auth(self, method, uri, password="secret"):
        return image_manager.registry_auth_request(_request(method, uri, password)).status_code

    def test_issue_without_target_and_detail_password_not_repeated(self):
        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {self.admin_token}")
        response = self.client.post("/api/container-images/push-sessions", {"auto_scope": True}, format="json")
        self.assertEqual(response.status_code, 200, response.content)
        session_data = response.json()["data"]
        self.assertEqual(session_data["repository"], "")
        self.assertEqual(session_data["tag"], "")
        self.assertIn("password", session_data)
        self.assertNotIn("docker tag", "\n".join(session_data["commands"]))
        detail = self.client.get(f"/api/container-images/push-sessions/{session_data['id']}")
        self.assertNotIn("password", detail.json()["data"])
        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {self.regular_token}")
        self.assertNotEqual(self.client.post("/api/container-images/push-sessions", {"auto_scope": True}, format="json").status_code, 200)

    def test_exact_binding_and_deny_before_and_after_bind(self):
        self.assertEqual(self.auth("GET", "/v2/"), 204)
        self.assertEqual(self.auth("GET", _head("team/app")), 403)
        self.assertEqual(self.auth("HEAD", "/v2/_catalog"), 403)
        self.assertEqual(self.auth("HEAD", _head("team/%61pp")), 403)
        self.assertEqual(self.auth("HEAD", _head("team/app"), "wrong"), 403)
        self.session.refresh_from_db()
        self.assertEqual(self.session.repository, "")
        self.assertEqual(self.auth("HEAD", _head("team/app")), 204)
        self.session.refresh_from_db()
        self.assertEqual(self.session.repository, "team/app")
        self.assertEqual(self.auth("HEAD", _head("team/other")), 403)
        self.assertEqual(self.auth("GET", "/v2/_catalog"), 403)
        self.assertEqual(self.auth("DELETE", "/v2/team/app/manifests/latest"), 403)
        self.assertEqual(self.auth("POST", "/v2/team/app/blobs/uploads/?from=team/other&mount=sha256:" + "a"*64), 403)
        self.assertEqual(self.auth("POST", "/v2/team/app/blobs/uploads/"), 204)
        self.session.status = "revoked"
        self.session.save(update_fields=["status"])
        self.assertEqual(self.auth("HEAD", _head("team/app")), 401)

    def test_expired_credential_rejected(self):
        self.session.expires_at = timezone.now() - timedelta(seconds=1)
        self.session.save(update_fields=["expires_at"])
        self.assertEqual(self.auth("HEAD", _head("team/app")), 401)

    @patch.object(auto_push, "_link_snapshot", return_value=None)
    def test_immutable_existing_tag_is_never_writable(self, _):
        ContainerImage.objects.create(name="app", repository="team/app", tag="stable", creator=self.admin_user,
            object_prefix="fixture/immutable/", immutable=True)
        self.assertEqual(self.auth("HEAD", _head("team/app")), 204)
        self.assertEqual(self.auth("PUT", "/v2/team/app/manifests/stable"), 403)
        self.session.refresh_from_db()
        self.assertEqual(self.session.pending_pushes, {})

    def test_missing_or_tampered_manifest_never_publishes_then_real_metadata_syncs(self):
        storage = {}
        modified = timezone.now()
        def info(key, **kwargs):
            if key not in storage:
                return None
            return SimpleNamespace(last_modified=modified, etag=digest_for_bytes(storage[key]), size=len(storage[key]))
        def read(key, **kwargs):
            return storage.get(key, b"").decode()
        def stream(key):
            if key not in storage:
                raise FileNotFoundError(key)
            return BytesIO(storage[key])
        with patch.object(auto_push, "get_s3_object_info", side_effect=info), patch.object(auto_push, "read_s3_object_text", side_effect=read), patch.object(auto_push, "open_s3_read_stream", side_effect=stream):
            self.assertEqual(self.auth("HEAD", _head("team/app")), 204)
            self.assertEqual(self.auth("PUT", "/v2/team/app/manifests/v7"), 204)
            self.assertEqual(auto_push.reconcile_one(self.session.pk), 0)

            self.assertFalse(ContainerImage.objects.filter(repository="team/app").exists())
            config = json.dumps({"architecture": "arm64", "os": "linux", "config": {"Labels": {"org.opencontainers.image.description": "Actual registry label"}}}).encode()
            config_digest = digest_for_bytes(config)
            manifest = json.dumps({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "config": {"digest": config_digest, "size": len(config)}, "layers": []}).encode()
            digest = digest_for_bytes(manifest)
            modified = timezone.now()
            storage[repository_manifest_tag_current_link("team/app", "v7")] = digest.encode()
            storage[repository_manifest_revision_link("team/app", digest)] = digest.encode()
            storage[registry_blob_object(config_digest)] = config
            storage[registry_blob_object(digest)] = b"tampered"
            self.assertEqual(auto_push.reconcile_one(self.session.pk), 0)
            self.assertFalse(ContainerImage.objects.filter(repository="team/app").exists())
            storage[registry_blob_object(digest)] = manifest
            self.assertEqual(auto_push.reconcile_one(self.session.pk), 1)
            image = ContainerImage.objects.get(repository="team/app", tag="v7")
            self.assertEqual((image.status, image.digest, image.architecture, image.total_size),
                             ("ready", digest, "arm64", len(config)))
            self.assertEqual(image.media_type, "application/vnd.oci.image.manifest.v1+json")
            self.assertEqual(image.description, "Actual registry label")
            self.assertEqual(image.artifacts.count(), 1)
            self.session.refresh_from_db()
            self.assertEqual(self.session.published_pushes["v7"]["digest"], digest)
            self.assertEqual(auto_push.reconcile_one(self.session.pk), 0)

    @patch.object(image_manager, "read_s3_object_text", return_value=None)
    def test_legacy_sync_cannot_create_ready_for_missing_tag(self, _):
        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {self.admin_token}")
        response = self.client.post("/api/container-images/sync-pushed", {"repository":"team/fake", "tag":"latest"}, format="json")
        self.assertNotEqual(response.json().get("status"), 1)
        self.assertFalse(ContainerImage.objects.filter(repository="team/fake").exists())

    def test_reconcile_round_robin_does_not_starve_new_session_or_rewrite_last_used(self):
        now = timezone.now()
        rows = ContainerImagePushSession.objects.bulk_create([
            ContainerImagePushSession(repository=f"team/fixture{i}", purpose="push", auto_scope=True,
                username=f"pending{i}", password_hash="hash", password_salt="salt", creator=self.admin_user,
                expires_at=now + timedelta(hours=1), last_used_at=now - timedelta(minutes=i),
                pending_pushes={"latest":{"at":now.isoformat(), "before":None}})
            for i in range(17)
        ])
        with patch.object(auto_push, "reconcile_one", return_value=0) as reconcile:
            auto_push.reconcile_pending_pushes()
            first = {call.args[0] for call in reconcile.call_args_list}
            self.assertEqual(len(first), 16)
            missing = set(row.pk for row in rows) - first
            self.assertEqual(len(missing), 1)
            reconcile.reset_mock()
            auto_push.reconcile_pending_pushes()
            self.assertIn(reconcile.call_args_list[0].args[0], missing)
            for row in rows:
                original = row.last_used_at
                row.refresh_from_db()
                self.assertEqual(row.last_used_at, original)
                self.assertIsNotNone(row.last_reconcile_at)


class AutoPushRaceTest(TransactionTestCase):
    def test_competing_repository_binding_is_single_winner(self):
        if connection.vendor != "postgresql":
            self.skipTest("Requires PostgreSQL row locking")
        user = User.objects.create(userName="fixture-admin", email="fixture@example.test", password="hash", passwordSalt="salt")
        session = _session(user)
        barrier = threading.Barrier(2)
        results = []
        errors = []
        def bind(repository):
            try:
                row = ContainerImagePushSession.objects.get(pk=session.pk)
                barrier.wait(timeout=5)
                results.append(auto_push.authorize_auto_push(row, _request("HEAD", _head(repository))).status_code)
            except Exception as exc:
                errors.append(exc)
            finally:
                connections.close_all()
        with patch.object(auto_push, "_authorized_creator", return_value=True):
            threads = [threading.Thread(target=bind, args=(repo,)) for repo in ("team/a", "team/b")]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=10)
        self.assertEqual(errors, [])
        self.assertEqual(sorted(results), [204, 403])
        session.refresh_from_db()
        self.assertIn(session.repository, ("team/a", "team/b"))

    def test_competing_sessions_cannot_claim_same_tag_and_stale_intent_is_removed(self):
        if connection.vendor != "postgresql":
            self.skipTest("Requires PostgreSQL advisory transaction locks")
        user = User.objects.create(userName="tag-admin", email="tag@example.test", password="hash", passwordSalt="salt")
        first = _session(user)
        first.repository = "team/app"
        first.save(update_fields=["repository"])
        second = ContainerImagePushSession.objects.create(repository="team/app", purpose="push", auto_scope=True,
            username="second", password_hash="hash", password_salt="salt", creator=user, expires_at=timezone.now()+timedelta(hours=1))
        barrier = threading.Barrier(2)
        results = {}
        errors = []
        def submit(pk):
            try:
                row = ContainerImagePushSession.objects.get(pk=pk)
                barrier.wait(timeout=5)
                results[pk] = auto_push.authorize_auto_push(row, _request("PUT", "/v2/team/app/manifests/stable")).status_code
            except Exception as exc:
                errors.append(exc)
            finally:
                connections.close_all()
        with patch.object(auto_push, "_authorized_creator", return_value=True), patch.object(auto_push, "_link_snapshot", return_value=None):
            threads = [threading.Thread(target=submit, args=(row.pk,)) for row in (first, second)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=10)
            self.assertEqual(errors, [])
            self.assertEqual(sorted(results.values()), [204, 403])
            winner_pk = next(pk for pk, code in results.items() if code == 204)
            loser_pk = next(pk for pk, code in results.items() if code == 403)
            winner = ContainerImagePushSession.objects.get(pk=winner_pk)
            self.assertIn("stable", winner.pending_pushes)
            self.assertFalse(ContainerImagePushSession.objects.get(pk=loser_pk).pending_pushes)
            winner.expires_at = timezone.now() - timedelta(hours=2)
            winner.save(update_fields=["expires_at"])
            self.assertEqual(auto_push.reconcile_one(winner.pk), 0)
            winner.refresh_from_db()
            self.assertFalse(winner.pending_pushes)
            loser = ContainerImagePushSession.objects.get(pk=loser_pk)
            self.assertEqual(auto_push.authorize_auto_push(loser, _request("PUT", "/v2/team/app/manifests/stable")).status_code, 204)
            self.assertEqual(auto_push.reconcile_one(winner.pk), 0)
            self.assertFalse(ContainerImage.objects.filter(repository="team/app").exists())


class NativeRegistryAutoPushTest(TransactionBaseTestCase):
    """Optional real Docker/Distribution/Nginx test against isolated DB and local Registry storage."""

    def test_real_docker_login_push_and_sync(self):
        import os
        import subprocess
        import tempfile
        import uuid
        from datetime import datetime, timezone as utc
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        from pathlib import Path
        from urllib.request import urlopen
        from urllib.error import HTTPError
        import time

        scratch = os.environ.get("TENON_AUTO_PUSH_NATIVE_QA")
        if not scratch:
            self.skipTest("Set TENON_AUTO_PUSH_NATIVE_QA to a Docker-shared temporary directory")
        session = _session(self.admin_user)
        prefix = "tenon-auto-push-" + uuid.uuid4().hex[:8]
        auth_requests = []

        class AuthHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                req = RequestFactory().get("/api/container-images/registry-auth",
                    HTTP_AUTHORIZATION=self.headers.get("Authorization", ""),
                    HTTP_X_ORIGINAL_URI=self.headers.get("X-Original-URI", ""),
                    HTTP_X_ORIGINAL_METHOD=self.headers.get("X-Original-Method", ""))
                response = image_manager.registry_auth_request(req)
                auth_requests.append((req.META["HTTP_X_ORIGINAL_METHOD"], req.META["HTTP_X_ORIGINAL_URI"], response.status_code))
                self.send_response(response.status_code)
                for header, value in response.items():
                    self.send_header(header, value)
                self.end_headers()
                connections.close_all()

            def log_message(self, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), AuthHandler)
        server_thread = threading.Thread(target=server.serve_forever, daemon=True)
        server_thread.start()
        tagged = []
        def docker(*args, check=True, stdin=None, env=None):
            result = subprocess.run(["docker", *args], check=False, capture_output=True, text=True, input=stdin, env=env, timeout=120)
            if check:
                self.assertEqual(result.returncode, 0, f"{args[0]}: {result.stderr}")
            return result
        with tempfile.TemporaryDirectory(prefix=prefix, dir=scratch) as root:
            folder = Path(root)
            data = folder / "registry"
            data.mkdir()
            config = folder / "nginx.conf"
            config.write_text(f"""
events {{}}
http {{
  server {{
    listen 8080;
    location = /_registry_auth {{
      internal;
      client_max_body_size 0;
      proxy_pass http://host.docker.internal:{server.server_port}/api/container-images/registry-auth;
      proxy_pass_request_body off;
      proxy_set_header Content-Length "";
      proxy_set_header Authorization $http_authorization;
      proxy_set_header X-Original-URI $request_uri;
      proxy_set_header X-Original-Method $request_method;
    }}
    location /v2/ {{
      auth_request /_registry_auth;
      proxy_pass http://{prefix}-registry:5000;
      proxy_set_header Host $http_host;
      proxy_set_header Authorization $http_authorization;
      client_max_body_size 0;
      proxy_request_buffering off;
      proxy_buffering off;
    }}
  }}
}}
""")
            def storage_path(key):
                return data / key
            def stat(key, **kwargs):
                path = storage_path(key)
                if not path.is_file():
                    return None
                return SimpleNamespace(last_modified=datetime.fromtimestamp(path.stat().st_mtime, utc.utc),
                    etag=digest_for_bytes(path.read_bytes()), size=path.stat().st_size)
            def read(key, **kwargs):
                path = storage_path(key)
                return path.read_text().strip() if path.is_file() else None
            def stream(key):
                return storage_path(key).open("rb")

            try:
                docker("network", "create", "--subnet", "10.251.239.0/24", prefix)
                docker("run", "-d", "--name", prefix+"-registry", "--network", prefix,
                    "-e", "REGISTRY_HTTP_RELATIVEURLS=true", "-v", f"{data}:/var/lib/registry", "registry:2")
                docker("run", "-d", "--name", prefix+"-nginx", "--network", prefix, "-p", "127.0.0.1::8080",
                    "-v", f"{config}:/etc/nginx/nginx.conf:ro", "nginx:alpine")
                addr = docker("port", prefix+"-nginx", "8080").stdout.strip().splitlines()[0]
                # Docker Desktop's daemon is inside a Linux VM; its loopback
                # is distinct from the Mac port-publishing loopback. Keep the
                # temporary registry on loopback instead of allowing an
                # insecure registry on the LAN or editing daemon settings.
                if __import__("platform").system() == "Darwin":
                    gateway_ip = docker("inspect", "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", prefix+"-nginx").stdout.strip()
                    port = addr.rsplit(":", 1)[1]
                    docker("run", "-d", "--name", prefix+"-relay", "--network", "host",
                        "alpine/socat:latest", f"TCP-LISTEN:{port},bind=127.0.0.1,reuseaddr,fork", f"TCP:{gateway_ip}:8080")
                repo = "actual/repository"
                dest = addr + "/" + repo + ":native-v7"
                cross = addr + "/other/repository:denied"
                cfg = folder / "docker-config"
                cfg.mkdir()
                env = dict(os.environ, DOCKER_CONFIG=str(cfg))
                env["DOCKER_HOST"] = docker("context", "inspect", "--format", "{{(index .Endpoints \"docker\").Host}}").stdout.strip()
                for _ in range(50):
                    try:
                        urlopen("http://" + addr + "/v2/", timeout=1)
                    except HTTPError as error:
                        if error.code == 401:
                            break
                    except OSError:
                        pass
                    time.sleep(.2)
                else:
                    self.fail("Isolated Registry auth gateway unavailable")
                with patch.object(auto_push, "get_s3_object_info", side_effect=stat), patch.object(auto_push, "read_s3_object_text", side_effect=read), patch.object(auto_push, "open_s3_read_stream", side_effect=stream):
                    login = docker("login", addr, "-u", session.username, "--password-stdin", stdin="secret\n", env=env, check=False)
                    self.assertEqual(login.returncode, 0, login.stderr)
                    session.refresh_from_db()
                    self.assertEqual(session.repository, "")
                    docker("tag", "alpine:3.23", dest, env=env)
                    tagged.append(dest)
                    pushed = docker("push", dest, env=env, check=False)
                    self.assertEqual(pushed.returncode, 0, pushed.stderr + "\n" +
                        str(auth_requests[-20:]) + "\n" + docker("logs", "--tail", "25", prefix+"-registry", check=False).stderr +
                        "\n" + docker("logs", "--tail", "15", prefix+"-nginx", check=False).stdout)
                    session.refresh_from_db()
                    self.assertEqual(session.repository, repo)
                    binds = [item for item in auth_requests if item[1].startswith("/v2/"+repo+"/") and item[2] == 204]
                    self.assertTrue(binds)
                    self.assertIn(binds[0][0], ("HEAD", "POST", "PUT"))
                    self.assertEqual(auto_push.reconcile_one(session.id), 1)
                    image = ContainerImage.objects.get(repository=repo, tag="native-v7")
                    self.assertEqual(image.status, "ready")
                    self.assertIn(image.architecture, ("x86_64", "arm64"))
                    self.assertGreater(image.total_size, 0)
                    self.assertTrue(image.digest.startswith("sha256:"))
                    docker("tag", "alpine:3.23", cross, env=env)
                    tagged.append(cross)
                    rejected = docker("push", cross, env=env, check=False)
                    self.assertNotEqual(rejected.returncode, 0)
                    self.assertFalse(ContainerImage.objects.filter(repository="other/repository").exists())
                    docker("logout", addr, env=env, check=False)
                    print(f"native Registry accepted {binds[0][0]}, synchronized {image.repository}:{image.tag} {image.architecture} {image.total_size} bytes {image.digest}")
            finally:
                for name in tagged:
                    docker("image", "rm", name, check=False)
                docker("rm", "-f", prefix+"-relay", prefix+"-nginx", prefix+"-registry", check=False)
                docker("network", "rm", prefix, check=False)
                server.shutdown()
                server.server_close()
