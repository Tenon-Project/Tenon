"""阶段二 A：内置 PKI/CA、mTLS 生命周期、CRL 吊销与浏览器 WS 票据安全边界测试。"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from unittest.mock import patch

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from django.core.cache import cache
from django.db import close_old_connections, transaction
from django.test import override_settings
from django.utils import timezone

from src.apps.core.crypto.password_kem import encrypt_password_envelope
from src.apps.core.crypto.symmetric import decrypt_ephemeral_token
from src.apps.node_manager.models import (
    Node,
    NodeBootstrapToken,
    NodeCertificate,
    NodeCertificateAuthority,
)
from src.apps.node_manager.pki.ca import (
    ensure_active_ca,
    ensure_gateway_server_certificate,
    get_active_ca,
)
from src.apps.node_manager.pki.enrollment import (
    enroll_node,
    issue_bootstrap_token,
    renew_node_certificate,
    sign_node_enroll_proof,
)
from src.apps.node_manager.pki.revocation import (
    is_certificate_revoked_in_crl,
    register_gateway_disconnect_hook,
    revoke_node_certificates,
    sync_crl_to_redis,
)
from src.tests.base import BaseTestCase, TransactionBaseTestCase
from src.util.cache_keys import (
    CACHE_CHANNEL_PKI_CRL_NOTIFY,
    CACHE_KEY_PKI_ACTIVE_CA_PEM,
    CACHE_KEY_PKI_CRL,
    CACHE_PREFIX_WS_BROWSER_TICKET,
)
from src.util.jwtUtils import generate_access_token, node_token_version


class _InMemoryRedis:
    """线程安全的轻量级 Redis 桩，覆盖 raw string / SET NX EX / ZSet / PubSub。"""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.kv: dict[str, tuple[str, int | None]] = {}
        self.zsets: dict[str, dict[str, float]] = {}
        self.published: list[tuple[str, str]] = []

    def set(self, key: str, value: str, *, ex: int | None = None, nx: bool = False):
        with self._lock:
            if nx and key in self.kv:
                return False
            self.kv[key] = (value, ex)
            return True

    def get(self, key: str):
        with self._lock:
            entry = self.kv.get(key)
            return entry[0] if entry is not None else None

    def incr(self, key: str) -> int:
        with self._lock:
            cur = int(self.kv[key][0]) if key in self.kv else 0
            ttl = self.kv[key][1] if key in self.kv else None
            nxt = cur + 1
            self.kv[key] = (str(nxt), ttl)
            return nxt

    def expire(self, key: str, ttl: int, nx: bool = False) -> bool:
        with self._lock:
            if key not in self.kv:
                return False
            val, cur_ttl = self.kv[key]
            if nx and cur_ttl is not None:
                return False
            self.kv[key] = (val, ttl)
            return True

    def pipeline(self):
        return _InMemoryPipeline(self)

    def zadd(self, key: str, mapping: dict[str, float]) -> int:
        with self._lock:
            z = self.zsets.setdefault(key, {})
            added = 0
            for member, score in mapping.items():
                if member not in z:
                    added += 1
                z[str(member)] = float(score)
            return added

    def zremrangebyscore(self, key: str, min_score: str | float, max_score: str | float) -> int:
        with self._lock:
            z = self.zsets.get(key)
            if not z:
                return 0
            lo = float("-inf") if min_score == "-inf" else float(min_score)
            hi = float("inf") if max_score == "+inf" else float(max_score)
            to_del = [m for m, s in z.items() if lo <= s <= hi]
            for m in to_del:
                del z[m]
            return len(to_del)

    def zscore(self, key: str, member: str):
        with self._lock:
            z = self.zsets.get(key)
            if not z:
                return None
            return z.get(str(member))

    def publish(self, channel: str, message: str) -> int:
        with self._lock:
            self.published.append((channel, message))
            return 1


class _InMemoryPipeline:
    def __init__(self, redis_stub: _InMemoryRedis) -> None:
        self._r = redis_stub
        self._ops: list = []

    def incr(self, key: str):
        self._ops.append(("incr", key))
        return self

    def expire(self, key: str, ttl: int, nx: bool = False):
        self._ops.append(("expire", key, ttl, nx))
        return self

    def execute(self):
        res = []
        for op in self._ops:
            if op[0] == "incr":
                res.append(self._r.incr(op[1]))
            elif op[0] == "expire":
                res.append(self._r.expire(op[1], op[2], nx=op[3]))
        return res


def _build_csr(private_key, cn: str = "ignored-cn", san_uris: list[str] | None = None) -> str:
    builder = x509.CertificateSigningRequestBuilder().subject_name(
        x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    )
    if san_uris:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.UniformResourceIdentifier(u) for u in san_uris]),
            critical=False,
        )
    hash_alg = None if isinstance(private_key, ed25519.Ed25519PrivateKey) else hashes.SHA256()
    csr = builder.sign(private_key, hash_alg)
    return csr.public_bytes(serialization.Encoding.PEM).decode("utf-8")


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
)
class NodePkiAndWsTicketTests(BaseTestCase):
    def setUp(self):
        super().setUp()
        self.redis_stub = _InMemoryRedis()
        self.redis_patchers = [
            patch("src.apps.node_manager.pki.ca.get_redis_client", return_value=self.redis_stub),
            patch("src.apps.node_manager.pki.enrollment.get_redis_client", return_value=self.redis_stub),
            patch("src.apps.node_manager.pki.revocation.get_redis_client", return_value=self.redis_stub),
            patch("src.apps.node_manager.api.ws_ticket.get_redis_client", return_value=self.redis_stub),
        ]
        for p in self.redis_patchers:
            p.start()
            self.addCleanup(p.stop)

    def test_builtin_ca_init_idempotent_external_mount_and_public_ca_endpoint(self, tmp_path=None):
        shared_ca = os.path.join("/tmp", f"tenon-test-ca-{uuid.uuid4().hex}.crt")
        self.addCleanup(lambda: os.path.exists(shared_ca) and os.unlink(shared_ca))

        with patch.dict(os.environ, {"TENON_PKI_SHARED_CA_PATH": shared_ca}, clear=False):
            with self.captureOnCommitCallbacks(execute=True):
                ca1 = ensure_active_ca()
                ca2 = ensure_active_ca()
            self.assertEqual(ca1.ca_id, ca2.ca_id)
            self.assertEqual(ca1.source, NodeCertificateAuthority.Source.BUILTIN)
            self.assertTrue(ca1.is_active)
            self.assertIn("enc:v2:", ca1.private_key_ciphertext)
            self.assertGreater((ca1.not_after - ca1.not_before).days, 3640)

            # 共享文件与 Redis sm:pki:active_ca_pem 同步写入
            with open(shared_ca, "r", encoding="utf-8") as fh:
                self.assertEqual(fh.read(), ca1.cert_pem)
            self.assertEqual(self.redis_stub.get(CACHE_KEY_PKI_ACTIVE_CA_PEM), ca1.cert_pem)

            # 公开只读端点免登录放行
            self.client.credentials()
            resp = self.client.get("/api/auth/node/ca")
            self.assertEqual(resp.status_code, 200)
            payload = resp.json()["data"]
            self.assertEqual(payload["ca_pem"], ca1.cert_pem)
            self.assertEqual(payload["fingerprint_sha256"], ca1.fingerprint_sha256)

            # 挂载外部 CA 时优先启用
            ext_key = ec.generate_private_key(ec.SECP256R1())
            now = timezone.now()
            ext_sub = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "External Corporate CA")])
            ext_cert = (
                x509.CertificateBuilder()
                .subject_name(ext_sub)
                .issuer_name(ext_sub)
                .public_key(ext_key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(minutes=5))
                .not_valid_after(now + timedelta(days=1825))
                .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                .sign(ext_key, hashes.SHA256())
            )
            ext_cert_path = os.path.join("/tmp", f"tenon-ext-ca-{uuid.uuid4().hex}.crt")
            ext_key_path = os.path.join("/tmp", f"tenon-ext-ca-{uuid.uuid4().hex}.key")
            self.addCleanup(lambda: os.path.exists(ext_cert_path) and os.unlink(ext_cert_path))
            self.addCleanup(lambda: os.path.exists(ext_key_path) and os.unlink(ext_key_path))
            with open(ext_cert_path, "wb") as fh:
                fh.write(ext_cert.public_bytes(serialization.Encoding.PEM))
            with open(ext_key_path, "wb") as fh:
                fh.write(
                    ext_key.private_bytes(
                        serialization.Encoding.PEM,
                        serialization.PrivateFormat.PKCS8,
                        serialization.NoEncryption(),
                    )
                )
            with patch.dict(
                os.environ,
                {
                    "TENON_EXTERNAL_CA_CERT_PATH": ext_cert_path,
                    "TENON_EXTERNAL_CA_KEY_PATH": ext_key_path,
                    "TENON_PKI_SHARED_CA_PATH": shared_ca,
                },
                clear=False,
            ):
                with self.captureOnCommitCallbacks(execute=True):
                    ext_ca = ensure_active_ca()
                self.assertEqual(ext_ca.source, NodeCertificateAuthority.Source.EXTERNAL)
                self.assertTrue(ext_ca.is_active)
                ca1.refresh_from_db()
                self.assertFalse(ca1.is_active)
                self.assertEqual(self.redis_stub.get(CACHE_KEY_PKI_ACTIVE_CA_PEM), ext_ca.cert_pem)

    def test_gateway_server_certificate_issued_by_active_ca_and_reused(self):
        """网关 mTLS 服务端证书由活跃 CA 签发，SAN 覆盖名称且重复调用复用。"""
        data_dir = os.path.join("/tmp", f"tenon-test-data-{uuid.uuid4().hex}")
        os.makedirs(data_dir, exist_ok=True)
        self.addCleanup(lambda: shutil.rmtree(data_dir, ignore_errors=True))

        with override_settings(DATA_DIR=data_dir):
            with self.captureOnCommitCallbacks(execute=True):
                ca = ensure_active_ca()
            cert_path, key_path = ensure_gateway_server_certificate(
                extra_server_names=["gateway.example.com"],
            )

            self.assertTrue(cert_path.is_file())
            self.assertTrue(key_path.is_file())
            self.assertEqual(key_path.stat().st_mode & 0o777, 0o600)

            cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
            ca_cert = x509.load_pem_x509_certificate(ca.cert_pem.encode("utf-8"))
            self.assertEqual(cert.issuer, ca_cert.subject)
            san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            names = set(san.get_values_for_type(x509.DNSName))
            addresses = {str(value) for value in san.get_values_for_type(x509.IPAddress)}
            self.assertTrue({"localhost", "node_gateway", "gateway.example.com"}.issubset(names))
            self.assertIn("127.0.0.1", addresses)

            first_cert = cert_path.read_bytes()
            first_key = key_path.read_bytes()
            reused_cert, reused_key = ensure_gateway_server_certificate(
                extra_server_names=["gateway.example.com"],
            )
            self.assertEqual(reused_cert, cert_path)
            self.assertEqual(reused_key, key_path)
            self.assertEqual(cert_path.read_bytes(), first_cert)
            self.assertEqual(key_path.read_bytes(), first_key)

    def test_enroll_csr_validation_and_spiffe_san_forcing(self):
        node = self.create_node("enroll-csr-node")
        other_node = self.create_node("enroll-other-node")
        issued = issue_bootstrap_token(str(node.uuid), created_by=self.admin_user)
        raw_token = issued["bootstrap_token"]

        # DB 不得存明文，只存 SHA-256
        row = NodeBootstrapToken.objects.get(token_id=issued["token_id"])
        self.assertEqual(row.token_hash, hashlib.sha256(raw_token.encode("utf-8")).hexdigest())

        # 1. 拒绝弱 RSA-1024
        weak_rsa = rsa.generate_private_key(public_exponent=65537, key_size=1024)
        resp = self.client.post(
            "/api/auth/node/enroll",
            {"node_uuid": str(node.uuid), "csr_pem": _build_csr(weak_rsa), "bootstrap_token": raw_token},
            format="json",
        )
        self.assertEqual(resp.status_code, 400)

        # 2. 拒绝弱 ECDSA P-192
        weak_ec = ec.generate_private_key(ec.SECP192R1())
        resp = self.client.post(
            "/api/auth/node/enroll",
            {"node_uuid": str(node.uuid), "csr_pem": _build_csr(weak_ec), "bootstrap_token": raw_token},
            format="json",
        )
        self.assertEqual(resp.status_code, 400)

        # 3. 拒绝篡改签名的 CSR
        ec_key = ec.generate_private_key(ec.SECP256R1())
        tampered_csr = _build_csr(ec_key).replace("A", "B", 1)
        resp = self.client.post(
            "/api/auth/node/enroll",
            {"node_uuid": str(node.uuid), "csr_pem": tampered_csr, "bootstrap_token": raw_token},
            format="json",
        )
        self.assertEqual(resp.status_code, 400)

        # 4. 拒绝错配 node_uuid（401）且不得消费令牌
        valid_csr = _build_csr(
            ec_key,
            cn="spoofed-cn",
            san_uris=[f"spiffe://tenon.local/node/{other_node.uuid}"],
        )
        resp = self.client.post(
            "/api/auth/node/enroll",
            {"node_uuid": str(other_node.uuid), "csr_pem": valid_csr, "bootstrap_token": raw_token},
            format="json",
        )
        self.assertEqual(resp.status_code, 401)
        row.refresh_from_db()
        self.assertIsNone(row.used_at)

        # 5. 拒绝未知字段
        resp = self.client.post(
            "/api/auth/node/enroll",
            {
                "node_uuid": str(node.uuid),
                "csr_pem": valid_csr,
                "bootstrap_token": raw_token,
                "extra_evil": "1",
            },
            format="json",
        )
        self.assertEqual(resp.status_code, 400)

        # 6. 成功注册并强制覆写 CN=<node_uuid> 与 SAN SPIFFE URI
        with patch.dict(os.environ, {"TENON_GATEWAY_GRPC_ENDPOINT": "gw.internal:8443"}, clear=False):
            resp = self.client.post(
                "/api/auth/node/enroll",
                {"node_uuid": str(node.uuid), "csr_pem": valid_csr, "bootstrap_token": raw_token},
                format="json",
            )
        self.assertEqual(resp.status_code, 200)
        data = resp.json()["data"]
        self.assertEqual(data["gateway_grpc_endpoint"], "gw.internal:8443")

        cert = x509.load_pem_x509_certificate(data["client_cert_pem"].encode("utf-8"))
        cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
        self.assertEqual(cn, str(node.uuid))
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        self.assertEqual(
            san.get_values_for_type(x509.UniformResourceIdentifier),
            [f"spiffe://tenon.local/node/{node.uuid}"],
        )
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        self.assertEqual(list(eku), [ExtendedKeyUsageOID.CLIENT_AUTH])
        self.assertEqual((cert.not_valid_after_utc - cert.not_valid_before_utc).days, 30)

        node.refresh_from_db()
        self.assertEqual(node.tls_client_cert_sha256, cert.fingerprint(hashes.SHA256()).hex())

        # 7. 同一 bootstrap_token 二次重放必须 401
        resp2 = self.client.post(
            "/api/auth/node/enroll",
            {"node_uuid": str(node.uuid), "csr_pem": valid_csr, "bootstrap_token": raw_token},
            format="json",
        )
        self.assertEqual(resp2.status_code, 401)

    def _create_node_with_secret(self, name: str) -> tuple[Node, str]:
        from src.apps.node_manager.services.node_lifecycle import CreateNodeCommand, NodeLifecycleService

        res = NodeLifecycleService.create_node(
            CreateNodeCommand(
                name=name,
                description="test node",
                tags=[],
                group_id=None,
                auth_enable=False,
                auth_method=None,
                auth_value=None,
            ),
            creator=self.admin_user,
            server_host="https://panel.example.com",
        )
        return Node.objects.get(uuid=res.node_uuid), res.token

    def test_enroll_accepts_ed25519_and_legacy_node_token_hmac_and_blocks_replay(self):
        node, plain_token = self._create_node_with_secret("legacy-upgrade-node")
        ed_key = ed25519.Ed25519PrivateKey.generate()
        csr_pem = _build_csr(ed_key)
        proof = sign_node_enroll_proof(plain_token, str(node.uuid), csr_pem)

        resp = self.client.post(
            "/api/auth/node/enroll",
            {
                "node_uuid": str(node.uuid),
                "csr_pem": csr_pem,
                **proof,
            },
            format="json",
        )
        self.assertEqual(resp.status_code, 200)
        self.assertIn("client_cert_pem", resp.json()["data"])

        # 重放同一 HMAC nonce 必须被拒绝
        replay = self.client.post(
            "/api/auth/node/enroll",
            {
                "node_uuid": str(node.uuid),
                "csr_pem": csr_pem,
                **proof,
            },
            format="json",
        )
        self.assertEqual(replay.status_code, 401)

        # CSR 与签名不一致必须被拒绝
        other_csr = _build_csr(rsa.generate_private_key(public_exponent=65537, key_size=2048))
        fresh_proof = sign_node_enroll_proof(plain_token, str(node.uuid), csr_pem)
        tamper = self.client.post(
            "/api/auth/node/enroll",
            {
                "node_uuid": str(node.uuid),
                "csr_pem": other_csr,
                **fresh_proof,
            },
            format="json",
        )
        self.assertEqual(tamper.status_code, 401)

    def test_expired_bootstrap_token_rejected_with_401(self):
        node = self.create_node("expired-boot-node")
        issued = issue_bootstrap_token(str(node.uuid), created_by=self.admin_user, ttl_seconds=60)
        NodeBootstrapToken.objects.filter(token_id=issued["token_id"]).update(
            expires_at=timezone.now() - timedelta(seconds=10)
        )
        csr_pem = _build_csr(ec.generate_private_key(ec.SECP256R1()))
        resp = self.client.post(
            "/api/auth/node/enroll",
            {
                "node_uuid": str(node.uuid),
                "csr_pem": csr_pem,
                "bootstrap_token": issued["bootstrap_token"],
            },
            format="json",
        )
        self.assertEqual(resp.status_code, 401)

    def test_bootstrap_token_endpoint_permission_and_unknown_fields(self):
        node = self.create_node("boot-perm-node")
        url = f"/api/nodes/{node.uuid}/bootstrap-token"

        # 未登录 -> 401
        self.client.credentials()
        self.assertEqual(self.client.post(url, {}, format="json").status_code, 401)

        # 普通用户无权 -> 403
        self.auth_client(self.regular_token)
        self.assertEqual(self.client.post(url, {}, format="json").status_code, 403)

        # 节点令牌无权 -> 403
        node_jwt = generate_access_token(
            0,
            node.name,
            is_node=True,
            node_uuid=str(node.uuid),
            node_token_version=node_token_version(str(node.uuid), node.token_hash),
        )
        self.auth_client(node_jwt)
        self.assertEqual(self.client.post(url, {}, format="json").status_code, 403)

        # 管理员合法请求 -> 200；未知字段 -> 400
        self.auth_client(self.admin_token)
        bad = self.client.post(url, {"ttl_seconds": 300, "unexpected": 1}, format="json")
        self.assertEqual(bad.status_code, 400)
        ok = self.client.post(url, {"ttl_seconds": 300}, format="json")
        self.assertEqual(ok.status_code, 200)
        self.assertIn("bootstrap_token", ok.json()["data"])

    def test_renew_cert_internal_secret_and_crl_revocation_backfill(self):
        node = self.create_node("renew-crl-node")
        other_node = self.create_node("other-node-crl")
        issued = issue_bootstrap_token(str(node.uuid), created_by=self.admin_user)
        csr1 = _build_csr(ec.generate_private_key(ec.SECP256R1()))
        enrolled = enroll_node(node_uuid=str(node.uuid), csr_pem=csr1, bootstrap_token=issued["bootstrap_token"])
        serial1 = enrolled["serial_number"]

        csr2 = _build_csr(ec.generate_private_key(ec.SECP256R1()))
        renew_url = "/api/auth/node/renew-cert"

        # 未配置密钥或错误密钥 -> 403
        with patch.dict(os.environ, {"TENON_GATEWAY_INTERNAL_SECRET": ""}, clear=False):
            r_unconf = self.client.post(
                renew_url,
                {"node_uuid": str(node.uuid), "csr_pem": csr2, "current_cert_serial": serial1},
                format="json",
            )
            self.assertEqual(r_unconf.status_code, 403)

        with patch.dict(os.environ, {"TENON_GATEWAY_INTERNAL_SECRET": "gw-secret-123456"}, clear=False):
            r_bad = self.client.post(
                renew_url,
                {"node_uuid": str(node.uuid), "csr_pem": csr2, "current_cert_serial": serial1},
                format="json",
                HTTP_X_TENON_GATEWAY_SECRET="wrong",
            )
            self.assertEqual(r_bad.status_code, 403)

            # 跨节点证书续期被拒（401）
            r_mismatch = self.client.post(
                renew_url,
                {"node_uuid": str(other_node.uuid), "csr_pem": csr2, "current_cert_serial": serial1},
                format="json",
                HTTP_X_TENON_GATEWAY_SECRET="gw-secret-123456",
            )
            self.assertEqual(r_mismatch.status_code, 401)

            # 合法续期成功；旧证书必须在续期提交后立即进入 CRL
            with self.captureOnCommitCallbacks(execute=True):
                r_ok = self.client.post(
                    renew_url,
                    {"node_uuid": str(node.uuid), "csr_pem": csr2, "current_cert_serial": serial1},
                    format="json",
                    HTTP_X_TENON_GATEWAY_SECRET="gw-secret-123456",
                )
            self.assertEqual(r_ok.status_code, 200)
            serial2 = r_ok.json()["data"]["serial_number"]
            self.assertNotEqual(serial1, serial2)
            old_cert = NodeCertificate.objects.get(serial_number=serial1)
            self.assertIsNotNone(old_cert.revoked_at)

        # 事务回滚不得污染 Redis CRL 或发 PubSub；serial1 已因续期被吊销。
        with self.assertRaises(RuntimeError):
            with transaction.atomic():
                revoke_node_certificates(str(node.uuid), reason="rollback-test")
                raise RuntimeError("force rollback")
        self.assertTrue(is_certificate_revoked_in_crl(serial1))
        self.assertFalse(is_certificate_revoked_in_crl(serial2))
        self.assertEqual(
            [json.loads(msg)["reason"] for _chan, msg in self.redis_stub.published],
            ["superseded_by_renewal"],
        )

        # 正式吊销写入 CRL + PubSub + 网关踢下线钩子
        kicked: list[tuple[str, str]] = []
        register_gateway_disconnect_hook(lambda nid, rsn: kicked.append((nid, rsn)))
        self.addCleanup(lambda: register_gateway_disconnect_hook(None))

        revoked = []
        with self.captureOnCommitCallbacks(execute=True):
            revoked = revoke_node_certificates(str(node.uuid), reason="compromised", actor_id=self.admin_user.id)
        self.assertEqual(set(revoked), {serial2})
        self.assertTrue(is_certificate_revoked_in_crl(serial1))
        self.assertTrue(is_certificate_revoked_in_crl(serial2))
        self.assertEqual(kicked, [(str(node.uuid), "compromised")])
        compromised_messages = [
            json.loads(msg) for _chan, msg in self.redis_stub.published
            if json.loads(msg).get("reason") == "compromised"
        ]
        self.assertEqual(len(compromised_messages), 1)
        self.assertEqual(set(compromised_messages[0]["serial_numbers"]), {serial2})

        node.refresh_from_db()
        self.assertEqual(node.tls_client_cert_sha256, "")

        # 已吊销证书不能继续续期
        with patch.dict(os.environ, {"TENON_GATEWAY_INTERNAL_SECRET": "gw-secret-123456"}, clear=False):
            r_revoked = self.client.post(
                renew_url,
                {"node_uuid": str(node.uuid), "csr_pem": csr2, "current_cert_serial": serial2},
                format="json",
                HTTP_X_TENON_GATEWAY_SECRET="gw-secret-123456",
            )
            self.assertEqual(r_revoked.status_code, 401)

        # 模拟 Redis 丢失 CRL 后由启动 sync_crl_to_redis 全量回填未过期吊销记录（忽略已过期记录）
        self.redis_stub.zsets.clear()
        NodeCertificate.objects.filter(serial_number=serial1).update(
            expires_at=timezone.now() - timedelta(minutes=1)
        )
        synced = sync_crl_to_redis()
        self.assertEqual(synced, 1)
        self.assertFalse(is_certificate_revoked_in_crl(serial1))
        self.assertTrue(is_certificate_revoked_in_crl(serial2))

    def test_ws_ticket_permissions_ssrf_encryption_and_command_policy(self):
        from src.apps.setting.entity.Config import Config
        from src.apps.setting.models import Settings

        node, plain_token = self._create_node_with_secret("ws-ticket-node")
        url = f"/api/nodes/{node.uuid}/ws-ticket"

        # 1. 未登录 -> 401
        self.client.credentials()
        self.assertEqual(self.client.post(url, {"kind": "live"}, format="json").status_code, 401)

        # 2. 节点令牌 -> 403
        node_jwt = generate_access_token(
            0,
            node.name,
            is_node=True,
            node_uuid=str(node.uuid),
            node_token_version=node_token_version(str(node.uuid), node.token_hash),
        )
        self.auth_client(node_jwt)
        self.assertEqual(self.client.post(url, {"kind": "live"}, format="json").status_code, 403)

        # 3. 无节点权限的普通用户 -> 403
        self.auth_client(self.regular_token)
        self.assertEqual(self.client.post(url, {"kind": "live"}, format="json").status_code, 403)
        self.assertEqual(self.client.post(url, {"kind": "terminal"}, format="json").status_code, 403)

        # 4. 仅授予 node.view：live 成功，terminal 仍被拒（403）
        from src.apps.core.authz.resource.cache import invalidate_resource_authz_cache
        from src.apps.permission_manager.models import ResourceGrant

        ResourceGrant.objects.create(
            principal_type="user",
            principal_id=self.regular_user.id,
            scope_type="node",
            scope_id=str(node.uuid),
            permission_codes=["node.view"],
            effect="allow",
        )
        invalidate_resource_authz_cache(immediate=True)

        live_resp = self.client.post(url, {"kind": "live"}, format="json")
        self.assertEqual(live_resp.status_code, 200)
        live_data = live_resp.json()["data"]
        self.assertEqual(live_data["expires_in"], 30)
        self.assertNotIn("node_sign_key", live_data)
        self.assertIn(f"/ws/node/live/{node.uuid}/?ticket=", live_data["ws_url"])
        stored_live = json.loads(self.redis_stub.get(f"{CACHE_PREFIX_WS_BROWSER_TICKET}{live_data['ticket']}"))
        self.assertEqual(stored_live["kind"], "live")
        self.assertEqual(stored_live["user_id"], self.regular_user.id)
        self.assertEqual(stored_live["expires_at"], stored_live["issued_at"] + 30)
        self.assertFalse(stored_live["allow_pivot"])
        self.assertNotIn("node_sign_key", stored_live)

        self.assertEqual(self.client.post(url, {"kind": "terminal"}, format="json").status_code, 403)

        # 5. 授予 node.terminal.connect（无 terminal.pivot）：本机 SSH 成功，非本机 host 403
        ResourceGrant.objects.create(
            principal_type="user",
            principal_id=self.regular_user.id,
            scope_type="node",
            scope_id=str(node.uuid),
            permission_codes=["node.terminal.connect"],
            effect="allow",
        )
        invalidate_resource_authz_cache(immediate=True)

        # 拒绝明文 password 与未知字段
        self.assertEqual(
            self.client.post(url, {"kind": "terminal", "password": "plain"}, format="json").status_code,
            400,
        )
        self.assertEqual(
            self.client.post(url, {"kind": "terminal", "unknown": 1}, format="json").status_code,
            400,
        )

        # 配置危险命令拦截规则
        cfg = Config()
        cfg.terminal_audit.enable.set(True)
        cfg.terminal_audit.danger_command_mode.set("block")
        cfg.terminal_audit.disable_command_list.set("rm -rf /")
        cfg.terminal_audit.warn_command_list.set("reboot")
        Settings.save_config(cfg)

        enc_pw = encrypt_password_envelope("ssh-pass-2026")
        term_resp = self.client.post(
            url,
            {
                "kind": "terminal",
                "username": "root",
                "encrypted_password": enc_pw,
            },
            format="json",
        )
        self.assertEqual(term_resp.status_code, 200)
        term_data = term_resp.json()["data"]
        self.assertEqual(term_data["expires_in"], 30)
        self.assertNotIn("node_sign_key", term_data)
        self.assertIn(f"/ws/node/terminal/{node.uuid}/?ticket=", term_data["ws_url"])
        redis_entry = self.redis_stub.kv[f"{CACHE_PREFIX_WS_BROWSER_TICKET}{term_data['ticket']}"]
        self.assertEqual(redis_entry[1], 30)
        stored_term = json.loads(redis_entry[0])
        self.assertEqual(stored_term["expires_at"], stored_term["issued_at"] + 30)
        self.assertFalse(stored_term["allow_pivot"])
        self.assertEqual(stored_term["disable_command_list"], "rm -rf /")
        self.assertEqual(stored_term["node_sign_key"], plain_token)
        self.assertEqual(stored_term["terminal"]["host"], "127.0.0.1")
        self.assertEqual(stored_term["terminal"]["command_policy"]["danger_command_mode"], "block")
        self.assertEqual(stored_term["terminal"]["command_policy"]["disable_command_list"], "rm -rf /")

        # 节点密钥能解密加密后的 SSH 密码
        decrypted = decrypt_ephemeral_token(
            plain_token.encode("utf-8"),
            stored_term["terminal"]["password_encrypted"],
            domain="node_terminal_credential",
            max_age_seconds=30,
        )
        self.assertEqual(decrypted["password"], "ssh-pass-2026")

        # 缺乏 terminal.pivot 时跳板目标被拒
        self.assertEqual(
            self.client.post(url, {"kind": "terminal", "host": "93.184.216.34"}, format="json").status_code,
            403,
        )

        # 6. 超管持有 terminal.pivot，但内网/云元数据 IP 必须被 SSRF 拦截（403）
        self.auth_client(self.admin_token)
        for blocked_host in ("10.0.0.5", "192.168.1.10", "169.254.169.254"):
            ssrf_resp = self.client.post(
                url,
                {"kind": "terminal", "host": blocked_host, "port": 22},
                format="json",
            )
            self.assertEqual(ssrf_resp.status_code, 403, msg=f"{blocked_host} should be blocked")
            self.assertEqual(ssrf_resp.json()["code"], "SSRF_BLOCKED")

        # 公网 IP 跳板成功
        pivot_resp = self.client.post(
            url,
            {"kind": "terminal", "host": "93.184.216.34", "port": 2222, "username": "ops"},
            format="json",
        )
        self.assertEqual(pivot_resp.status_code, 200)
        stored_pivot = json.loads(
            self.redis_stub.get(f"{CACHE_PREFIX_WS_BROWSER_TICKET}{pivot_resp.json()['data']['ticket']}")
        )
        self.assertTrue(stored_pivot["allow_pivot"])
        self.assertEqual(stored_pivot["node_sign_key"], plain_token)
        self.assertEqual(stored_pivot["terminal"]["host"], "93.184.216.34")
        self.assertEqual(stored_pivot["terminal"]["port"], 2222)

    def test_system_sync_initializes_ca_and_backfills_crl_and_manifest_validates(self):
        from src.apps.core.modules.registry import default_module_registry
        from src.apps.install.services.system_sync import _run_sync_steps

        violations = default_module_registry.validate()
        self.assertEqual(violations, [])

        node = self.create_node("sync-crl-node")
        ca = ensure_active_ca()
        now = timezone.now()
        NodeCertificate.objects.create(
            serial_number="deadbeef01",
            node=node,
            authority=ca,
            fingerprint_sha256="a" * 64,
            issued_at=now - timedelta(days=5),
            expires_at=now + timedelta(days=25),
            revoked_at=now - timedelta(hours=1),
            revoke_reason="sync-test",
        )
        NodeCertificate.objects.create(
            serial_number="expired02",
            node=node,
            authority=ca,
            fingerprint_sha256="b" * 64,
            issued_at=now - timedelta(days=40),
            expires_at=now - timedelta(days=1),
            revoked_at=now - timedelta(days=5),
            revoke_reason="expired",
        )

        self.redis_stub.kv.clear()
        self.redis_stub.zsets.clear()
        with self.captureOnCommitCallbacks(execute=True):
            _run_sync_steps()

        self.assertIsNotNone(get_active_ca(auto_init=False))
        self.assertEqual(self.redis_stub.get(CACHE_KEY_PKI_ACTIVE_CA_PEM), ca.cert_pem)
        self.assertTrue(is_certificate_revoked_in_crl("deadbeef01"))
        self.assertFalse(is_certificate_revoked_in_crl("expired02"))


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
)
class NodeBootstrapConcurrencyTests(TransactionBaseTestCase):
    """并发抢兑同一一次性 Bootstrap Token，必须仅 1 个成功、其余返回 401。"""

    def test_concurrent_bootstrap_token_race_only_one_succeeds(self):
        node = self.create_node("concurrent-enroll-node")
        ensure_active_ca()
        issued = issue_bootstrap_token(str(node.uuid), created_by=self.admin_user)
        raw_token = issued["bootstrap_token"]
        csr_pem = _build_csr(ec.generate_private_key(ec.SECP256R1()))

        workers = 8
        barrier = threading.Barrier(workers)

        def _attempt():
            close_old_connections()
            barrier.wait(timeout=5)
            try:
                res = enroll_node(
                    node_uuid=str(node.uuid),
                    csr_pem=csr_pem,
                    bootstrap_token=raw_token,
                )
                return ("ok", res["serial_number"])
            except Exception as exc:
                return ("err", getattr(exc, "http_status", type(exc).__name__))
            finally:
                close_old_connections()

        with ThreadPoolExecutor(max_workers=workers) as pool:
            results = list(pool.map(lambda _: _attempt(), range(workers)))

        successes = [r for r in results if r[0] == "ok"]
        failures = [r for r in results if r[0] == "err"]
        self.assertEqual(len(successes), 1, msg=f"results={results}")
        self.assertEqual(len(failures), workers - 1, msg=f"results={results}")
        self.assertEqual(NodeCertificate.objects.filter(node=node).count(), 1)
