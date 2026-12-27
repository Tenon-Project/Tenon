"""节点 mTLS PKI CA 管理（ECDSA P-256 内置根 CA + 外部 CA 挂载与分发）。"""
from __future__ import annotations

import datetime as dt
import ipaddress
import os
import tempfile
from collections.abc import Iterable
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from django.conf import settings
from django.core.cache import cache
from django.core.exceptions import ImproperlyConfigured
from django.db import transaction
from django.utils import timezone

from src.apps.core.crypto.symmetric import CryptoSymmetricError, SymmetricCipher
from src.apps.node_manager.models import NodeCertificateAuthority
from src.util.cache_keys import CACHE_KEY_PKI_ACTIVE_CA_PEM
from src.util.logger import Log
from src.util.redis_client import get_redis_client

_CA_KEY_CIPHER_DOMAIN = "node_pki_ca"
_BUILTIN_CA_NAME = "Tenon Builtin Node CA"
_BUILTIN_CA_VALIDITY_DAYS = 3650
_DEFAULT_LEAF_VALIDITY_DAYS = 30
_MAX_EXTERNAL_PEM_BYTES = 256 * 1024


class NodePkiError(RuntimeError):
    """节点 PKI / CA 初始化或签发异常。"""


def _ca_cipher() -> SymmetricCipher:
    """构造 CA 私钥加解密器（以 SECRET_KEY 派生，绑定固定域）。

    Returns:
        对称加解密器实例。

    Raises:
        NodePkiError: SECRET_KEY 未配置。
    """
    secret = str(getattr(settings, "SECRET_KEY", "") or "")
    if not secret:
        raise NodePkiError("SECRET_KEY 未配置，无法加解密 CA 私钥")
    return SymmetricCipher(secret.encode("utf-8"), domain=_CA_KEY_CIPHER_DOMAIN)


def _encrypt_ca_private_key(private_key_pem: bytes, fingerprint: str) -> str:
    """以 CA 证书指纹为附加认证数据（AAD）加密 CA 私钥 PEM。

    Args:
        private_key_pem: 私钥 PEM 字节。
        fingerprint: CA 证书 SHA-256 指纹（作为 AAD）。

    Returns:
        密文字符串。
    """
    return _ca_cipher().encrypt(private_key_pem, aad=fingerprint.encode("ascii"))


def _decrypt_ca_private_key(ciphertext: str, fingerprint: str) -> bytes:
    """解密 CA 私钥密文并以指纹校验附加认证数据。

    Args:
        ciphertext: 私钥密文。
        fingerprint: CA 证书 SHA-256 指纹（作为 AAD）。

    Returns:
        私钥 PEM 字节。

    Raises:
        NodePkiError: 密文为空或解密失败。
    """
    if not ciphertext:
        raise NodePkiError("CA 私钥密文为空")
    try:
        return _ca_cipher().decrypt(ciphertext, aad=fingerprint.encode("ascii"))
    except CryptoSymmetricError as exc:
        raise NodePkiError("CA 私钥解密失败") from exc


def get_shared_ca_path() -> Path:
    """返回共享活跃 CA 公钥 PEM 输出路径。"""
    configured = str(os.getenv("TENON_PKI_SHARED_CA_PATH") or "").strip()
    if configured:
        return Path(configured)
    data_dir = Path(getattr(settings, "DATA_DIR", Path(settings.BASE_DIR) / "data"))
    return data_dir / "pki" / "ca.crt"


def _write_shared_ca_file(cert_pem: str) -> None:
    """原子写入共享 CA 公钥 PEM 文件（临时文件 + rename）。

    Args:
        cert_pem: CA 公钥 PEM 文本。
    """
    target = get_shared_ca_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".ca-", suffix=".tmp", dir=str(target.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(cert_pem)
        os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, target)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _write_redis_active_ca(cert_pem: str) -> None:
    """把活跃 CA 公钥 PEM 写入 Redis；写入失败时记警告不阻断。

    Args:
        cert_pem: CA 公钥 PEM 文本。
    """
    try:
        client = get_redis_client(key=CACHE_KEY_PKI_ACTIVE_CA_PEM, write=True)
        client.set(CACHE_KEY_PKI_ACTIVE_CA_PEM, cert_pem)
    except ImproperlyConfigured:
        # 单元测试使用 LocMemCache 时退回 cache.set
        cache.set(CACHE_KEY_PKI_ACTIVE_CA_PEM, cert_pem, timeout=None)
    except Exception as exc:
        Log.warning(f"[NodePKI] 写入 Redis {CACHE_KEY_PKI_ACTIVE_CA_PEM} 失败: {exc}")


def publish_active_ca_artifacts(cert_pem: str) -> None:
    """将活跃 CA 公钥 PEM 同步到共享文件路径与 Redis 键。"""
    if not cert_pem:
        return
    try:
        _write_shared_ca_file(cert_pem)
    except Exception as exc:
        Log.warning(f"[NodePKI] 写入共享 CA 文件失败: {exc}")
    _write_redis_active_ca(cert_pem)


def _public_keys_equal(left: object, right: object) -> bool:
    """比较两个公钥对象的 DER 编码是否一致。"""
    if not hasattr(left, "public_bytes") or not hasattr(right, "public_bytes"):
        return False
    try:
        left_der = left.public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        right_der = right.public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return left_der == right_der
    except Exception:
        return False


def _signing_algorithm_for_ca_key(private_key: object) -> hashes.HashAlgorithm:
    """按 CA 私钥类型选择签名哈希算法。

    Args:
        private_key: CA 私钥对象。

    Returns:
        对应的哈希算法实例。

    Raises:
        NodePkiError: ECDSA 曲线弱于 P-256、RSA 短于 2048 位或私钥类型不支持。
    """
    if isinstance(private_key, ec.EllipticCurvePrivateKey):
        if isinstance(private_key.curve, ec.SECP256R1):
            return hashes.SHA256()
        if isinstance(private_key.curve, ec.SECP384R1):
            return hashes.SHA384()
        if isinstance(private_key.curve, ec.SECP521R1):
            return hashes.SHA512()
        raise NodePkiError("外部 CA ECDSA 曲线至少需为 P-256")
    if isinstance(private_key, rsa.RSAPrivateKey):
        if private_key.key_size < 2048:
            raise NodePkiError("外部 CA RSA 密钥长度至少需为 2048 位")
        return hashes.SHA256()
    raise NodePkiError("不支持的 CA 私钥类型")


def _validate_ca_material(
    cert_pem_bytes: bytes,
    key_pem_bytes: bytes,
) -> tuple[x509.Certificate, object, str]:
    """校验 CA 证书与私钥材料并返回证书、私钥与指纹。

    Args:
        cert_pem_bytes: CA 证书 PEM 字节。
        key_pem_bytes: CA 私钥 PEM 字节。

    Returns:
        ``(cert, private_key, fingerprint)``。

    Raises:
        NodePkiError: PEM 无法解析、缺少 BasicConstraints.ca、不在有效期、
            私钥强度不足或证书与私钥不匹配。
    """
    try:
        cert = x509.load_pem_x509_certificate(cert_pem_bytes)
    except Exception as exc:
        raise NodePkiError("CA 证书 PEM 无法解析") from exc

    try:
        basic = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    except x509.ExtensionNotFound as exc:
        raise NodePkiError("CA 证书缺少 BasicConstraints 扩展") from exc
    if not basic.ca:
        raise NodePkiError("CA 证书 BasicConstraints.ca 必须为 True")

    now = timezone.now()
    if not (cert.not_valid_before_utc <= now < cert.not_valid_after_utc):
        raise NodePkiError("CA 证书不在有效期内")

    try:
        private_key = serialization.load_pem_private_key(key_pem_bytes, password=None)
    except Exception as exc:
        raise NodePkiError("CA 私钥 PEM 无法解析") from exc

    _signing_algorithm_for_ca_key(private_key)
    if not _public_keys_equal(private_key.public_key(), cert.public_key()):
        raise NodePkiError("CA 证书与私钥不匹配")

    fingerprint = cert.fingerprint(hashes.SHA256()).hex()
    return cert, private_key, fingerprint


def _generate_builtin_ca_material() -> tuple[x509.Certificate, ec.EllipticCurvePrivateKey, str, bytes, str]:
    """生成内置 ECDSA P-256 自签 CA 材料。

    Returns:
        ``(cert, private_key, cert_pem, key_pem_bytes, fingerprint)``。
    """
    private_key = ec.generate_private_key(ec.SECP256R1())
    now = dt.datetime.now(dt.UTC)
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Tenon"),
            x509.NameAttribute(NameOID.COMMON_NAME, _BUILTIN_CA_NAME),
        ]
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=_BUILTIN_CA_VALIDITY_DAYS))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(private_key.public_key()),
            critical=False,
        )
        .sign(private_key, hashes.SHA256())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")
    key_pem_bytes = private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    fingerprint = cert.fingerprint(hashes.SHA256()).hex()
    return cert, private_key, cert_pem, key_pem_bytes, fingerprint


def _read_external_ca_paths() -> tuple[Path, Path] | None:
    """读取外部 CA 证书与私钥路径配置。

    Returns:
        两个文件路径；两项环境变量均未配置时返回 None。

    Raises:
        NodePkiError: 只配置了其中一项、文件不存在或大小超限。
    """
    cert_path_raw = str(os.getenv("TENON_EXTERNAL_CA_CERT_PATH") or "").strip()
    key_path_raw = str(os.getenv("TENON_EXTERNAL_CA_KEY_PATH") or "").strip()
    if not cert_path_raw and not key_path_raw:
        return None
    if not cert_path_raw or not key_path_raw:
        raise NodePkiError(
            "TENON_EXTERNAL_CA_CERT_PATH 与 TENON_EXTERNAL_CA_KEY_PATH 必须同时配置"
        )
    cert_path = Path(cert_path_raw)
    key_path = Path(key_path_raw)
    if not cert_path.is_file() or not key_path.is_file():
        raise NodePkiError("外部 CA 证书或私钥文件不存在")
    if cert_path.stat().st_size > _MAX_EXTERNAL_PEM_BYTES or key_path.stat().st_size > _MAX_EXTERNAL_PEM_BYTES:
        raise NodePkiError("外部 CA 文件大小超出限制")
    return cert_path, key_path


def ensure_active_ca() -> NodeCertificateAuthority:
    """幂等初始化并激活节点 CA（外部 CA 优先，否则生成/复用内置 ECDSA P-256 CA）。"""
    external_paths = _read_external_ca_paths()
    now = timezone.now()

    with transaction.atomic():
        if external_paths is not None:
            cert_path, key_path = external_paths
            cert_bytes = cert_path.read_bytes()
            key_bytes = key_path.read_bytes()
            cert, _priv, fingerprint = _validate_ca_material(cert_bytes, key_bytes)
            cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")
            encrypted_key = _encrypt_ca_private_key(key_bytes, fingerprint)
            cn_attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
            ca_name = str(cn_attrs[0].value)[:128] if cn_attrs else "External Node CA"

            existing = (
                NodeCertificateAuthority.objects.select_for_update()
                .filter(fingerprint_sha256=fingerprint)
                .first()
            )
            NodeCertificateAuthority.objects.filter(is_active=True).exclude(
                fingerprint_sha256=fingerprint
            ).update(is_active=False)

            if existing is not None:
                existing.name = ca_name
                existing.source = NodeCertificateAuthority.Source.EXTERNAL
                existing.cert_pem = cert_pem
                existing.private_key_ciphertext = encrypted_key
                existing.not_before = cert.not_valid_before_utc
                existing.not_after = cert.not_valid_after_utc
                existing.is_active = True
                existing.save(
                    update_fields=[
                        "name",
                        "source",
                        "cert_pem",
                        "private_key_ciphertext",
                        "not_before",
                        "not_after",
                        "is_active",
                    ]
                )
                ca = existing
            else:
                ca = NodeCertificateAuthority.objects.create(
                    name=ca_name,
                    source=NodeCertificateAuthority.Source.EXTERNAL,
                    cert_pem=cert_pem,
                    private_key_ciphertext=encrypted_key,
                    fingerprint_sha256=fingerprint,
                    is_active=True,
                    not_before=cert.not_valid_before_utc,
                    not_after=cert.not_valid_after_utc,
                )
        else:
            active_ca = (
                NodeCertificateAuthority.objects.select_for_update()
                .filter(is_active=True)
                .first()
            )
            if (
                active_ca is not None
                and active_ca.source == NodeCertificateAuthority.Source.BUILTIN
                and active_ca.not_after > now
            ):
                ca = active_ca
            else:
                reusable_builtin = (
                    NodeCertificateAuthority.objects.select_for_update()
                    .filter(
                        source=NodeCertificateAuthority.Source.BUILTIN,
                        not_after__gt=now,
                    )
                    .order_by("-created_at")
                    .first()
                )
                if reusable_builtin is not None:
                    NodeCertificateAuthority.objects.filter(is_active=True).exclude(
                        pk=reusable_builtin.pk
                    ).update(is_active=False)
                    reusable_builtin.is_active = True
                    reusable_builtin.save(update_fields=["is_active"])
                    ca = reusable_builtin
                else:
                    cert, _priv, cert_pem, key_pem_bytes, fingerprint = _generate_builtin_ca_material()
                    encrypted_key = _encrypt_ca_private_key(key_pem_bytes, fingerprint)
                    NodeCertificateAuthority.objects.filter(is_active=True).update(is_active=False)
                    ca = NodeCertificateAuthority.objects.create(
                        name=_BUILTIN_CA_NAME,
                        source=NodeCertificateAuthority.Source.BUILTIN,
                        cert_pem=cert_pem,
                        private_key_ciphertext=encrypted_key,
                        fingerprint_sha256=fingerprint,
                        is_active=True,
                        not_before=cert.not_valid_before_utc,
                        not_after=cert.not_valid_after_utc,
                    )

        active_pem = ca.cert_pem
        transaction.on_commit(lambda: publish_active_ca_artifacts(active_pem))

    return ca


def get_active_ca(*, auto_init: bool = False) -> NodeCertificateAuthority | None:
    """查询当前活跃节点 CA；auto_init=True 时缺失则自动初始化。"""
    now = timezone.now()
    ca = NodeCertificateAuthority.objects.filter(is_active=True, not_after__gt=now).first()
    if ca is not None:
        return ca
    if auto_init:
        return ensure_active_ca()
    return None


def get_active_ca_pem(*, auto_init: bool = True) -> str:
    """返回当前活跃节点 CA 公钥 PEM。"""
    ca = get_active_ca(auto_init=auto_init)
    if ca is None:
        raise NodePkiError("当前无活跃节点 CA")
    return ca.cert_pem


def load_ca_signing_material(ca: NodeCertificateAuthority) -> tuple[x509.Certificate, object]:
    """加载并解密 CA 证书与签名私钥。"""
    key_pem_bytes = _decrypt_ca_private_key(ca.private_key_ciphertext, ca.fingerprint_sha256)
    cert, private_key, fingerprint = _validate_ca_material(
        ca.cert_pem.encode("utf-8"),
        key_pem_bytes,
    )
    if fingerprint != ca.fingerprint_sha256:
        raise NodePkiError("CA 指纹与数据库记录不一致")
    return cert, private_key


def sign_leaf_certificate(
    ca: NodeCertificateAuthority,
    csr: x509.CertificateSigningRequest,
    *,
    node_uuid: str,
    validity_days: int = _DEFAULT_LEAF_VALIDITY_DAYS,
) -> tuple[x509.Certificate, str, str, str]:
    """使用活跃 CA 签发节点 mTLS 叶证书，强制写入 CN=<node_uuid> 与 SPIFFE SAN URI。

    Args:
        ca: 用于签发的活跃 CA 记录。
        csr: 节点提交的 CSR。
        node_uuid: 节点 UUID；写入证书 CN 与 SPIFFE SAN URI。
        validity_days: 叶证书有效期天数；不超过 CA 剩余有效期。

    Returns:
        ``(certificate, cert_pem, serial_hex, fingerprint_sha256)``。
    """
    ca_cert, ca_key = load_ca_signing_material(ca)
    now = dt.datetime.now(dt.UTC)
    node_uuid_str = str(node_uuid)
    spiffe_uri = f"spiffe://tenon.local/node/{node_uuid_str}"
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, node_uuid_str)])
    csr_pub = csr.public_key()
    is_rsa_leaf = isinstance(csr_pub, rsa.RSAPublicKey)

    not_after = min(now + dt.timedelta(days=validity_days), ca_cert.not_valid_after_utc)
    if not_after <= now:
        raise NodePkiError("CA 证书已临近或超过有效期，无法签发叶证书")

    serial_int = x509.random_serial_number()
    serial_hex = format(serial_int, "x")
    hash_alg = _signing_algorithm_for_ca_key(ca_key)

    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(csr_pub)
        .serial_number(serial_int)
        .not_valid_before(now - dt.timedelta(minutes=2))
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=is_rsa_leaf,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),
            critical=False,
        )
        .add_extension(
            x509.SubjectAlternativeName([x509.UniformResourceIdentifier(spiffe_uri)]),
            critical=False,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(csr_pub),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_cert.public_key()),
            critical=False,
        )
        .sign(ca_key, algorithm=hash_alg)
    )
    cert_pem = certificate.public_bytes(serialization.Encoding.PEM).decode("utf-8")
    fingerprint = certificate.fingerprint(hashes.SHA256()).hex()
    return certificate, cert_pem, serial_hex, fingerprint


def _gateway_server_names(extra_names: Iterable[str] | None = None) -> tuple[str, ...]:
    """汇总网关服务端证书 SAN 名称（内置名 + 环境变量 + 调用方追加）。

    Args:
        extra_names: 调用方追加的额外名称。

    Returns:
        去重后的名称元组。
    """
    raw = str(
        os.getenv("TENON_GATEWAY_SERVER_NAME")
        or os.getenv("GATEWAY_TLS_SERVER_NAME")
        or ""
    )
    names: list[str] = ["localhost", "node_gateway", "127.0.0.1"]
    names.extend(part.strip() for part in raw.split(",") if part.strip())
    if extra_names:
        names.extend(str(part).strip() for part in extra_names if str(part).strip())
    return tuple(dict.fromkeys(names))


def _align_gateway_runtime_owner(path: Path, *, mode: int) -> None:
    """把共享卷上的网关文件交给容器内 UID 65532，避免非 root 网关读不到证书/写不了记录。"""
    if os.name != "posix" or os.geteuid() != 0:
        return
    try:
        os.chown(path, 65532, 65532)
        os.chmod(path, mode)
    except OSError as exc:
        Log.warning(f"[NodePKI] 调整网关文件属主失败 path={path}: {exc}")


def _write_private_file_atomic(path: Path, data: bytes, *, mode: int) -> None:
    """原子写入文件并设置权限；失败时清理临时文件。

    Args:
        path: 目标文件路径。
        data: 写入内容。
        mode: 文件权限（如 0o600）。
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}-", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
        os.chmod(path, mode)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def ensure_gateway_server_certificate(
    *,
    extra_server_names: Iterable[str] | None = None,
    validity_days: int = 365,
) -> tuple[Path, Path]:
    """签发并落盘 Go 网关服务端证书（由活跃节点 CA 签发）。

    Returns:
        ``(cert_path, key_path)``，位于 ``DATA_DIR/pki/gateway_server.*``。
        已存在且仍由当前 CA 签发、SAN 覆盖、剩余有效期充足时复用。
    """
    ca = ensure_active_ca()
    ca_cert, ca_key = load_ca_signing_material(ca)
    target_dir = Path(getattr(settings, "DATA_DIR", Path(settings.BASE_DIR) / "data")) / "pki"
    cert_path = target_dir / "gateway_server.crt"
    key_path = target_dir / "gateway_server.key"
    server_names = _gateway_server_names(extra_server_names)
    now = dt.datetime.now(dt.UTC)
    san_names: list[x509.GeneralName] = []
    for name in server_names:
        try:
            san_names.append(x509.IPAddress(ipaddress.ip_address(name)))
        except ValueError:
            san_names.append(x509.DNSName(name))

    if cert_path.is_file() and key_path.is_file():
        try:
            existing_cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
            existing_key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
            existing_cert.verify_directly_issued_by(ca_cert)
            existing_san = existing_cert.extensions.get_extension_for_class(
                x509.SubjectAlternativeName
            ).value
            existing_names = {
                str(value) for value in existing_san.get_values_for_type(x509.DNSName)
            } | {
                str(value) for value in existing_san.get_values_for_type(x509.IPAddress)
            }
            key_matches = (
                existing_key.public_key().public_bytes(
                    serialization.Encoding.DER,
                    serialization.PublicFormat.SubjectPublicKeyInfo,
                )
                == existing_cert.public_key().public_bytes(
                    serialization.Encoding.DER,
                    serialization.PublicFormat.SubjectPublicKeyInfo,
                )
            )
            if (
                key_matches
                and existing_cert.issuer == ca_cert.subject
                and existing_cert.not_valid_after_utc > now + dt.timedelta(days=30)
                and set(server_names).issubset(existing_names)
            ):
                _align_gateway_runtime_owner(cert_path, mode=0o644)
                _align_gateway_runtime_owner(key_path, mode=0o600)
                return cert_path, key_path
        except Exception:
            pass

    server_key = ec.generate_private_key(ec.SECP256R1())
    not_after = min(
        now + dt.timedelta(days=max(1, int(validity_days))),
        ca_cert.not_valid_after_utc,
    )
    if not_after <= now:
        raise NodePkiError("CA 证书已过期，无法签发网关服务端证书")
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, server_names[0])])
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(server_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=2))
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectAlternativeName(san_names), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(server_key.public_key()), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_cert.public_key()),
            critical=False,
        )
        .sign(ca_key, algorithm=_signing_algorithm_for_ca_key(ca_key))
    )
    key_pem = server_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    _write_private_file_atomic(key_path, key_pem, mode=0o600)
    _write_private_file_atomic(
        cert_path,
        certificate.public_bytes(serialization.Encoding.PEM),
        mode=0o644,
    )
    _align_gateway_runtime_owner(cert_path, mode=0o644)
    _align_gateway_runtime_owner(key_path, mode=0o600)
    return cert_path, key_path


__all__ = [
    "NodePkiError",
    "ensure_active_ca",
    "ensure_gateway_server_certificate",
    "get_active_ca",
    "get_active_ca_pem",
    "get_shared_ca_path",
    "load_ca_signing_material",
    "publish_active_ca_artifacts",
    "sign_leaf_certificate",
]
