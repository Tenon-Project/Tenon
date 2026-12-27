"""运行时发布证明校验：ML-DSA 签名验签、字段白名单与漏洞报告门槛。"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from collections.abc import Callable, Mapping
from datetime import datetime, timezone
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PublicKey


DOMAIN = b"TENON_RUNTIME_RELEASE_V2\0"
_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
_NAME = re.compile(r"^[a-z0-9][a-z0-9._-]{0,119}$")
_KEY_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_SEMVER = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")
_SIGNATURE = re.compile(r"^[A-Za-z0-9_-]{6170}$")
_ARCHITECTURES = {
    "x86_64", "amd64", "arm64", "aarch64", "loongarch64", "loong64",
}
_ENVELOPE_FIELDS = frozenset({"attestation", "signature"})
_ATTESTATION_REQUIRED_FIELDS = frozenset({
    "schema_version",
    "key_id",
    "issued_at",
    "name",
    "version",
    "image_digest",
    "extension_digest",
    "architectures",
    "runtime_defaults",
    "config_schema_version",
    "volume_schema_version",
    "min_gateway_version",
    "min_agent_version",
    "min_protocol_version",
    "sbom_ref",
    "vulnerability_report",
})
_ATTESTATION_OPTIONAL_FIELDS = frozenset({"template_definition"})
_VULNERABILITY_FIELDS = frozenset({
    "scanner",
    "scanned_at",
    "critical_count",
    "high_count",
    "report_digest",
})
_KEY_FILE_FIELDS = frozenset({"schema_version", "keys"})
_KEY_ENTRY_FIELDS = frozenset({"key_id", "public_key_base64"})


def _canonical(value: Mapping[str, object]) -> bytes:
    """把证明对象序列化为规范化 JSON 字节（键排序、无多余空白、禁用 NaN）。

    Args:
        value: 待规范化的映射对象。

    Returns:
        UTF-8 编码的规范化 JSON 字节。

    Raises:
        ValueError: 值无法序列化为 JSON 时。
    """
    try:
        return json.dumps(
            value,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as error:
        raise ValueError("release attestation is not canonical JSON") from error


def _integer(value: object, field: str, *, minimum: int = 0) -> int:
    """校验整数字段（拒绝 bool）并检查下界。

    Args:
        value: 待校验的值。
        field: 报错时使用的字段名。
        minimum: 允许的最小值（含）。

    Returns:
        通过校验的整数值。

    Raises:
        ValueError: 值不是整数、为 bool 或小于 minimum 时。
    """
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise ValueError(f"release attestation {field} is invalid")
    return value


def load_runtime_release_public_keys(
    path: str | Path,
) -> dict[str, MLDSA87PublicKey]:
    """从 JSON 文件加载运行时发布公钥环。

    Args:
        path: 公钥文件路径。

    Returns:
        key_id 到 ML-DSA-87 公钥对象的映射。

    Raises:
        ValueError: 文件不可读、字段集合不符、schema 版本非法、无密钥条目、
            key_id 非法或重复、或公钥 Base64 编码无法解析时。
    """
    try:
        payload = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError("release public key file is unavailable or invalid") from error
    if not isinstance(payload, Mapping) or set(payload) != _KEY_FILE_FIELDS:
        raise ValueError("release public key file fields are invalid")
    if payload["schema_version"] != 1:
        raise ValueError("release public key file schema version is invalid")
    entries = payload["keys"]
    if not isinstance(entries, list) or not entries:
        raise ValueError("release public key file contains no keys")
    public_keys: dict[str, MLDSA87PublicKey] = {}
    for entry in entries:
        if not isinstance(entry, Mapping) or set(entry) != _KEY_ENTRY_FIELDS:
            raise ValueError("release public key entry fields are invalid")
        key_id = str(entry["key_id"] or "")
        if not _KEY_ID.fullmatch(key_id):
            raise ValueError("release public key ID is invalid")
        if key_id in public_keys:
            raise ValueError("release public key ID is duplicate")
        encoded = str(entry["public_key_base64"] or "")
        try:
            raw = base64.b64decode(encoded, validate=True)
            public_key = MLDSA87PublicKey.from_public_bytes(raw)
        except (TypeError, ValueError) as error:
            raise ValueError("release public key encoding is invalid") from error
        public_keys[key_id] = public_key
    return public_keys


def default_runtime_release_verifier() -> "RuntimeReleaseVerifier":
    """按生产配置构造默认的发布证明校验器。

    Returns:
        使用配置的公钥文件与最大时效的校验器实例。

    Raises:
        ValueError: 未配置发布公钥文件或公钥文件非法时。
    """
    from .config import (
        RUNTIME_RELEASE_ATTESTATION_MAX_AGE_SECONDS,
        RUNTIME_RELEASE_PUBLIC_KEYS_FILE,
    )

    path = str(RUNTIME_RELEASE_PUBLIC_KEYS_FILE or "")
    if not path:
        raise ValueError("release public key file is not configured")
    return RuntimeReleaseVerifier(
        load_runtime_release_public_keys(path),
        max_age_seconds=RUNTIME_RELEASE_ATTESTATION_MAX_AGE_SECONDS,
    )


class RuntimeReleaseVerifier:
    """发布证明校验器：验签发布证明信封并校验全部字段与时效窗口。"""

    def __init__(
        self,
        public_keys: Mapping[str, MLDSA87PublicKey],
        *,
        now: Callable[[], datetime] | None = None,
        max_age_seconds: int = 7 * 24 * 3600,
    ) -> None:
        """初始化校验器并复制公钥环。

        Args:
            public_keys: key_id 到 ML-DSA-87 公钥的映射，不能为空。
            now: 获取当前时间的可调用对象，缺省为 UTC 当前时间。
            max_age_seconds: 证明最大时效（300 秒至 30 天）。

        Raises:
            ValueError: 公钥环为空、条目非法、或 max_age_seconds 越界时。
        """
        if not isinstance(public_keys, Mapping) or not public_keys:
            raise ValueError("release public key ring is empty")
        copied: dict[str, MLDSA87PublicKey] = {}
        for key_id, public_key in public_keys.items():
            if not _KEY_ID.fullmatch(str(key_id)) or not isinstance(
                public_key, MLDSA87PublicKey
            ):
                raise ValueError("release public key entry is invalid")
            copied[str(key_id)] = public_key
        if (
            isinstance(max_age_seconds, bool)
            or not isinstance(max_age_seconds, int)
            or not 300 <= max_age_seconds <= 30 * 24 * 3600
        ):
            raise ValueError("release attestation max age is invalid")
        self._public_keys = copied
        self._now = now or (lambda: datetime.now(timezone.utc))
        self._max_age_seconds = max_age_seconds

    def verify(self, value: object) -> dict[str, object]:
        """校验发布证明信封：验签、字段白名单、时效窗口与漏洞报告门槛。

        Args:
            value: 待校验的证明信封（attestation + signature）。

        Returns:
            校验通过后的归一化证明字典（含签名引用与哈希）。

        Raises:
            ValueError: 信封/证明字段非法、签名密钥未知、签名无效、schema 版本
                非法、时钟非时区感知、时间戳越界、name/digest/架构/版本字段非法、
                SBOM 引用非法、漏洞报告字段非法、扫描时间越界、或存在 critical/high
                漏洞时。
        """
        if not isinstance(value, Mapping) or set(value) != _ENVELOPE_FIELDS:
            raise ValueError("release envelope fields are invalid")
        attestation = value["attestation"]
        if (
            not isinstance(attestation, Mapping)
            or not _ATTESTATION_REQUIRED_FIELDS.issubset(attestation)
            or set(attestation) - _ATTESTATION_REQUIRED_FIELDS - _ATTESTATION_OPTIONAL_FIELDS
        ):
            raise ValueError("release attestation fields are invalid")
        data = dict(attestation)
        key_id = str(data["key_id"] or "")
        public_key = self._public_keys.get(key_id)
        if public_key is None:
            raise ValueError("release signing key is unknown")
        signature_text = str(value["signature"] or "")
        if not _SIGNATURE.fullmatch(signature_text):
            raise ValueError("release signature encoding is invalid")
        signature = base64.urlsafe_b64decode(signature_text + "==")
        canonical = _canonical(data)
        try:
            public_key.verify(signature, DOMAIN + canonical)
        except InvalidSignature as error:
            raise ValueError("release signature is invalid") from error

        if data["schema_version"] != 2:
            raise ValueError("release attestation schema version is invalid")
        now = self._now()
        if not isinstance(now, datetime) or now.tzinfo is None:
            raise ValueError("release verifier clock must be timezone-aware")
        now_timestamp = int(now.timestamp())
        issued_at = _integer(data["issued_at"], "issued_at", minimum=1)
        if issued_at > now_timestamp + 300 or issued_at < now_timestamp - self._max_age_seconds:
            raise ValueError("release attestation timestamp is outside the allowed window")
        if not _KEY_ID.fullmatch(key_id):
            raise ValueError("release signing key ID is invalid")
        if not _NAME.fullmatch(str(data["name"] or "")):
            raise ValueError("release name is invalid")
        _integer(data["version"], "version", minimum=1)
        for field in ("image_digest", "extension_digest"):
            if not _DIGEST.fullmatch(str(data[field] or "")):
                raise ValueError(f"release {field} is invalid")
        architectures = data["architectures"]
        if (
            not isinstance(architectures, list)
            or not architectures
            or len(architectures) != len(set(architectures))
            or any(item not in _ARCHITECTURES for item in architectures)
        ):
            raise ValueError("release architectures are invalid")
        if not isinstance(data["runtime_defaults"], Mapping):
            raise ValueError("release runtime defaults are invalid")
        if "template_definition" in data and not isinstance(
            data["template_definition"], Mapping
        ):
            raise ValueError("release template definition is invalid")
        for field in (
            "config_schema_version",
            "volume_schema_version",
            "min_protocol_version",
        ):
            _integer(data[field], field, minimum=1)
        for field in ("min_gateway_version", "min_agent_version"):
            if not _SEMVER.fullmatch(str(data[field] or "")):
                raise ValueError(f"release {field} is invalid")
        if not str(data["sbom_ref"] or "").startswith("minio-object://"):
            raise ValueError("release SBOM reference is invalid")

        report = data["vulnerability_report"]
        if not isinstance(report, Mapping) or set(report) != _VULNERABILITY_FIELDS:
            raise ValueError("release vulnerability report fields are invalid")
        scanner = str(report["scanner"] or "").strip()
        if not scanner or len(scanner) > 64:
            raise ValueError("release vulnerability scanner is invalid")
        scanned_at = _integer(report["scanned_at"], "scanned_at", minimum=1)
        if scanned_at > issued_at or scanned_at < now_timestamp - self._max_age_seconds:
            raise ValueError("release vulnerability scan timestamp is invalid")
        critical_count = _integer(report["critical_count"], "critical_count")
        high_count = _integer(report["high_count"], "high_count")
        if critical_count or high_count:
            raise ValueError("release vulnerability report rejects rollout")
        if not _DIGEST.fullmatch(str(report["report_digest"] or "")):
            raise ValueError("release vulnerability report digest is invalid")

        attestation_hash = hashlib.sha256(canonical).hexdigest()
        result = {
            "name": str(data["name"]),
            "version": int(data["version"]),
            "image_digest": str(data["image_digest"]),
            "extension_digest": str(data["extension_digest"]),
            "architectures": list(architectures),
            "runtime_defaults": dict(data["runtime_defaults"]),
            "config_schema_version": int(data["config_schema_version"]),
            "volume_schema_version": int(data["volume_schema_version"]),
            "min_gateway_version": str(data["min_gateway_version"]),
            "min_agent_version": str(data["min_agent_version"]),
            "min_protocol_version": int(data["min_protocol_version"]),
            "sbom_ref": str(data["sbom_ref"]),
            "signature_ref": f"resource-release://{key_id}/{attestation_hash}",
            "release_key_id": key_id,
            "attestation_hash": attestation_hash,
            "vulnerability_state": "clean",
            "verified_at": now,
        }
        if "template_definition" in data:
            result["template_definition"] = dict(data["template_definition"])
        return result


__all__ = [
    "DOMAIN",
    "RuntimeReleaseVerifier",
    "default_runtime_release_verifier",
    "load_runtime_release_public_keys",
]
