#!/usr/bin/env python3
"""Tenon 后量子与强密码学静态策略门禁。

扫描 ``src/``、``Tenon/``、``node/``、``web_develop/src/``、``deploy/``：
- 禁止未豁免的 Fernet、RSA 密钥生成、非 SSH Ed25519 密钥用法、spark-md5、
  JWT HS256、TLSv1.2 配置、openssl ``rsa:2048``，以及未显式声明
  ``usedforsecurity=False`` 的 MD5/SHA1 调用。
- 所有历史兼容回读路径与外部协议豁免（SSH deploy key、S3 Content-MD5、
  阿里云 SMS、SNMP）必须在 ``EXEMPTIONS`` 中显式登记并附理由。
"""

from __future__ import annotations

import argparse
import json
from dataclasses import dataclass
from pathlib import Path
import re
import sys

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]

SCAN_ROOTS = ("src", "Tenon", "node", "web_develop/src", "deploy")
SKIP_DIRS = {
    ".git",
    "__pycache__",
    "node_modules",
    "dist",
    "build",
    ".venv",
    "venv",
    "migrations",
    "plugin_migrations",
    "tests",
}
SCAN_SUFFIXES = {".py", ".ts", ".tsx", ".js", ".mjs", ".vue", ".sh", ".conf", ".example"}


@dataclass(frozen=True)
class PolicyRule:
    """单条静态密码学策略正则规则。"""
    rule_id: str
    pattern: re.Pattern[str]
    message: str


RULES: tuple[PolicyRule, ...] = (
    PolicyRule(
        "no_fernet",
        re.compile(r"\b(?:Fernet|MultiFernet)\b"),
        "禁止使用对称 Fernet（请迁移至 src.apps.core.crypto.SymmetricCipher AES-256-GCM）",
    ),
    PolicyRule(
        "no_rsa_keygen",
        re.compile(r"\brsa\.generate_private_key\b|\bRSAKey\.generate\b"),
        "禁止生成 RSA 非对称密钥（请使用 ML-KEM-1024 / ML-DSA-87 或 documented PKI）",
    ),
    PolicyRule(
        "no_ed25519_keypair",
        re.compile(r"\b(?:Ed25519PrivateKey|Ed25519PublicKey)\b"),
        "禁止新引入 Ed25519 非 SSH 协议签名/证书用法（请使用 ML-DSA-87 或 runtime_control.pki）",
    ),
    PolicyRule(
        "no_spark_md5",
        re.compile(r"\bspark-md5\b|SparkMD5"),
        "禁止使用 spark-md5（请使用 @noble/hashes SHA-256）",
    ),
    PolicyRule(
        "no_jwt_hs256",
        re.compile(r"""["']HS256["']"""),
        "禁止使用 JWT HS256（请使用 HS512）",
    ),
    PolicyRule(
        "no_openssl_rsa2048",
        re.compile(r"rsa:2048"),
        "禁止自签脚本使用 rsa:2048（请使用 secp384r1 / ML-DSA-87）",
    ),
    PolicyRule(
        "no_tlsv12",
        re.compile(r"\bTLSv1\.2\b|\bTLSv1_2\b"),
        "禁止配置 TLSv1.2（请使用 TLSv1.3 + PQ 混合密钥交换）",
    ),
    PolicyRule(
        "no_security_md5",
        re.compile(r"\bhashlib\.md5\s*\((?!.*usedforsecurity\s*=\s*False)"),
        "hashlib.md5 仅可用于非安全校验且必须显式传 usedforsecurity=False",
    ),
    PolicyRule(
        "no_security_sha1",
        re.compile(r"\bhashlib\.sha1\s*\((?!.*usedforsecurity\s*=\s*False)"),
        "hashlib.sha1 仅可用于非安全校验且必须显式传 usedforsecurity=False",
    ),
)

# (相对路径, rule_id) -> 豁免理由
EXEMPTIONS: dict[tuple[str, str], str] = {
    ("src/apps/core/crypto/symmetric.py", "no_fernet"): "受 TENON_ALLOW_LEGACY_FERNET_READ 开关控制的旧版 Fernet 仅读兼容回退",
    ("Tenon/settings.py", "no_fernet"): "install_config 旧版 __server_manager_install_encrypted__ Fernet 密文兼容回读",
    ("src/apps/install/api/config_manager.py", "no_fernet"): "install_config 旧版 fernet:v1/遗留标记密文兼容回读",
    ("src/apps/command_tool/management/commands/migrate_crypto_secrets.py", "no_fernet"): "离线 Fernet -> AES-256-GCM 迁移命令",
    ("src/apps/container_image/utils/crypto.py", "no_fernet"): "镜像仓库凭据旧版 Fernet 密文平滑回读与重加密迁移",
    ("src/apps/plugin/core/secrets.py", "no_fernet"): "插件密钥旧版 Fernet 密文平滑回读与重加密迁移",
    ("src/apps/node_manager/utils/nodeUtil.py", "no_fernet"): "节点敏感字段旧版 Fernet 密文平滑回读",
    ("src/apps/node_manager/services/node_installer/credential_store.py", "no_fernet"): "SSH 凭据旧版 Fernet 密文平滑回读",
    ("src/apps/plugin/core/node_bundle_signing.py", "no_ed25519_keypair"): "明确拒绝旧版 Ed25519 发布签名包的负向/解析防护类型引用",
    ("node/node_agent/plugins/bundle_trust.py", "no_ed25519_keypair"): "仅用于在注释中说明拒绝旧版 Ed25519 包/或负向边界校验",
}

EXEMPT_SUFFIXES: dict[tuple[str, str], str] = {
    ("backend/services/deploy_key_material.py", "no_ed25519_keypair"): "Gitea/OpenSSH 外部 Git 协议仅支持 ssh-ed25519 部署密钥（外部协议豁免）",
}


def should_skip(path: Path) -> bool:
    """判断路径是否应排除在密码学策略扫描之外。

    Args:
        path: 相对于仓库根目录的文件路径。

    Returns:
        需要跳过时返回 ``True``，否则返回 ``False``。
    """
    if any(part in SKIP_DIRS for part in path.parts):
        return True
    posix = path.as_posix()
    return posix.startswith("deploy/static/") or path.name.endswith((".test.ts", ".spec.ts"))


def scan_repository(root: Path = REPOSITORY_ROOT) -> list[dict[str, object]]:
    """扫描已配置的源码根目录，收集密码学策略违规项。

    Args:
        root: 待扫描的仓库根目录。

    Returns:
        包含文件、行号、规则、提示消息与代码片段的违规记录列表。
    """
    violations: list[dict[str, object]] = []
    for base in SCAN_ROOTS:
        base_dir = root / base
        if not base_dir.exists():
            continue
        for file_path in sorted(base_dir.rglob("*")):
            if not file_path.is_file() or file_path.is_symlink():
                continue
            if file_path.suffix not in SCAN_SUFFIXES and file_path.name != "nginx-entrypoint.sh":
                continue
            rel = file_path.relative_to(root).as_posix()
            if should_skip(file_path.relative_to(root)):
                continue
            # 同时跳过 tests/ 目录之外的单文件测试辅助脚本（如 test_*.py）
            if file_path.name.startswith("test_") and file_path.suffix == ".py":
                continue
            try:
                text = file_path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            for line_no, line in enumerate(text.splitlines(), start=1):
                stripped = line.lstrip()
                if stripped.startswith("#"):
                    continue
                for rule in RULES:
                    if rule.pattern.search(line):
                        if (rel, rule.rule_id) in EXEMPTIONS or any(
                            rel.endswith(suffix) and suffix_rule == rule.rule_id
                            for suffix, suffix_rule in EXEMPT_SUFFIXES
                        ):
                            continue
                        violations.append(
                            {
                                "file": rel,
                                "line": line_no,
                                "rule": rule.rule_id,
                                "message": rule.message,
                                "snippet": line.strip()[:160],
                            }
                        )
    return violations


def main() -> int:
    """执行密码学策略 CLI 检查并输出 JSON 或文本结果。

    Returns:
        未发现违规时返回 ``0``，否则返回 ``1``。
    """
    parser = argparse.ArgumentParser(description="检查 Tenon 仓库后量子与强密码学合规策略")
    parser.add_argument("--json", action="store_true", help="输出 JSON 格式结果")
    args = parser.parse_args()
    violations = scan_repository()
    if args.json:
        print(
            json.dumps(
                {
                    "ok": not violations,
                    "violations": violations,
                    "exemptions_count": len(EXEMPTIONS) + len(EXEMPT_SUFFIXES),
                },
                ensure_ascii=False,
                indent=2,
            )
        )
    else:
        if not violations:
            print(
                f"[crypto-policy] OK (0 violations, {len(EXEMPTIONS) + len(EXEMPT_SUFFIXES)} documented exemptions)"
            )
        else:
            for item in violations:
                print(
                    f"[crypto-policy] FAIL {item['file']}:{item['line']} "
                    f"[{item['rule']}] {item['message']}\n  {item['snippet']}"
                )
    return 0 if not violations else 1


if __name__ == "__main__":
    raise SystemExit(main())
