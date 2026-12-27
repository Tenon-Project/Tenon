"""将存量 Fernet 密文（DB 与 data/config.json）离线迁移为 enc:v2 AES-256-GCM。"""
from __future__ import annotations

import json
from dataclasses import dataclass

from django.core.management.base import BaseCommand, CommandError
from django.db import transaction

from src.apps.container_image.models import DockerRegistryAccount
from src.apps.container_image.utils.crypto import (
    decrypt_registry_password,
    encrypt_registry_password,
)
from src.apps.core.crypto.symmetric import is_v2_ciphertext
from src.apps.core.llm.models import LLMProviderSecret
from src.apps.install.api import config_manager
from src.apps.node_manager.models import Node, NodeSshCredential
from src.apps.node_manager.services.node_installer.credential_store import (
    decrypt_text as decrypt_ssh_text,
    encrypt_text as encrypt_ssh_text,
)
from src.apps.node_manager.utils.nodeUtil import (
    decrypt_node_token_secret,
    encrypt_node_token_secret,
)
from src.apps.plugin.core.secrets import get_secret_service
from src.apps.plugin.models import PluginSecret


@dataclass
class _CategoryStats:
    """汇总单个类别密文迁移结果的计数器。"""

    name: str
    already_v2: int = 0
    migrated: int = 0
    failed: int = 0


class Command(BaseCommand):
    """将数据库与配置文件中的旧版 Fernet 密文批量重加密为 enc:v2。"""

    help = "将数据库与 data/config.json 中的旧版 Fernet 密文批量重加密为 enc:v2 (AES-256-GCM)"

    def add_arguments(self, parser):
        """注册 ``--dry-run`` 与 ``--verify`` 命令选项。

        Args:
            parser: Django 管理命令参数解析器。
        """
        parser.add_argument(
            "--dry-run",
            action="store_true",
            help="仅统计待迁移密文数量，不写入数据库或配置文件",
        )
        parser.add_argument(
            "--verify",
            action="store_true",
            help="迁移后回读校验所有 enc:v2 密文均可正常解密",
        )

    def handle(self, *args, **options):
        """遍历全部密钥存储执行密文迁移并输出分类统计。

        Args:
            *args: 未使用的位置参数。
            **options: 包含 ``dry_run`` 和 ``verify`` 的已解析选项。

        Raises:
            CommandError: 当任意密钥项解密或重加密失败时抛出。
        """
        dry_run = bool(options.get("dry_run"))
        verify = bool(options.get("verify"))

        stats = [
            self._migrate_nodes(dry_run=dry_run, verify=verify),
            self._migrate_ssh_credentials(dry_run=dry_run, verify=verify),
            self._migrate_registry_accounts(dry_run=dry_run, verify=verify),
            self._migrate_plugin_secrets(dry_run=dry_run, verify=verify),
            self._migrate_llm_secrets(dry_run=dry_run, verify=verify),
            self._migrate_install_config(dry_run=dry_run, verify=verify),
        ]

        total_migrated = 0
        total_failed = 0
        for item in stats:
            total_migrated += item.migrated
            total_failed += item.failed
            self.stdout.write(
                f"{item.name}: already_v2={item.already_v2}, migrated={item.migrated}, failed={item.failed}"
            )

        if total_failed > 0:
            raise CommandError(f"密钥迁移存在 {total_failed} 项失败，请检查上述告警并排查密钥配置。")

        if dry_run:
            self.stdout.write(self.style.WARNING(f"[dry-run] 待迁移项总数: {total_migrated}"))
        else:
            self.stdout.write(
                self.style.SUCCESS(
                    f"迁移完成（共转换 {total_migrated} 项）。确认所有节点与进程已升级后，可设置 TENON_ALLOW_LEGACY_FERNET_READ=0。"
                )
            )

    def _migrate_nodes(self, *, dry_run: bool, verify: bool) -> _CategoryStats:
        """将旧版 ``Node.token_ciphertext`` 迁移为 enc:v2。

        Args:
            dry_run: 为 True 时仅统计待迁移行而不落库。
            verify: 为 True 时解密校验已迁移或既有的 v2 密文。

        Returns:
            节点 Token 密文的迁移统计结果。
        """
        stat = _CategoryStats("Node.token_ciphertext")
        for node_pk in Node.objects.exclude(token_ciphertext="").values_list("pk", flat=True):
            with transaction.atomic():
                node = Node.objects.select_for_update().filter(pk=node_pk).first()
                if node is None or not node.token_ciphertext:
                    continue
                if is_v2_ciphertext(node.token_ciphertext):
                    if verify:
                        decrypt_node_token_secret(node.token_ciphertext)
                    stat.already_v2 += 1
                    continue
                try:
                    plaintext = decrypt_node_token_secret(node.token_ciphertext)
                    new_ct = encrypt_node_token_secret(plaintext)
                    if verify and decrypt_node_token_secret(new_ct) != plaintext:
                        raise ValueError("roundtrip mismatch")
                    if not dry_run:
                        node.token_ciphertext = new_ct
                        node.save(update_fields=["token_ciphertext"])
                    stat.migrated += 1
                except Exception as exc:
                    stat.failed += 1
                    self.stderr.write(f"[Node {node_pk}] 迁移失败: {exc}")
        return stat

    def _migrate_ssh_credentials(self, *, dry_run: bool, verify: bool) -> _CategoryStats:
        """将旧版 ``NodeSshCredential`` 的密钥与口令密文字段迁移为 enc:v2。

        Args:
            dry_run: 为 True 时仅统计待迁移行而不落库。
            verify: 为 True 时解密校验已迁移或既有的 v2 密文。

        Returns:
            SSH 凭证的迁移统计结果。
        """
        stat = _CategoryStats("NodeSshCredential")
        for cred_pk in NodeSshCredential.objects.values_list("pk", flat=True):
            with transaction.atomic():
                cred = NodeSshCredential.objects.select_for_update().filter(pk=cred_pk).first()
                if cred is None:
                    continue
                changed_fields: list[str] = []
                had_legacy = False
                for field_name in ("secret_ciphertext", "passphrase_ciphertext"):
                    raw_val = getattr(cred, field_name) or ""
                    if not raw_val:
                        continue
                    if is_v2_ciphertext(raw_val):
                        if verify:
                            decrypt_ssh_text(raw_val)
                        continue
                    had_legacy = True
                    try:
                        plain = decrypt_ssh_text(raw_val)
                        new_ct = encrypt_ssh_text(plain)
                        if verify and decrypt_ssh_text(new_ct) != plain:
                            raise ValueError("roundtrip mismatch")
                        setattr(cred, field_name, new_ct)
                        changed_fields.append(field_name)
                    except Exception as exc:
                        stat.failed += 1
                        self.stderr.write(f"[NodeSshCredential {cred_pk}.{field_name}] 迁移失败: {exc}")
                if not had_legacy and not changed_fields:
                    stat.already_v2 += 1
                elif changed_fields:
                    if not dry_run:
                        cred.save(update_fields=changed_fields)
                    stat.migrated += 1
        return stat

    def _migrate_registry_accounts(self, *, dry_run: bool, verify: bool) -> _CategoryStats:
        """将旧版 ``DockerRegistryAccount.encrypted_password`` 迁移为 enc:v2。

        Args:
            dry_run: 为 True 时仅统计待迁移行而不落库。
            verify: 为 True 时解密校验已迁移或既有的 v2 密文。

        Returns:
            镜像仓库账户密码的迁移统计结果。
        """
        stat = _CategoryStats("DockerRegistryAccount.encrypted_password")
        for acc_id in DockerRegistryAccount.objects.exclude(encrypted_password="").values_list("id", flat=True):
            with transaction.atomic():
                acc = DockerRegistryAccount.objects.select_for_update().filter(id=acc_id).first()
                if acc is None or not acc.encrypted_password:
                    continue
                if is_v2_ciphertext(acc.encrypted_password):
                    if verify:
                        decrypt_registry_password(acc.encrypted_password)
                    stat.already_v2 += 1
                    continue
                try:
                    plain = decrypt_registry_password(acc.encrypted_password)
                    new_ct = encrypt_registry_password(plain)
                    if verify and decrypt_registry_password(new_ct) != plain:
                        raise ValueError("roundtrip mismatch")
                    if not dry_run:
                        acc.encrypted_password = new_ct
                        acc.save(update_fields=["encrypted_password"])
                    stat.migrated += 1
                except Exception as exc:
                    stat.failed += 1
                    self.stderr.write(f"[DockerRegistryAccount {acc_id}] 迁移失败: {exc}")
        return stat

    def _migrate_plugin_secrets(self, *, dry_run: bool, verify: bool) -> _CategoryStats:
        """将旧版 ``PluginSecret.encrypted_value`` 迁移为 enc:v2。

        Args:
            dry_run: 为 True 时仅统计待迁移行而不落库。
            verify: 为 True 时解密校验已迁移或既有的 v2 密文。

        Returns:
            插件密钥的迁移统计结果。
        """
        stat = _CategoryStats("PluginSecret.encrypted_value")
        service = get_secret_service()
        for row_id in PluginSecret.objects.exclude(encrypted_value="").values_list("id", flat=True):
            with transaction.atomic():
                row = PluginSecret.objects.select_for_update().filter(id=row_id).first()
                if row is None or not row.encrypted_value:
                    continue
                if is_v2_ciphertext(row.encrypted_value):
                    if verify:
                        service.decrypt(row.encrypted_value, int(row.key_version or 0))
                    stat.already_v2 += 1
                    continue
                try:
                    plain = service.decrypt(row.encrypted_value, int(row.key_version or 0))
                    new_ct, _ = service.encrypt(plain, key_version=int(row.key_version or 0) or None)
                    if verify and service.decrypt(new_ct) != plain:
                        raise ValueError("roundtrip mismatch")
                    if not dry_run:
                        row.encrypted_value = new_ct
                        row.save(update_fields=["encrypted_value"])
                    stat.migrated += 1
                except Exception as exc:
                    stat.failed += 1
                    self.stderr.write(f"[PluginSecret {row_id}] 迁移失败: {exc}")
        return stat

    def _migrate_llm_secrets(self, *, dry_run: bool, verify: bool) -> _CategoryStats:
        """将旧版 ``LLMProviderSecret.encrypted_value`` 迁移为 enc:v2。

        Args:
            dry_run: 为 True 时仅统计待迁移行而不落库。
            verify: 为 True 时解密校验已迁移或既有的 v2 密文。

        Returns:
            LLM 提供商密钥的迁移统计结果。
        """
        stat = _CategoryStats("LLMProviderSecret.encrypted_value")
        service = get_secret_service()
        for row_id in LLMProviderSecret.objects.exclude(encrypted_value="").values_list("id", flat=True):
            with transaction.atomic():
                row = LLMProviderSecret.objects.select_for_update().filter(id=row_id).first()
                if row is None or not row.encrypted_value:
                    continue
                if is_v2_ciphertext(row.encrypted_value):
                    if verify:
                        service.decrypt(row.encrypted_value, int(row.key_version or 0))
                    stat.already_v2 += 1
                    continue
                try:
                    plain = service.decrypt(row.encrypted_value, int(row.key_version or 0))
                    new_ct, _ = service.encrypt(plain, key_version=int(row.key_version or 0) or None)
                    if verify and service.decrypt(new_ct) != plain:
                        raise ValueError("roundtrip mismatch")
                    if not dry_run:
                        row.encrypted_value = new_ct
                        row.save(update_fields=["encrypted_value"])
                    stat.migrated += 1
                except Exception as exc:
                    stat.failed += 1
                    self.stderr.write(f"[LLMProviderSecret {row_id}] 迁移失败: {exc}")
        return stat

    def _migrate_install_config(self, *, dry_run: bool, verify: bool) -> _CategoryStats:
        """将 ``data/config.json`` 中的旧版敏感字段迁移为 enc:v2。

        Args:
            dry_run: 为 True 时仅统计待迁移字段而不重写文件。
            verify: 为 True 时校验既有 v2 字段可正常解密。

        Returns:
            ``data/config.json`` 的迁移统计结果。
        """
        stat = _CategoryStats("data/config.json")
        if not config_manager.CONFIG_FILE.exists():
            return stat
        raw = config_manager._read_config_payload()
        if not raw:
            return stat
        needs_migration = False
        decrypted_copy = {k: (dict(v) if isinstance(v, dict) else v) for k, v in raw.items()}
        for section, fields in config_manager.SENSITIVE_CONFIG_FIELDS.items():
            sec_data = decrypted_copy.get(section)
            if not isinstance(sec_data, dict):
                continue
            for field in fields:
                val = sec_data.get(field)
                if not config_manager._is_encrypted_value(val):
                    continue
                raw_ct = str(val.get("value") or "")
                if is_v2_ciphertext(raw_ct):
                    if verify and config_manager.decrypt_config_secret(val) == "" and raw_ct:
                        stat.failed += 1
                    else:
                        stat.already_v2 += 1
                    continue
                plain = config_manager.decrypt_config_secret(val)
                if plain == "" and raw_ct:
                    stat.failed += 1
                    self.stderr.write(f"[data/config.json {section}.{field}] 解密失败")
                    continue
                sec_data[field] = plain
                needs_migration = True
                stat.migrated += 1

        if needs_migration and not dry_run:
            bootstrap_key = config_manager._bootstrap_key_material(
                (raw.get("security") or {}).get("config_encryption_key")
            )
            encrypted = config_manager._encrypt_sensitive_payload(decrypted_copy, bootstrap_key or None)
            with open(config_manager.CONFIG_FILE, "w", encoding="utf-8") as fh:
                json.dump(encrypted, fh, indent=2, ensure_ascii=False)
            config_manager._chmod_config_file()
        return stat
