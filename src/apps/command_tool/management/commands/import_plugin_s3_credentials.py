"""Import file-backed S3 credentials into a plugin-owned SecretRef."""

from __future__ import annotations

import json
import hmac
import os
import re
import stat
from pathlib import Path

from django.core.management.base import BaseCommand, CommandError


_MAX_CREDENTIAL_BYTES = 4096
_ACCESS_KEY_RE = re.compile(r"^[A-Za-z0-9._/-]{3,128}$")
_INVENTORY_PERMISSION = "plugin.s3.inventory.read"


def _read_secret_file(path_value: object, *, label: str) -> str:
    if type(path_value) is not str or not path_value:
        raise CommandError(f"{label} file path is required")
    path = Path(path_value)
    if not path.is_absolute():
        raise CommandError(f"{label} file path must be absolute")

    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise CommandError(f"{label} file cannot be opened") from exc

    try:
        file_stat = os.fstat(descriptor)
        if not stat.S_ISREG(file_stat.st_mode):
            raise CommandError(f"{label} file must be a regular file")
        if file_stat.st_size > _MAX_CREDENTIAL_BYTES + 2:
            raise CommandError(f"{label} exceeds the allowed size")
        with os.fdopen(descriptor, "rb", closefd=True) as stream:
            descriptor = -1
            raw_value = stream.read(_MAX_CREDENTIAL_BYTES + 3)
    finally:
        if descriptor >= 0:
            os.close(descriptor)

    if raw_value.endswith(b"\r\n"):
        raw_value = raw_value[:-2]
    elif raw_value.endswith(b"\n"):
        raw_value = raw_value[:-1]
    if not raw_value or len(raw_value) > _MAX_CREDENTIAL_BYTES:
        raise CommandError(f"{label} is empty or exceeds the allowed size")
    try:
        value = raw_value.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CommandError(f"{label} must be valid UTF-8") from exc
    if value != value.strip() or any(ord(character) < 32 or ord(character) == 127 for character in value):
        raise CommandError(f"{label} contains invalid characters")
    return value


class Command(BaseCommand):
    help = "Import file-backed S3 credentials into a plugin-owned SecretRef"

    def add_arguments(self, parser):
        parser.add_argument("--plugin-id", required=True)
        parser.add_argument("--namespace", required=True)
        parser.add_argument("--key", required=True)
        parser.add_argument("--access-key-file", required=True)
        parser.add_argument("--secret-key-file", required=True)

    def handle(self, *args, **options):
        from src.apps.plugin.core.port_adapters import SecretPortAdapter
        from src.apps.plugin.models import Plugin, PluginSecret
        from src.apps.plugin.ports.secrets import SecretLookupRequest, SecretWriteRequest

        plugin_id = str(options["plugin_id"] or "")
        namespace = str(options["namespace"] or "")
        key = str(options["key"] or "")
        try:
            plugin = Plugin.objects.only("permissions").get(name=plugin_id)
        except Plugin.DoesNotExist as exc:
            raise CommandError("target plugin is not registered") from exc
        if _INVENTORY_PERMISSION not in set(plugin.permissions or []):
            raise CommandError("target plugin does not declare S3 inventory permission")

        access_key = _read_secret_file(options["access_key_file"], label="access key")
        secret_key = _read_secret_file(options["secret_key_file"], label="secret key")
        if not _ACCESS_KEY_RE.fullmatch(access_key):
            raise CommandError("access key format is invalid")

        value = json.dumps(
            {"access_key": access_key, "secret_key": secret_key},
            ensure_ascii=True,
            separators=(",", ":"),
            sort_keys=True,
        )
        metadata = {
            "managed_by": "deployment",
            "purpose": "s3_inventory_credentials",
        }
        request = SecretWriteRequest(
            plugin_id=plugin_id,
            namespace=namespace,
            key=key,
            value=value,
            metadata=metadata,
        )
        adapter = SecretPortAdapter()
        prepared = adapter.prepare_write(request)
        existing = PluginSecret.objects.filter(
            plugin=plugin,
            namespace=namespace,
            key=key,
            revoked_at__isnull=True,
            claim_token="",
            expires_at__isnull=True,
            key_version=prepared.key_version,
            metadata=metadata,
        ).only("value_fingerprint").first()
        if (
            existing is not None
            and type(existing.value_fingerprint) is str
            and hmac.compare_digest(
                existing.value_fingerprint,
                prepared.value_fingerprint,
            )
        ):
            reference = adapter.describe(SecretLookupRequest(
                plugin_id=plugin_id,
                namespace=namespace,
                key=key,
            ))
        else:
            reference = adapter.store(request, prepared_value=prepared)
        self.stdout.write(self.style.SUCCESS(
            f"S3 credential reference stored: {reference.secret_ref}"
        ))
