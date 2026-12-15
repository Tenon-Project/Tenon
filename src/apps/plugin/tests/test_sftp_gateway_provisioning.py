from __future__ import annotations

import io
import tarfile

import pytest
from django.test import override_settings

from src.apps.plugin.core.sftp_gateway.provisioning import SftpGoUnavailable, _extract_assets
from src.apps.plugin.core.sftp_gateway.supervisor import build_config


def _write_archive(path, members: list[tuple[str, bytes | None]]) -> None:
    with tarfile.open(path, "w:xz") as archive:
        for name, content in members:
            member = tarfile.TarInfo(name)
            if content is None:
                member.type = tarfile.DIRTYPE
                archive.addfile(member)
            else:
                member.size = len(content)
                archive.addfile(member, io.BytesIO(content))


def test_extract_assets_installs_required_sftpgo_runtime_files(tmp_path) -> None:
    archive = tmp_path / "release.tar.xz"
    destination = tmp_path / "share"
    _write_archive(
        archive,
        [
            ("templates/email", None),
            ("templates/email/reset-password.html", b"reset"),
            ("static/favicon.png", b"icon"),
            ("openapi/openapi.yaml", b"openapi"),
            ("sftpgo", b"binary"),
        ],
    )

    _extract_assets(archive, destination)

    assert (destination / "templates/email/reset-password.html").read_bytes() == b"reset"
    assert (destination / "static/favicon.png").read_bytes() == b"icon"
    assert (destination / "openapi/openapi.yaml").read_bytes() == b"openapi"
    assert not (destination / "sftpgo").exists()


def test_extract_assets_rejects_traversal_without_replacing_existing_assets(tmp_path) -> None:
    archive = tmp_path / "release.tar.xz"
    destination = tmp_path / "share"
    destination.mkdir()
    (destination / "existing").write_text("preserve", encoding="utf-8")
    _write_archive(
        archive,
        [
            ("templates/email", None),
            ("templates/email/reset-password.html", b"reset"),
            ("templates/../../escaped", b"bad"),
        ],
    )

    with pytest.raises(SftpGoUnavailable, match="路径非法"):
        _extract_assets(archive, destination)

    assert (destination / "existing").read_text(encoding="utf-8") == "preserve"
    assert not (tmp_path / "escaped").exists()


def test_archive_download_deadline_removes_partial_file(tmp_path, monkeypatch) -> None:
    from io import BytesIO
    from src.apps.plugin.core.sftp_gateway import provisioning

    retry_deadline = provisioning._ARCHIVE_DEADLINE_SECONDS
    clock = iter((0, 1, retry_deadline + 1))
    monkeypatch.setattr(provisioning, "monotonic", lambda: next(clock))
    monkeypatch.setattr(provisioning.urllib.request, "urlopen", lambda *_args, **_kwargs: BytesIO(b"partial"))
    monkeypatch.setattr(provisioning.tempfile, "tempdir", str(tmp_path))
    with pytest.raises(provisioning.SftpGoUnavailable, match="下载超时"):
        provisioning._download_archive("2.7.6", "linux_x86_64")
    assert list(tmp_path.iterdir()) == []


def test_build_config_points_to_installed_runtime_assets(tmp_path) -> None:
    settings = {
        "DATA_DIR": str(tmp_path / "sftpgo"),
        "HOOK_SECRET": "a" * 48,
        "PANEL_INTERNAL_URL": "http://127.0.0.1:8000",
    }
    with override_settings(SFTPGO=settings, S3={}):
        config = build_config()

    assets = tmp_path / "sftpgo" / "share"
    assert config["httpd"]["templates_path"] == str(assets / "templates")
    assert config["httpd"]["static_files_path"] == str(assets / "static")
    assert config["httpd"]["openapi_path"] == str(assets / "openapi")
    assert config["smtp"]["templates_path"] == str(assets / "templates")
