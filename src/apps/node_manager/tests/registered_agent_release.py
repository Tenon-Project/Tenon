"""Registered ordinary release fixture for upgrade and installer API tests."""
from __future__ import annotations

import io
import tarfile
import tempfile
from pathlib import Path
from unittest.mock import patch

from src.apps.node_manager.services.node_installer import artifacts


def register_ordinary_release(testcase, version="1.2.3"):
    """Create actual harmless source archive and digest-bound registry URLs."""
    temp = tempfile.TemporaryDirectory()
    testcase.addCleanup(temp.cleanup)
    root = Path(temp.name)
    path = root / version / "linux" / "x86_64"
    path.mkdir(parents=True)
    source = path / "node-source.tar.gz"
    with tarfile.open(source, "w:gz") as archive:
        member = tarfile.TarInfo("release/main.py")
        member.size = 4
        archive.addfile(member, io.BytesIO(b"pass"))
    requirements = path / "requirements.txt"
    requirements.write_text("# test requirements\n")
    (path / "install.sh").write_text("#!/bin/sh\nexit 0\n")
    (path / "node-client.service").write_text("[Service]\nExecStart=/bin/true\n")
    url = lambda key: "https://registered.example.test/bucket/" + key
    for target in (
        patch.object(artifacts, "_base_artifact_root", return_value=root),
        patch.object(artifacts, "presign_existing_artifact", side_effect=lambda key, **kw: url(key)),
        patch.object(artifacts, "ensure_artifact_uploaded", side_effect=lambda local_path, key, **kw:
            artifacts.InstallArtifact(key, url(key), artifacts.sha256_file(local_path), str(local_path))),
        patch.dict("os.environ", {"TENON_NODE_INSTALLER_VERSION": ""}),
    ):
        target.start()
        testcase.addCleanup(target.stop)
    return {
        "target_version": version,
        "source_url": url(artifacts.artifact_object_name(version, "linux", "x86_64", source.name)),
        "source_sha256": artifacts.sha256_file(source),
        "requirements_url": url(artifacts.artifact_object_name(version, "linux", "x86_64", requirements.name)),
        "requirements_sha256": artifacts.sha256_file(requirements),
    }
