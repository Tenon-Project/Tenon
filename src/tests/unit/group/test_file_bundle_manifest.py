"""集群文件分发清单（bundle manifest）的预签名与上传校验测试。"""
import hashlib
import json
from unittest.mock import patch

import pytest


def test_prepare_bundle_manifest_uploads_exact_hashed_json_with_https_urls():
    """清单按 HTTPS 预签名 URL 生成，上传内容与哈希摘要一致。"""
    from src.apps.group.file_send.services.bundle_manifest import (
        BundleManifestEntry,
        BundleManifestService,
    )

    entries = (
        BundleManifestEntry(
            rel_path="bin/app",
            file_hash="a" * 64,
            mode="0755",
        ),
        BundleManifestEntry(
            rel_path="config/app.toml",
            file_hash="b" * 64,
            mode="0644",
        ),
    )

    def presign(object_name: str, *, expires: int):
        """返回固定的 HTTPS 预签名地址替身。"""
        return f"https://objects.example.test/{object_name}?expires={expires}"

    with patch(
        "src.apps.group.file_send.services.bundle_manifest.get_presigned_url",
        side_effect=presign,
    ) as get_url, patch(
        "src.apps.group.file_send.services.bundle_manifest.upload_bytes_to_s3",
        return_value=True,
    ) as upload:
        prepared = BundleManifestService().prepare(
            task_uuid="11111111-1111-4111-8111-111111111111",
            entries=entries,
        )

    uploaded_bytes = upload.call_args.args[0]
    object_name = upload.call_args.args[1]
    manifest = json.loads(uploaded_bytes.decode("utf-8"))
    assert object_name == (
        "file-distribution/v2/manifests/"
        "11111111-1111-4111-8111-111111111111.json"
    )
    assert upload.call_args.kwargs == {"content_type": "application/json"}
    assert manifest == [
        {
            "download_url": "https://objects.example.test/"
            + "a" * 64
            + "?expires=3600",
            "file_hash": "a" * 64,
            "mode": "0755",
            "rel_path": "bin/app",
        },
        {
            "download_url": "https://objects.example.test/"
            + "b" * 64
            + "?expires=3600",
            "file_hash": "b" * 64,
            "mode": "0644",
            "rel_path": "config/app.toml",
        },
    ]
    assert prepared.manifest_hash == hashlib.sha256(uploaded_bytes).hexdigest()
    assert prepared.manifest_url == (
        f"https://objects.example.test/{object_name}?expires=900"
    )
    assert prepared.object_name == object_name
    assert get_url.call_count == 3


@pytest.mark.parametrize(
    "bad_url",
    [
        None,
        "",
        "http://objects.example.test/file",
        "https://user:password@objects.example.test/file",
        "https://objects.example.test/" + "x" * 4096,
    ],
)
def test_prepare_bundle_manifest_rejects_missing_or_non_https_file_url(bad_url):
    """文件预签名 URL 缺失、非 HTTPS 或超长时拒绝准备清单。"""
    from src.apps.group.file_send.services.bundle_manifest import (
        BundleManifestEntry,
        BundleManifestPreparationError,
        BundleManifestService,
    )

    with patch(
        "src.apps.group.file_send.services.bundle_manifest.get_presigned_url",
        return_value=bad_url,
    ), patch(
        "src.apps.group.file_send.services.bundle_manifest.upload_bytes_to_s3",
    ) as upload, pytest.raises(BundleManifestPreparationError) as captured:
        BundleManifestService().prepare(
            task_uuid="11111111-1111-4111-8111-111111111111",
            entries=(
                BundleManifestEntry(
                    rel_path="app.bin",
                    file_hash="a" * 64,
                    mode="0644",
                ),
            ),
        )

    assert captured.value.code == "PRESIGNED_URL_INVALID"
    upload.assert_not_called()


def test_prepare_bundle_manifest_reports_upload_failure_without_presigning_manifest():
    """清单上传失败时报错，且不再为清单本身申请预签名 URL。"""
    from src.apps.group.file_send.services.bundle_manifest import (
        BundleManifestEntry,
        BundleManifestPreparationError,
        BundleManifestService,
    )

    with patch(
        "src.apps.group.file_send.services.bundle_manifest.get_presigned_url",
        return_value="https://objects.example.test/file",
    ) as get_url, patch(
        "src.apps.group.file_send.services.bundle_manifest.upload_bytes_to_s3",
        return_value=False,
    ), pytest.raises(BundleManifestPreparationError) as captured:
        BundleManifestService().prepare(
            task_uuid="11111111-1111-4111-8111-111111111111",
            entries=(
                BundleManifestEntry(
                    rel_path="app.bin",
                    file_hash="a" * 64,
                    mode="0644",
                ),
            ),
        )

    assert captured.value.code == "MANIFEST_UPLOAD_FAILED"
    assert get_url.call_count == 1


def test_prepare_bundle_manifest_rejects_oversize_serialized_manifest():
    """序列化后的清单超过体积上限时拒绝，且不触发上传。"""
    from src.apps.group.file_send.services.bundle_manifest import (
        BundleManifestEntry,
        BundleManifestPreparationError,
        BundleManifestService,
    )

    service = BundleManifestService(max_manifest_bytes=32)
    with patch(
        "src.apps.group.file_send.services.bundle_manifest.get_presigned_url",
        return_value="https://objects.example.test/file",
    ), patch(
        "src.apps.group.file_send.services.bundle_manifest.upload_bytes_to_s3",
    ) as upload, pytest.raises(BundleManifestPreparationError) as captured:
        service.prepare(
            task_uuid="11111111-1111-4111-8111-111111111111",
            entries=(
                BundleManifestEntry(
                    rel_path="app.bin",
                    file_hash="a" * 64,
                    mode="0644",
                ),
            ),
        )

    assert captured.value.code == "MANIFEST_TOO_LARGE"
    upload.assert_not_called()
