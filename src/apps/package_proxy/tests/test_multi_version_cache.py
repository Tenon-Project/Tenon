"""同包多版本、不同目标 wheel 的缓存身份与清理边界。"""
from datetime import timedelta
from unittest.mock import MagicMock, patch

from django.test import TestCase
from django.utils import timezone

from src.apps.package_proxy.models import Artifact, SourceGroup
from src.apps.package_proxy.services import catalog, locks, maintenance, storage


class MultiVersionCacheTests(TestCase):
    def test_multiple_versions_and_architectures_coexist_and_lru_preserves_pins(self):
        group = SourceGroup.objects.create(group_id="fixture-test", name="Fixture test")
        snapshot = catalog.ensure_snapshot(group, "torch")
        wheels = [
            ("torch-2.6.0-cp313-cp313-manylinux2014_x86_64.whl", b"2.6 x86"),
            ("torch-2.6.0-cp313-cp313-manylinux2014_aarch64.whl", b"2.6 arm"),
            ("torch-2.7.1+cu126-cp313-cp313-manylinux2014_x86_64.whl", b"2.7 cuda"),
        ]
        # 模拟 S3 对象内容，真实运行 catalog、storage.publish_bytes 与 LRU。
        objects = {}
        client = MagicMock()
        client.put_object.side_effect = lambda bucket, key, stream, **kwargs: objects.__setitem__(key, stream.read())
        client.copy_object.side_effect = lambda bucket, key, source: objects.__setitem__(key, objects[source.object_name])
        client.remove_object.side_effect = lambda bucket, key: objects.pop(key, None)

        artifacts = []
        with patch("src.util.s3Utils.get_s3_client", return_value=client), \
                patch("src.util.s3Utils.get_s3_bucket", return_value="test-bucket"):
            for index, (filename, data) in enumerate(wheels):
                digest = storage.sha256_of(data)
                artifact = catalog.ensure_artifact(
                    snapshot, kind=Artifact.KIND_WHEEL, original_filename=filename,
                    source_url=f"https://fixture.example/{filename}", sha256=digest,
                )
                claim = catalog.claim_download(artifact, holder=f"preheat-{index}")
                self.assertTrue(storage.publish_bytes(artifact, generation=claim.generation,
                    data=data, expected_sha256=digest))
                artifact.refresh_from_db()
                artifacts.append(artifact)
            self.assertEqual(Artifact.objects.filter(snapshot=snapshot, status=Artifact.STATUS_READY).count(), 3)
            self.assertEqual(len({item.pk for item in artifacts}), 3)
            self.assertEqual(len({item.object_key for item in artifacts}), 3)
            self.assertEqual(objects, {item.object_key: content for item, (_, content) in zip(artifacts, wheels)})

            # 重复请求第一版仍复用原文件，不会读取最新版本或重新下载。
            first = catalog.ensure_artifact(snapshot, kind=Artifact.KIND_WHEEL,
                original_filename=wheels[0][0], sha256=storage.sha256_of(wheels[0][1]))
            self.assertEqual(first.pk, artifacts[0].pk)
            self.assertTrue(catalog.claim_download(first, holder="repeat").already_ready)

            locks.lock_artifact(artifacts[0], holder_kind="plugin", holder_id="fixture-plugin:preheat:old")
            locks.lock_artifact(artifacts[2], holder_kind="plugin", holder_id="fixture-plugin:preheat:new")
            for index, artifact in enumerate(artifacts):
                Artifact.objects.filter(pk=artifact.pk).update(
                    last_accessed_at=timezone.now() - timedelta(days=3-index))
            result = maintenance.run_lru_cleanup(target_free_bytes=1)
            self.assertEqual(result.evicted, 1)
            for artifact in artifacts:
                artifact.refresh_from_db()
            self.assertEqual(artifacts[0].status, Artifact.STATUS_READY)
            self.assertEqual(artifacts[1].status, Artifact.STATUS_MISSING)
            self.assertEqual(artifacts[2].status, Artifact.STATUS_READY)
            self.assertEqual(objects, {artifacts[0].object_key: wheels[0][1], artifacts[2].object_key: wheels[2][1]})

            restore = catalog.claim_download(artifacts[1], holder="restore-arm")
            self.assertTrue(storage.publish_bytes(artifacts[1], generation=restore.generation,
                data=wheels[1][1], expected_sha256=storage.sha256_of(wheels[1][1])))
            self.assertEqual(Artifact.objects.filter(snapshot=snapshot, status=Artifact.STATUS_READY).count(), 3)
            self.assertEqual(len(objects), 3)
