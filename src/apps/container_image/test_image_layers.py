import io
import json
from types import SimpleNamespace
from unittest.mock import patch

from django.test import SimpleTestCase

from src.apps.container_image.services.image_layers import describe_image_layers
from src.apps.container_image.utils.registry_storage import digest_for_bytes, registry_blob_object


class ImageLayerDetailTests(SimpleTestCase):
    def setUp(self):
        self.objects = {}
        self.reads = []
        self.config = self.store({"architecture": "arm64", "os": "linux", "created": "2026-12-01T00:00:00Z",
                                  "config": {"Env": ["SECRET=must-not-leak"]},
                                  "history": [{"created_by": "COPY hello /"}, {"created_by": "CMD [\"/hello\"]", "empty_layer": True}]})
        self.layer_digest = "sha256:" + "a" * 64
        self.child = self.store({"schemaVersion": 2, "config": {"digest": self.config}, "layers": [
            {"digest": self.layer_digest, "size": 2415},
        ]})
        self.index = self.store({"schemaVersion": 2, "manifests": [
            {"digest": "sha256:" + "b" * 64, "platform": {"os": "unknown", "architecture": "unknown"}},
            {"digest": self.child, "platform": {"os": "linux", "architecture": "arm64"}},
        ]})

    def store(self, value):
        raw = json.dumps(value).encode()
        digest = digest_for_bytes(raw)
        self.objects[registry_blob_object(digest)] = raw
        return digest

    def read(self, key):
        self.reads.append(key)
        return io.BytesIO(self.objects[key])

    def inspect(self, digest, selected="", link=True):
        image = SimpleNamespace(repository="library/hello-world", digest=digest, architecture="arm64")
        with patch("src.apps.container_image.services.image_layers.read_s3_object_text", return_value=digest if link else None), \
                patch("src.apps.container_image.services.image_layers.open_s3_read_stream", side_effect=self.read):
            return describe_image_layers(image, selected)

    def test_history_matches_actual_layers_and_omits_config_environment(self):
        result = self.inspect(self.child)
        self.assertEqual(result["status"], "ready")
        self.assertEqual(result["layers"], [
            {"index": 0, "digest": self.layer_digest, "size": 2415, "command": "COPY hello /", "empty": False},
            {"index": 1, "digest": "", "size": 0, "command": 'CMD ["/hello"]', "empty": True},
        ])
        self.assertNotIn("SECRET", json.dumps(result))
        self.assertEqual(result["created_at"], "2026-12-01T00:00:00Z")

    def test_select_real_index_platform_ignoring_attestations(self):
        result = self.inspect(self.index)
        self.assertEqual(result["selected_digest"], self.child)
        self.assertEqual(result["platforms"], [{"digest": self.child, "os": "linux", "architecture": "arm64", "variant": ""}])
        self.assertEqual(result["status"], "ready")
        self.assertEqual(len(self.reads), 3)

    def test_foreign_digest_cannot_read_unrelated_blob(self):
        result = self.inspect(self.index, "sha256:" + "c" * 64)
        self.assertEqual(result["status"], "unavailable")
        self.assertEqual(self.reads, [registry_blob_object(self.index)])
        self.assertEqual(result["layers"], [])

    def test_missing_repository_revision_and_no_digest_are_unavailable(self):
        self.assertEqual(self.inspect(self.child, link=False)["status"], "unavailable")
        self.assertEqual(self.inspect("")["status"], "unavailable")
        self.assertEqual(self.reads, [])

    def test_tampered_manifest_or_mismatched_history_not_fabricated(self):
        self.objects[registry_blob_object(self.child)] = b"{}"
        self.assertEqual(self.inspect(self.child)["status"], "unavailable")
        config = self.store({"history": [{"created_by": "unrelated history"}, {"created_by": "extra"}]})
        manifest = self.store({"schemaVersion": 2, "config": {"digest": config}, "layers": [{"digest": self.layer_digest, "size": 2415}]})
        result = self.inspect(manifest)
        self.assertEqual(result["layers"], [{"index": 0, "digest": self.layer_digest, "size": 2415, "command": "", "empty": False}])
