import json
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[3]
SCHEMA_DIR = REPO_ROOT / "src" / "protocol-contract" / "schemas"


def test_file_deploy_bundle_schema_matches_node_parser_fields():
    payload = json.loads(
        (SCHEMA_DIR / "file_deploy_bundle.json").read_text(encoding="utf-8")
    )
    expected = {
        "task_uuid",
        "bundle_type",
        "manifest_url",
        "manifest_hash",
        "target_dir",
        "backup",
        "rollback_on_fail",
    }
    assert payload["additionalProperties"] is False
    assert set(payload["required"]) == expected
    assert set(payload["properties"]) == expected
    assert payload["properties"]["manifest_url"]["pattern"] == "^https://"
    assert payload["properties"]["manifest_url"]["maxLength"] == 4096


def test_file_deploy_manifest_schema_is_bounded_and_rejects_extra_fields():
    payload = json.loads(
        (SCHEMA_DIR / "file_deploy_manifest.json").read_text(encoding="utf-8")
    )
    item = payload["items"]
    assert payload["minItems"] == 1
    assert payload["maxItems"] == 5000
    assert item["additionalProperties"] is False
    assert set(item["required"]) == {
        "rel_path",
        "file_hash",
        "download_url",
        "mode",
    }
    assert item["properties"]["download_url"]["maxLength"] == 4096
