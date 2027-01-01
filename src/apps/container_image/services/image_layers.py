"""Read only the content-addressed metadata belonging to a central Registry image."""
from __future__ import annotations

import json
import re

from src.apps.container_image.utils.registry_storage import (
    digest_for_bytes, registry_blob_object, repository_manifest_revision_link,
)
from src.util.s3Utils import open_s3_read_stream, read_s3_object_text

_DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
_PART = r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*"
_REPOSITORY = re.compile(rf"{_PART}(?:/{_PART})*\Z")
_MAX_JSON = 4 * 1024 * 1024
_MAX_LAYERS = 512
_MAX_PLATFORMS = 64


def _valid_digest(value):
    return isinstance(value, str) and bool(_DIGEST.fullmatch(value))


def _read_json(digest):
    if not _valid_digest(digest):
        raise ValueError("Invalid Registry digest")
    with open_s3_read_stream(registry_blob_object(digest)) as stream:
        raw = stream.read(_MAX_JSON + 1)
    if len(raw) > _MAX_JSON or digest_for_bytes(raw) != digest:
        raise ValueError("Registry metadata integrity mismatch")
    value = json.loads(raw)
    if not isinstance(value, dict):
        raise ValueError("Invalid Registry metadata")
    return value


def _text(value, limit):
    if not isinstance(value, str):
        return ""
    return "".join(c for c in value[:limit] if ord(c) >= 32 or c in "\n\t")


def _platform(descriptor):
    platform = descriptor.get("platform")
    if not isinstance(platform, dict) or not _valid_digest(descriptor.get("digest")):
        return None
    os_name = _text(platform.get("os"), 32)
    architecture = _text(platform.get("architecture"), 32)
    if not os_name or not architecture or "unknown" in (os_name, architecture):
        return None  # Attestations are not runnable image platforms.
    return {
        "digest": descriptor["digest"], "os": os_name, "architecture": architecture,
        "variant": _text(platform.get("variant"), 32),
    }


def _layers(manifest, config):
    descriptors = manifest.get("layers")
    if not isinstance(descriptors, list) or len(descriptors) > _MAX_LAYERS:
        raise ValueError("Invalid Registry layer list")
    layers = []
    for descriptor in descriptors:
        if not isinstance(descriptor, dict) or not _valid_digest(descriptor.get("digest")):
            raise ValueError("Invalid Registry layer digest")
        size = descriptor.get("size")
        if type(size) is not int or size < 0 or size >= 2**63:
            raise ValueError("Invalid Registry layer size")
        layers.append({"digest": descriptor["digest"], "size": size, "command": "", "empty": False})
    history = config.get("history")
    # OCI history includes metadata-only instructions. Only pair commands when
    # the number of filesystem-changing entries exactly matches the manifest.
    if isinstance(history, list) and len(history) <= 1024 and all(isinstance(entry, dict) for entry in history):
        if sum(entry.get("empty_layer") is not True for entry in history) == len(layers):
            result = []
            index = 0
            for entry in history:
                command = _text(entry.get("created_by"), 2048)
                if entry.get("empty_layer") is True:
                    result.append({"digest": "", "size": 0, "command": command, "empty": True})
                else:
                    result.append({**layers[index], "command": command})
                    index += 1
            layers = result
    return [{"index": index, **layer} for index, layer in enumerate(layers)]


def describe_image_layers(image, platform_digest=""):
    """Expose actual layers, not object paths or raw configs/environment values.

    A requested platform must be within this image's verified OCI index.
    Read at most one root, one child manifest and one config per request.
    """
    result = {"status": "unavailable", "platforms": [], "selected_digest": "", "layers": [], "created_at": ""}
    repository = image.repository
    digest = image.digest
    if not _valid_digest(digest) or not isinstance(repository, str) or not _REPOSITORY.fullmatch(repository):
        return result
    try:
        if read_s3_object_text(repository_manifest_revision_link(repository, digest), max_bytes=128) != digest:
            return result
        manifest = _read_json(digest)
        if manifest.get("schemaVersion") != 2:
            return result
        if "manifests" in manifest:
            descriptors = manifest["manifests"]
            if not isinstance(descriptors, list) or len(descriptors) > _MAX_PLATFORMS:
                return result
            platforms = [p for d in descriptors if isinstance(d, dict) and (p := _platform(d))]
            result["platforms"] = platforms
            if not platforms:
                return result
            wanted = {"x86_64": "amd64", "arm64": "arm64", "loongarch64": "loong64"}.get(image.architecture)
            selected = next((p for p in platforms if p["digest"] == platform_digest), None) if platform_digest else (
                next((p for p in platforms if p["architecture"] == wanted), platforms[0])
            )
            if not selected:
                return result
            digest = selected["digest"]
            result["selected_digest"] = digest
            manifest = _read_json(digest)
        elif platform_digest and platform_digest != digest:
            return result
        if manifest.get("schemaVersion") != 2 or not isinstance(manifest.get("config"), dict):
            return result
        config = _read_json(manifest["config"].get("digest"))
        result.update(status="ready", selected_digest=digest, layers=_layers(manifest, config),
                      created_at=_text(config.get("created"), 64))
        return result
    except (ValueError, KeyError, TypeError, UnicodeError, OSError):
        return result
    except Exception:
        # Object-store outages must not make the rest of image detail unusable.
        return {**result, "status": "error", "layers": []}
