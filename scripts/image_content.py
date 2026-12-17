"""Verify the bytes behind every child descriptor in disposable Distribution storage."""

import hashlib
from pathlib import Path

from provenance import require, sha


MANIFEST_MEDIA = "application/vnd.docker.distribution.manifest.v2+json"
INDEX_MEDIA = "application/vnd.docker.distribution.manifest.list.v2+json"


def blob_path(registry, identity):
    value = sha(identity.removeprefix("sha256:"), 64)
    require(identity == f"sha256:{value}", "invalid blob digest prefix")
    return Path(registry) / "docker/registry/v2/blobs/sha256" / value[:2] / value / "data"


def verify_blobs(registry, manifest):
    require(manifest["layers"], "image has no layers")
    verified = []
    for entry in [manifest["config"], *manifest["layers"]]:
        value = entry["digest"]
        blob = blob_path(registry, value)
        require(blob.is_file() and blob.stat().st_size == entry["size"] > 0, f"missing or truncated blob {value}")
        with blob.open("rb") as stream:
            actual = hashlib.file_digest(stream, "sha256").hexdigest()
        require(entry["digest"] == f"sha256:{actual}", f"blob digest mismatch {value}")
        verified.append({key: entry[key] for key in ("digest", "size")})
    return verified