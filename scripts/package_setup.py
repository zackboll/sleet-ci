"""Exercise GHCR with deterministic synthetic Docker schema 2 data, never Sleet."""

import argparse
import getpass
import gzip
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
from urllib.error import HTTPError

from image_content import INDEX_MEDIA, MANIFEST_MEDIA
from provenance import COMPANION, MAINTENANCE, campaign_context, require, write_json
from shared import (ARCHES, KINDS, OWNER, PROBE, REPOSITORY, Registry, assemble, expected_package,
                    manifest_identity, qualify_tag, verify_package)

SETUP_TAG = "r4-setup-v1"
DENIED = {401, 403, 404}
STANDALONE_JOBS = {"Lightweight GHCR setup or write verification", "Verify private GHCR packages with read-only Actions access"}


def encoded(data):
    return json.dumps(data, separators=(",", ":")).encode()


def fixture(arch, *, linked=False):
    payload = b"Synthetic Sleet CI registry setup marker. No Sleet data.\n"
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        entry = tarfile.TarInfo("registry-setup-marker.txt")
        entry.size = len(payload)
        archive.addfile(entry, io.BytesIO(payload))
    filesystem = stream.getvalue()
    layer = gzip.compress(filesystem, mtime=0)
    # RFC 1952 OS byte: normalize differences between Python/zlib implementations.
    layer = layer[:9] + b"\xff" + layer[10:]
    config = encoded({"architecture": arch, "os": "linux",
                      "config": {"Labels": {"org.opencontainers.image.source": COMPANION} if linked else {}},
                      "rootfs": {"type": "layers", "diff_ids": [manifest_identity(filesystem)]}})

    def descriptor(media, data):
        return {"mediaType": media, "digest": manifest_identity(data), "size": len(data)}

    c = descriptor("application/vnd.docker.container.image.v1+json", config)
    l = descriptor("application/vnd.docker.image.rootfs.diff.tar.gzip", layer)
    manifest = encoded({"schemaVersion": 2, "mediaType": MANIFEST_MEDIA, "config": c, "layers": [l]})
    child = descriptor(MANIFEST_MEDIA, manifest) | {"platform": {"os": "linux", "architecture": arch}}
    return manifest, child, ((c, config), (l, layer))


def anonymous_denial(kind, ref, media):
    try:
        Registry(kind, anonymous=True).get_manifest(ref, media)
    except HTTPError as error:
        if error.code in DENIED:
            return error.code
        raise
    raise ValueError(f"{expected_package(kind)['name']}: manifest accessible anonymously")


def write_child(registry, tag, arch, *, linked=False):
    manifest, descriptor, blobs = fixture(arch, linked=linked)
    with tempfile.TemporaryDirectory() as tmp:
        for entry, data in blobs:
            path = Path(tmp) / entry["digest"]
            path.write_bytes(data)
            registry.put_blob(entry, path)
    registry.put_manifest(tag, manifest, MANIFEST_MEDIA)
    return descriptor


def verify_fixture(kind, registry, *, linked=True):
    manifest, descriptor, blobs = fixture("amd64")
    ref = descriptor["digest"]
    require(registry.get_manifest(SETUP_TAG, MANIFEST_MEDIA) == manifest
            and registry.get_manifest(ref, MANIFEST_MEDIA) == manifest,
            f"{expected_package(kind)['name']}: wrong setup manifest")
    require(all(registry.blob_exists(entry) for entry, _ in blobs), "missing synthetic setup content")
    return {"package": verify_package(kind, linked=linked), "tag": SETUP_TAG, "manifest": ref,
            "anonymous_denial": anonymous_denial(kind, ref, MANIFEST_MEDIA)}


def reproduce(_campaign, report):
    # Dedicated one-time name. No real content, no overwrite, no existing destination fallback.
    registry = Registry(PROBE, write=True)
    tag = "r4-creation-probe"
    require(not registry.check_new_tags(tag, *(f"{tag}-{a}" for a in ARCHES)), "creation probe already exists")
    children = []
    for arch in ARCHES:
        child = write_child(registry, f"{tag}-{arch}", arch, linked=True)
        # Stop immediately on public visibility or lost/missing association.
        report[arch] = {"child": child["digest"]}
        report[arch]["package"] = verify_package(PROBE)
        report[arch]["anonymous_denial"] = anonymous_denial(PROBE, child["digest"], MANIFEST_MEDIA)
    index = encoded(assemble(children))
    registry.put_manifest(tag, index, INDEX_MEDIA)
    report["index"] = {"digest": manifest_identity(index)}
    report["index"]["package"] = verify_package(PROBE)
    report["index"]["anonymous_denial"] = anonymous_denial(PROBE, manifest_identity(index), INDEX_MEDIA)


def owner_seed():
    require(sys.stdin.isatty() and not os.environ.get("GITHUB_ACTIONS"),
            "owner setup requires a local interactive terminal outside GitHub Actions")
    token = getpass.getpass("Zack's temporary classic write:packages token (not saved): ")
    require(token.startswith("ghp_") and token[4:].isascii() and token[4:].isalnum(),
            "expected a classic GitHub personal access token")
    account = subprocess.check_output(["gh", "api", "user", "--jq", ".login"],
                                      env=os.environ | {"GH_TOKEN": token}, timeout=60, text=True).strip()
    require(account == OWNER, f"owner setup requires authenticated {OWNER}")
    os.environ.update(GHCR_TOKEN=token, GITHUB_ACTOR=account)
    registries = {kind: Registry(kind, write=True) for kind in KINDS}
    existing = {}
    for kind, registry in registries.items():
        existing[kind] = registry.check_new_tags()
        if existing[kind]:
            # Resume only a verified, unlinked owner bootstrap; never touch unrelated content.
            verify_fixture(kind, registry, linked=False)
    for kind, registry in registries.items():
        if not existing[kind]:
            write_child(registry, SETUP_TAG, "amd64")
        print(json.dumps(verify_fixture(kind, registry, linked=False)))


def write_preflight(campaign, report):
    registries = {kind: Registry(kind, write=True) for kind in KINDS}
    tag = "setup-" + qualify_tag(campaign)
    for kind, registry in registries.items():
        report[kind] = verify_fixture(kind, registry)
        require(registry.check_new_tags(tag), f"{expected_package(kind)['name']}: missing package")
    for kind, registry in registries.items():
        verify_package(kind)
        manifest, descriptor, _ = fixture("amd64")
        registry.put_manifest(tag, manifest, MANIFEST_MEDIA)
        require(registry.get_manifest(tag, MANIFEST_MEDIA) == manifest, "write preflight tag differs")
        report[kind] |= {"write_tag": tag, "write_manifest": descriptor["digest"],
                         "package": verify_package(kind)}


def read_preflight(campaign, report):
    tag = qualify_tag(campaign)
    for kind in KINDS:
        registry = Registry(kind)
        report[kind] = verify_fixture(kind, registry)
        require(registry.check_new_tags(tag, *(f"{tag}-{arch}" for arch in ARCHES)),
                f"{expected_package(kind)['name']}: missing package")


def read_standalone(campaign, report):
    tag = "setup-" + qualify_tag(campaign)
    manifest, descriptor, _ = fixture("amd64")
    for kind in KINDS:
        registry = Registry(kind)
        report[kind] = verify_fixture(kind, registry)
        require(registry.get_manifest(tag, MANIFEST_MEDIA) == manifest, "read-only token cannot verify the write probe tag")
        report[kind] |= {"write_tag": tag, "write_manifest": descriptor["digest"]}


def check_standalone(campaign, run, jobs):
    successes = [job["name"] for job in jobs if job["conclusion"] == "success"]
    require(type(run["id"]) is int and 0 < run["id"] < campaign["run_id"] and run["run_attempt"] == 1
            and run["head_sha"] == campaign["ci_commit"] and run["event"] == "workflow_dispatch"
            and run["path"] == ".github/workflows/qualify.yml" and run["repository"]["full_name"] == REPOSITORY
            and run["status"] == "completed" and run["conclusion"] == "success"
            and sorted(successes) == sorted(STANDALONE_JOBS),
            "require a successful standalone verify-packages attempt 1 at the exact companion revision")


def preflight_run_id(raw, campaign):
    require(re.fullmatch(r"[1-9][0-9]{0,19}", raw) and int(raw) < campaign["run_id"],
            "full qualification requires an earlier standalone verify-packages run ID")
    return int(raw)


def standalone_run(campaign):
    run_id = preflight_run_id(os.environ.get("PACKAGE_PREFLIGHT_RUN", ""), campaign)
    api = f"repos/{REPOSITORY}/actions/runs/{run_id}"
    env = os.environ | {"GH_TOKEN": os.environ["GHCR_TOKEN"]}

    def get(endpoint):
        return json.loads(subprocess.check_output(["gh", "api", endpoint], env=env, timeout=60))

    run = get(api)
    require(run["id"] == run_id, "wrong standalone verify-packages run identity")
    jobs = get(f"{api}/attempts/1/jobs?per_page=100")
    require(jobs["total_count"] == len(jobs["jobs"]), "incomplete standalone job inventory")
    check_standalone(campaign, run, jobs["jobs"])
    return run["id"]


def check_preflight(data, campaign, expected_run):
    prior = data.get("standalone_run_id")
    require(data["campaign"] == campaign and data["operation"] == "read-full" and data["passed"] is True
            and type(prior) is int and 0 < prior < campaign["run_id"] and prior == expected_run,
            "missing or mismatched package preflight campaign")
    packages = data["packages"]
    require(set(packages) == set(KINDS), "incomplete package preflight")
    for kind, observed in packages.items():
        require(observed == {"package": expected_package(kind), "tag": SETUP_TAG,
                             "manifest": fixture("amd64")[1]["digest"],
                             "anonymous_denial": observed["anonymous_denial"]}
                and observed["anonymous_denial"] in DENIED, f"{kind}: invalid package preflight evidence")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    operations = {"reproduce": reproduce, "write": write_preflight, "read": read_standalone, "read-full": read_preflight}
    parser.add_argument("operation", choices=(*operations, "owner-seed"))
    parser.add_argument("report", type=Path, nargs="?")
    args = parser.parse_args()
    if args.operation == "owner-seed":
        if args.report is not None:
            parser.error("owner-seed does not take a report path")
        owner_seed()
        return
    if args.report is None:
        parser.error("a hosted report path is required")
    campaign = campaign_context()
    data = {"campaign": campaign, "operation": args.operation, "packages": {}, "passed": False}
    try:
        if args.operation == "read-full":
            require(os.environ.get("REQUESTED_SHA") == MAINTENANCE["commit"],
                    "full qualification requires the reviewed maintenance commit in source_sha")
            data["standalone_run_id"] = standalone_run(campaign)
        operations[args.operation](campaign, data["packages"])
        data["passed"] = True
    finally:
        write_json(args.report, data)


if __name__ == "__main__":
    main()