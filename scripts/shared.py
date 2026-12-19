"""Publish and verify campaign-only GHCR images without importing or executing layers."""

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
from urllib.error import HTTPError
from urllib.parse import urlencode, urljoin, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener, urlopen

from image_content import INDEX_MEDIA, MANIFEST_MEDIA
from provenance import COMPANION, campaign_context, digest, publication_source, read_json, require, sha, write_json

ARCHES = ("amd64", "arm64")
KINDS = ("builder", "runtime")
REPOSITORY = "zackboll/sleet-ci"
OWNER = "zackboll"
PROBE = "setup-probe"
TAG_LIMIT = 30


def package(kind):
    require(kind in KINDS, "unknown qualification package")
    return f"{REPOSITORY}-qual-r4-{kind}"


def package_path(kind):
    return f"{REPOSITORY}-qual-r4-{PROBE}" if kind == PROBE else package(kind)


def expected_package(kind):
    return {"name": package_path(kind).split("/", 1)[1], "owner": OWNER,
            "visibility": "private", "repository": REPOSITORY}


def qualify_tag(ctl):
    return f"q-{ctl['run_id']}-{ctl['attempt']}-{sha(ctl['ci_commit'])[:12]}"


def manifest_identity(data):
    return "sha256:" + digest(data)


def child_evidence(path, kind, arch):
    raw = (path / f"{kind}.manifest.json").read_bytes()
    spec = json.loads(raw)
    cfg = (path / f"{kind}.config.json").read_bytes()
    config = json.loads(cfg)
    identity = manifest_identity(raw)
    require(spec["schemaVersion"] == 2 and spec["mediaType"] == MANIFEST_MEDIA and spec["layers"], "invalid child manifest")
    require(spec["config"]["digest"] == manifest_identity(cfg) and spec["config"]["size"] == len(cfg)
            and config["architecture"] == arch and config["os"] == "linux", "wrong native config")
    require(config["config"]["Labels"]["org.opencontainers.image.source"] == COMPANION, "package association label missing")
    descriptor = {"mediaType": MANIFEST_MEDIA, "digest": identity, "size": len(raw),
                  "platform": {"os": "linux", "architecture": arch}}
    entries = [{k: d[k] for k in ("digest", "size")} for d in (spec["config"], *spec["layers"])]
    for entry in entries:
        value = sha(entry["digest"].removeprefix("sha256:"), 64)
        require(entry["digest"] == f"sha256:{value}" and 0 < entry["size"] <= 10_000_000_000, "invalid blob descriptor")
    return raw, descriptor, entries


class SafeRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        require(req.get_method() in {"GET", "HEAD"} and urlsplit(newurl).scheme == "https", "unsafe registry redirect")
        return Request(newurl, method=req.get_method())


class Registry:
    origin = "https://ghcr.io"

    def __init__(self, kind, write=False, anonymous=False):
        require(not (anonymous and write), "anonymous registry writes are not permitted")
        self.repo = package_path(kind)
        self.opener = build_opener(SafeRedirect())
        scope = f"repository:{self.repo}:pull" + (",push" if write else "")
        headers = {}
        if not anonymous:
            token = os.environ["GHCR_TOKEN"]
            auth = base64.b64encode(f"{os.environ['GITHUB_ACTOR']}:{token}".encode()).decode()
            headers["Authorization"] = f"Basic {auth}"
        url = f"{self.origin}/token?{urlencode({'service': 'ghcr.io', 'scope': scope})}"
        with urlopen(Request(url, headers=headers), timeout=45) as response:
            self.bearer = json.load(response)["token"]

    def request(self, endpoint, method="GET", data=None, *, accept=None, content_type=None, size=None):
        url = urljoin(self.origin, endpoint) if endpoint.startswith(('/', 'https://')) else f"{self.origin}/v2/{self.repo}/{endpoint}"
        require(urlsplit(url).netloc == "ghcr.io" and urlsplit(url).scheme == "https", "unexpected registry host")
        req = Request(url, data=data, method=method)
        req.add_unredirected_header("Authorization", f"Bearer {self.bearer}")
        if accept:
            req.add_header("Accept", accept)
        if content_type:
            req.add_header("Content-Type", content_type)
        if size is not None:
            req.add_header("Content-Length", str(size))
        return self.opener.open(req, timeout=150)

    def get_manifest(self, ref, media):
        with self.request(f"manifests/{ref}", accept=media) as response:
            raw = response.read(2 * 1024 * 1024)
            require(response.headers.get_content_type() == media and
                    response.headers["Docker-Content-Digest"] == manifest_identity(raw), "registry manifest response mismatch")
            return raw

    def check_new_tags(self, *tags):
        exists = True
        try:
            with self.request("tags/list?n=100") as response:
                current = json.load(response)["tags"] or []
                require(not response.headers.get("Link"), "qualification tag cap reached")
        except HTTPError as error:
            if error.code != 404:
                raise
            current = []
            exists = False
        require(len(current) + len(tags) <= TAG_LIMIT and not set(current).intersection(tags),
                "qualification tag cap reached or campaign tags already exist")
        return exists

    def blob_exists(self, entry):
        try:
            with self.request(f"blobs/{entry['digest']}", "HEAD") as response:
                require(int(response.headers["Content-Length"]) == entry["size"], "registry blob length mismatch")
                return True
        except HTTPError as error:
            if error.code != 404:
                raise
            return False

    def put_blob(self, entry, path):
        require(path.is_file() and not path.is_symlink() and path.stat().st_size == entry["size"], "missing or truncated transferred blob")
        with path.open("rb") as stream:
            require(f"sha256:{hashlib.file_digest(stream, 'sha256').hexdigest()}" == entry["digest"], "transferred blob digest mismatch")
            if not self.blob_exists(entry):
                with self.request("blobs/uploads/", "POST", b"", size=0) as response:
                    location = response.headers["Location"]
                stream.seek(0)
                with self.request(location, "PATCH", stream, content_type="application/octet-stream", size=entry["size"]) as response:
                    require(response.status == 202, "GHCR blob upload not staged")
                    location = response.headers["Location"]
                endpoint = location + ("&" if "?" in location else "?") + urlencode({"digest": entry["digest"]})
                with self.request(endpoint, "PUT", b"", content_type="application/octet-stream", size=0) as response:
                    require(response.status == 201, "GHCR blob upload not committed")
        require(self.blob_exists(entry), "missing registry blob after upload")

    def put_manifest(self, tag, data, media):
        with self.request(f"manifests/{tag}", "PUT", data, content_type=media) as response:
            require(response.status == 201 and response.headers["Docker-Content-Digest"] == manifest_identity(data),
                    "registry mutated manifest at publication")
        require(self.get_manifest(manifest_identity(data), media) == data, "immutable registry manifest unavailable")


def assemble(children):
    require(len(children) == 2 and {d["platform"]["architecture"] for d in children} == set(ARCHES)
            and len({d["digest"] for d in children}) == 2, "incomplete dual-platform index")
    return {"schemaVersion": 2, "mediaType": INDEX_MEDIA, "manifests": children}


def verify_package(kind, *, linked=True):
    expected = expected_package(kind)
    name = expected["name"]
    env = {**os.environ, "GH_TOKEN": os.environ["GHCR_TOKEN"]}
    for endpoint in (f"/users/{OWNER}/packages/container/{name}", f"/user/packages/container/{name}"):
        response = subprocess.run(["gh", "api", endpoint], env=env, capture_output=True, timeout=60)
        if response.returncode == 0:
            document = json.loads(response.stdout)
            return check_package_metadata(kind, document, linked=linked)
    raise ValueError(f"{name}: package metadata not accessible to companion GITHUB_TOKEN (missing or access denied)")


def check_package_metadata(kind, document, *, linked=True):
    expected = expected_package(kind)
    if not linked:
        expected["repository"] = None
    actual = {"name": document.get("name"), "visibility": document.get("visibility"),
              "owner": (document.get("owner") or {}).get("login"),
              "repository": (document.get("repository") or {}).get("full_name")}
    for key, value in expected.items():
        observed = (actual[key] if key == "visibility" and actual[key] in ("public", "private", "internal")
                    else "missing or unexpected")
        require(actual[key] == value, f"{expected['name']}: expected package {key} {value}; got {observed}")
    return expected


def publish(ctl, native, transfer, out):
    publication_source(ctl)
    tag = qualify_tag(ctl)
    report = {}
    # No first-publish fallback: verify BOTH destinations before any write.
    metadata = {kind: verify_package(kind) for kind in KINDS}
    registries = {kind: Registry(kind, write=True) for kind in KINDS}
    for kind, registry in registries.items():
        require(registry.check_new_tags(tag, *(f"{tag}-{a}" for a in ARCHES)),
                f"{package(kind)}: qualification package is not provisioned")
    for kind in KINDS:
        registry = registries[kind]
        require(verify_package(kind) == metadata[kind], f"{package(kind)}: package changed before publication")
        children = []
        for arch in ARCHES:
            path = native / f"native-{arch}-{ctl['attempt']}"
            require(read_json(path / "context.json")["campaign"] == ctl, "transfer campaign mismatch")
            raw, child, entries = child_evidence(path, kind, arch)
            for entry in entries:
                registry.put_blob(entry, transfer / f"transfer-{arch}" / kind / entry["digest"])
            registry.put_manifest(f"{tag}-{arch}", raw, MANIFEST_MEDIA)
            children.append(child)
        index = json.dumps(assemble(children), separators=(",", ":")).encode()
        registry.put_manifest(tag, index, INDEX_MEDIA)
        out.mkdir(parents=True, exist_ok=True)
        (out / f"{kind}.index.json").write_bytes(index)
        report[kind] = {"digest": manifest_identity(index), "repository": f"ghcr.io/{package(kind)}", "tag": tag,
                        "children": children, "package": verify_package(kind)}
        write_json(out / "publication.json", {"campaign": ctl, "images": report})


def pull(ctl, arch, native, shared, out):
    publication_source(ctl)
    report = read_json(shared / "publication.json")
    require(report["campaign"] == ctl, "publication campaign mismatch")
    for kind in KINDS:
        info = report["images"][kind]
        require(info["package"] == verify_package(kind), f"{package(kind)}: package identity changed before pull")
        image = f"ghcr.io/{package(kind)}@{info['digest']}"
        registry = Registry(kind)
        raw_index = registry.get_manifest(info["digest"], INDEX_MEDIA)
        require(raw_index == (shared / f"{kind}.index.json").read_bytes(), "downloaded shared index differs")
        raw, child, entries = child_evidence(native, kind, arch)
        index = json.loads(raw_index)
        require(index == assemble(info["children"]) and [d for d in index["manifests"] if
                d["platform"]["architecture"] == arch] == [child], "shared index children mismatch")
        require(registry.get_manifest(child["digest"], MANIFEST_MEDIA) == raw, "registry child differs from qualified manifest")
        require(all(registry.blob_exists(e) for e in entries), "shared registry missing layer content")
        with tempfile.TemporaryDirectory() as tmp:
            authfile = str(Path(tmp) / "auth.json")
            clean = {k: v for k, v in os.environ.items() if k != "GHCR_TOKEN"}
            subprocess.run(["podman", "login", "--authfile", authfile, "--username", os.environ["GITHUB_ACTOR"],
                            "--password-stdin", "ghcr.io"], input=os.environ["GHCR_TOKEN"].encode(), env=clean, check=True)
            # No --arch/--platform: use the fresh hosted runner's normal selection.
            local = subprocess.check_output(["podman", "pull", "--quiet", "--authfile", authfile, image], env=clean).decode().strip()
        selected, = json.loads(subprocess.check_output(["podman", "image", "inspect", local], env=clean))
        from native_evidence import check_selected
        check_selected(selected, json.loads(raw), read_json(native / f"{kind}.config.json"), arch)
        write_json(out / f"{kind}.pulled.json", [selected])
        write_json(out / f"{kind}.selection.json", {"index": info["digest"], "child": child["digest"],
                   "config": json.loads(raw)["config"]["digest"], "architecture": arch, "blobs": entries})
        (out / "results" / f"pull_{kind}").write_text("0\n")
        (out / "logs" / f"pull_{kind}.log").write_text(f"{image} selected {child['digest']} ({local})\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("publish", "pull"))
    parser.add_argument("controller", type=Path)
    parser.add_argument("first", type=Path)
    parser.add_argument("second", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    ctl = read_json(args.controller)
    campaign = campaign_context()
    require({k: ctl[k] for k in campaign} == campaign, "shared operation campaign mismatch")
    if args.operation == "publish":
        publish(ctl, args.first, args.second, args.output)
    else:
        from native_evidence import init_context
        arch = os.environ["QUAL_ARCH"]
        init_context(args.output, ctl, arch)
        pull(ctl, arch, args.first, args.second, args.output)


if __name__ == "__main__":
    main()