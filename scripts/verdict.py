"""Fail-closed evidence aggregation and inspection of OCI manifest indexes."""

import argparse
from collections import Counter
import json
from pathlib import Path
import xml.etree.ElementTree as ET

from native_evidence import NATIVE
from image_content import INDEX_MEDIA, MANIFEST_MEDIA
from security_evidence import scan_gate
from provenance import (GITHUB, GITLAB, HARNESS_INDEX, HARNESS_PLATFORMS, INITIAL, SCHEMA_FILES,
                        SCHEMA_REF, campaign_context, digest, read_json, require, sha, write_json)

MACHINES = {"amd64": ("x86_64", "X64"), "arm64": ("aarch64", "ARM64")}
SECURITY = {"scan_gate", "iac", "compose", "tracked_unchanged"}


def controller_check(ctl, campaign):
    require({k: ctl[k] for k in campaign} == campaign, "wrong CI run, attempt or commit")
    source = ctl["source"]
    commit = sha(source["commit"])
    sha(source["tree"])
    sha(source["lock_sha256"], 64)
    require(ctl["source_repository"] == GITHUB and ctl["authoritative_repository"] == GITLAB
            and ctl["remote_sources"] == {GITHUB: source, GITLAB: source}, "unverified remote source identity")
    require(ctl["requested_ref"] == commit, "resolved SHA differs from requested SHA")
    if commit == INITIAL["commit"]:
        require(source == INITIAL, "initial source identity mismatch")
    require(ctl["schema"]["commit"] == SCHEMA_REF and ctl["schema"]["files"] == SCHEMA_FILES, "wrong schema identity")
    require(ctl["harness"]["index"] == HARNESS_INDEX and ctl["harness"]["platforms"] == HARNESS_PLATFORMS,
            "wrong harness index or platform pins")


def result_check(path, required, raw=()):
    codes = {p.name: int(p.read_text()) for p in (path / "results").iterdir()}
    expected = required | set(raw)
    require(expected <= codes.keys(), f"{path.name}: missing results {sorted(expected - codes.keys())}")
    require(all((path / "logs" / f"{name}.log").is_file() for name in expected), f"{path.name}: missing logs")
    failures = [(k, v) for k, v in codes.items() if v and k not in raw]
    require(not failures, f"{path.name}: failing results {failures}")
    return codes


def harness_check(path, arch):
    image = read_json(path / "harness.image.json")
    require(image["architecture"] == arch and image["digest"] == HARNESS_PLATFORMS[arch], "wrong harness image")
    validation = read_json(path / "validation.json")
    inventory = variant_identities(read_json(path / "harness.inventory.json"))
    require(len(inventory) == 8795 and inventory_hash(inventory) == VARIANT_INVENTORY,
            "unexpected exhaustive inventory for the pinned harness and source configuration")
    meta = validation["meta"]
    report_meta(meta, len(inventory))
    variants = validation["results"]
    require(variant_identities(variants) == inventory, "exhaustive variants absent, substituted or duplicated")
    require(all(v["passed"] is True and v["actual"] == v["expected"] and
                v["error_code"] == ("Invalid-Message" if v["expected"] == "reject" else None) for v in variants),
            "exhaustive variant skipped or failed")
    failures = read_json(path / "validation-failures.json")
    report_meta(failures["meta"], 0)
    require(failures["results"] == [], "exhaustive failure report is not empty")
    root = ET.parse(path / "junit.xml").getroot()
    suites = list(root.iter("testsuite"))
    counts = {key: sum(int(suite.get(key, 0)) for suite in suites) for key in ("tests", "failures", "errors", "skipped")}
    cases = list(root.iter("testcase"))
    identities = sorted((case.get("classname", ""), case.get("name", "")) for case in cases)
    require(counts["tests"] == 72 == len(cases) and inventory_hash(identities) == CERT_INVENTORY
            and not any(counts[k] for k in ("failures", "errors", "skipped"))
            and not any(case.find(k) is not None for case in cases for k in ("failure", "error", "skipped")),
            f"incomplete or failing exhaustive JUnit evidence: {counts}")
    return {**counts, "variants": meta["total"], "variant_inventory_sha256": VARIANT_INVENTORY,
            "cert_inventory_sha256": CERT_INVENTORY, "by_message_type": dict(Counter(v["message_type"] for v in variants)),
            "harness_digest": image["digest"]}


# Computed from the pinned image's unexecuted collection and MessageVariantFactory,
# with the exact Sleet harness.yaml and UCI schema. The factory repeats some IDs;
# compare multisets (not sets), and don't hash nondeterministic generated payloads.
CERT_INVENTORY = "478ec1e73063d7091d01c91ee23fabacdc8306258059d559a1b3d2daac7894b8"
VARIANT_INVENTORY = "6b905b698a042193a028916f271a973ba88834f5d02ca9f543292770f382e215"


def inventory_hash(rows):
    return digest(json.dumps(rows, separators=(",", ":")).encode())


def variant_identities(rows):
    return sorted(tuple(row[k] for k in ("variant_id", "message_type", "strategy", "tier", "expected")) for row in rows)


def report_meta(meta, count):
    require(meta["tier"] == "exhaustive" and meta["target_url"] == "ws://sleet:9000"
            and meta["config"] == "/harness/config/sleet.yaml", "not exhaustive real-broker evidence")
    require(meta["total"] == count == meta["passed"] and meta["failed"] == 0, "validation variants failed or incomplete")


def image_descriptor(path, kind, arch):
    evidence = read_json(path / f"{kind}.image.json")
    manifest = path / f"{kind}.manifest.json"
    m = read_json(manifest)
    cfg = path / f"{kind}.config.json"
    config = read_json(cfg)
    inspection = read_json(path / f"{kind}.inspect.json")
    plat = {"architecture": arch, "os": "linux"}
    content_digest = "sha256:" + digest(manifest.read_bytes())
    require(m["schemaVersion"] == 2 and m["mediaType"] == MANIFEST_MEDIA and m["layers"]
            and evidence["digest"] == content_digest and evidence["platform"] == plat
            and evidence["size"] == manifest.stat().st_size, "image manifest descriptor mismatch")
    require(m["config"]["digest"] == "sha256:" + digest(cfg.read_bytes()) and m["config"]["size"] == cfg.stat().st_size
            and all(config[k] == v for k, v in plat.items()) and config["rootfs"]["diff_ids"] == inspection["RootFS"]["Layers"],
            "image config content mismatch")
    require(inspection["schema_files"] == SCHEMA_FILES and inspection["Architecture"] == arch, "image inspection mismatch")
    require(read_json(path / f"{kind}.content.json") == {
        "manifest_digest": content_digest, "pulled_digest": content_digest, "platform": arch,
        "blobs": [{key: entry[key] for key in ("digest", "size")} for entry in [m["config"], *m["layers"]]],
    }, "missing or mismatched child content verification")
    sha(inspection["release_sha256"], 64)
    cdx = path / f"{kind}.cdx.json"
    bom = read_json(cdx)
    association = read_json(path / f"{kind}.sbom.json")
    require(bom["bomFormat"] == "CycloneDX" and bom["specVersion"] == "1.6" and bom["components"]
            and association == {"architecture": arch, "image_digest": content_digest,
                                "sha256": digest(cdx.read_bytes()), "components": len(bom["components"])}, "wrong SBOM binding")
    return {"mediaType": MANIFEST_MEDIA, "digest": content_digest, "size": manifest.stat().st_size, "platform": plat}


def manifest_index(descriptors):
    require(len(descriptors) == 2 and {d["platform"]["architecture"] for d in descriptors} == MACHINES.keys()
            and len({d["digest"] for d in descriptors}) == 2, "incomplete dual-platform index")
    return {"schemaVersion": 2, "mediaType": INDEX_MEDIA, "manifests": descriptors}


def verify(root, out, campaign, mandatory_jobs):
    ctl = read_json(root / "controller" / "controller.json")
    controller_check(ctl, campaign)
    require({p.name for p in root.glob("native-*") if p.is_dir()} == {f"native-{a}" for a in MACHINES}, "missing architecture")
    security = root / "security"
    require(read_json(security / "context.json") == ctl, "security source identity mismatch")
    result_check(security, SECURITY, ("sast_raw", "secrets_raw"))
    security_disposition = scan_gate(security, ctl)
    require(any(r["Target"] == "Containerfile" for r in read_json(security / "iac.json")["Results"]), "Containerfile not scanned")
    descriptors = {"builder": [], "runtime": []}
    verdict = {"campaign": ctl, "architecture": {}, "indexes": {}, "security": security_disposition,
               "disposition": "BLOCKED_MANIFEST_PARITY",
               "manifest_scope": "Verified native child content; no shared pullable multi-platform index verified"}
    for arch, (machine, runner_arch) in MACHINES.items():
        path = root / f"native-{arch}"
        require(read_json(path / "context.json") == {"campaign": ctl, "architecture": arch, "host_machine": machine,
                "runner_os": "Linux", "runner_arch": runner_arch}, f"{arch}: architecture or source identity mismatch")
        result_check(path, NATIVE)
        require((path / "THIRD_PARTY_LICENSES.html").stat().st_size > 0, "missing license evidence")
        require((path / "logs/broker.log").stat().st_size > 0, "missing broker logs")
        require(read_json(path / "trivy-db.json")["VulnerabilityDB"]["UpdatedAt"], "missing vulnerability DB provenance")
        require(read_json(path / "container-scan.json")["Results"], "empty runtime vulnerability scan")
        harness = harness_check(path, arch)
        require(read_json(path / "builder.inspect.json")["release_sha256"] == read_json(path / "runtime.inspect.json")["release_sha256"],
                "release executable mismatch")
        for kind in descriptors:
            descriptors[kind].append(image_descriptor(path, kind, arch))
        verdict["architecture"][arch] = {"result": "passed", "harness": harness, "audit": 0, "deny": 0}
    require(mandatory_jobs == ["success", "success", "success"],
            f"mandatory jobs did not all succeed: {mandatory_jobs}")
    for kind, entries in descriptors.items():
        index_file = out / f"{kind}.index.json"
        index = manifest_index(entries)
        write_json(index_file, index)
        require(read_json(index_file) == index, f"{kind} OCI index round-trip mismatch")
        verdict["indexes"][kind] = {"digest": "sha256:" + digest(index_file.read_bytes()), "children": entries}
    write_json(out / "verdict.json", verdict)
    return verdict


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("artifacts", type=Path)
    cli.add_argument("output", type=Path)
    cli.add_argument("mandatory_jobs", nargs=3, metavar="JOB_RESULT")
    args = cli.parse_args()
    evidence = verify(args.artifacts, args.output, campaign_context(), args.mandatory_jobs)
    print(evidence)
    raise SystemExit(evidence["disposition"])


if __name__ == "__main__":
    main()