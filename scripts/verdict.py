"""Fail-closed evidence aggregation and inspection of OCI manifest indexes."""

import argparse
from collections import Counter
import json
from pathlib import Path
import xml.etree.ElementTree as ET

from native_evidence import NATIVE, PULL, FROZEN, check_selected
from image_content import INDEX_MEDIA, MANIFEST_MEDIA
from shared import KINDS, child_evidence, expected_package, package, qualify_tag
from package_setup import check_preflight, preflight_run_id
from security_evidence import scan_gate
from provenance import (GITHUB, GITLAB, HARNESS_INDEX, HARNESS_PLATFORMS, SCHEMA_FILES,
                        SCHEMA_REF, campaign_context, digest, publication_source, read_json, require, sha, write_json)
from runtime_evidence import rpm_report, sbom_binding

MACHINES = {"amd64": ("x86_64", "X64"), "arm64": ("aarch64", "ARM64")}
SECURITY = {"scan_gate", "iac", "compose", "tracked_unchanged"}
MANDATORY_JOBS = ("package_preflight", "resolve", "native", "security", "publish", "pull")


def controller_check(ctl, campaign):
    require({k: ctl[k] for k in campaign} == campaign, "wrong CI run, attempt or commit")
    source = ctl["source"]
    commit = sha(source["commit"])
    sha(source["tree"])
    sha(source["lock_sha256"], 64)
    require(ctl["source_repository"] == GITHUB and ctl["authoritative_repository"] == GITLAB
            and ctl["remote_sources"] == {GITHUB: source, GITLAB: source}, "unverified remote source identity")
    require(ctl["requested_ref"] == commit, "resolved SHA differs from requested SHA")
    publication_source(ctl)
    if "profile" in ctl:
        from provenance import qualification_profile

        qualification_profile(ctl)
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


def harness_check(path, arch, profile=FROZEN):
    image = read_json(path / "harness.image.json")
    require(image["architecture"] == arch and image["digest"] == profile.harness()["platforms"][arch], "wrong harness image")
    validation = read_json(path / "validation.json")
    inventory = variant_identities(read_json(path / "harness.inventory.json"))
    cert_hash = CERT_INVENTORY if profile is FROZEN else profile.cert_inventory
    variant_hash = VARIANT_INVENTORY if profile is FROZEN else profile.variant_inventory
    outcomes = VARIANT_OUTCOMES if profile is FROZEN else dict(zip(("accept", "reject"), profile.outcomes, strict=True))
    require(len(inventory) == sum(outcomes.values()) and inventory_hash(inventory) == variant_hash,
            "unexpected exhaustive inventory for the pinned harness and source configuration")
    meta = validation["meta"]
    report_meta(meta, len(inventory))
    variants = validation["results"]
    require(variant_identities(variants) == inventory, "exhaustive variants absent, substituted or duplicated")
    require(all(v["passed"] is True and v["actual"] == v["expected"] and
                v["error_code"] == ("Invalid-Message" if v["expected"] == "reject" else None) for v in variants),
            "exhaustive variant skipped or failed")
    expected = dict(Counter(v["expected"] for v in variants))
    actual = dict(Counter(v["actual"] for v in variants))
    require(expected == actual == outcomes, "unexpected exhaustive acceptance/rejection totals")
    failures = read_json(path / "validation-failures.json")
    report_meta(failures["meta"], 0)
    require(failures["results"] == [], "exhaustive failure report is not empty")
    counts = cert_junit(path / "junit.xml", profile.cert_count, cert_hash)
    return {**counts, "variants": meta["total"], "expected_outcomes": expected, "actual_outcomes": actual,
            "variant_inventory_sha256": variant_hash,
            "cert_inventory_sha256": cert_hash, "by_message_type": dict(Counter(v["message_type"] for v in variants)),
            "harness_digest": image["digest"]}


def cert_junit(path, test_count, cert_hash):
    root = ET.parse(path).getroot()
    suites = list(root.iter("testsuite"))
    counts = {key: sum(int(suite.get(key, 0)) for suite in suites) for key in ("tests", "failures", "errors", "skipped")}
    cases = list(root.iter("testcase"))
    identities = sorted((case.get("classname", ""), case.get("name", "")) for case in cases)
    require(counts["tests"] == test_count == len(cases) and inventory_hash(identities) == cert_hash
            and not any(counts[k] for k in ("failures", "errors", "skipped"))
            and not any(case.find(k) is not None for case in cases for k in ("failure", "error", "skipped")),
            f"incomplete or failing exhaustive JUnit evidence: {counts}")
    return counts


# Computed from the pinned image's unexecuted collection and MessageVariantFactory,
# with the exact Sleet harness.yaml and UCI schema. The factory repeats some IDs;
# compare multisets (not sets), and don't hash nondeterministic generated payloads.
CERT_INVENTORY = FROZEN.cert_inventory
VARIANT_INVENTORY = FROZEN.variant_inventory
VARIANT_OUTCOMES = dict(zip(("accept", "reject"), FROZEN.outcomes, strict=True))


def inventory_hash(rows):
    return digest(json.dumps(rows, separators=(",", ":")).encode())


def variant_identities(rows):
    return sorted(tuple(row[k] for k in ("variant_id", "message_type", "strategy", "tier", "expected")) for row in rows)


def report_meta(meta, count):
    require(meta["tier"] == "exhaustive" and meta["target_url"] == "ws://sleet:9000"
            and meta["config"] == "/harness/config/sleet.yaml", "not exhaustive real-broker evidence")
    require(meta["total"] == count == meta["passed"] and meta["failed"] == 0, "validation variants failed or incomplete")


def image_descriptor(path, kind, arch, profile=FROZEN):
    def record(file):
        return read_json(file, reject_duplicates=profile.nonpublishing_hosted)

    evidence = record(path / f"{kind}.image.json")
    manifest = path / f"{kind}.manifest.json"
    m = record(manifest)
    cfg = path / f"{kind}.config.json"
    config = record(cfg)
    inspection = record(path / f"{kind}.inspect.json")
    plat = {"architecture": arch, "os": "linux"}
    content_digest = "sha256:" + digest(manifest.read_bytes())
    require(m["schemaVersion"] == 2 and m["mediaType"] == MANIFEST_MEDIA and m["layers"]
            and evidence["digest"] == content_digest and evidence["platform"] == plat
            and evidence["size"] == manifest.stat().st_size, "image manifest descriptor mismatch")
    require(m["config"]["digest"] == "sha256:" + digest(cfg.read_bytes()) and m["config"]["size"] == cfg.stat().st_size
            and all(config[k] == v for k, v in plat.items()) and config["rootfs"]["diff_ids"] == inspection["RootFS"]["Layers"],
            "image config content mismatch")
    require(inspection["schema_files"] == SCHEMA_FILES and inspection["Architecture"] == arch, "image inspection mismatch")
    require(record(path / f"{kind}.content.json") == {
        "manifest_digest": content_digest, "pulled_config_id": m["config"]["digest"], "platform": arch,
        "blobs": [{key: entry[key] for key in ("digest", "size")} for entry in [m["config"], *m["layers"]]],
    }, "missing or mismatched child content verification")
    sha(inspection["release_sha256"], 64)
    association = record(path / f"{kind}.sbom.json")
    require(association == sbom_binding(path, kind, arch, content_digest, profile), "wrong SBOM binding")
    return {"mediaType": MANIFEST_MEDIA, "digest": content_digest, "size": manifest.stat().st_size, "platform": plat}


def manifest_index(descriptors):
    require(len(descriptors) == 2 and {d["platform"]["architecture"] for d in descriptors} == MACHINES.keys()
            and len({d["digest"] for d in descriptors}) == 2, "incomplete dual-platform index")
    return {"schemaVersion": 2, "mediaType": INDEX_MEDIA, "manifests": descriptors}


def shared_check(root, ctl, descriptors):
    shared = root / "shared"
    publication = read_json(shared / "publication.json")
    require(publication["campaign"] == ctl and set(publication["images"]) == set(KINDS), "shared campaign mismatch")
    for kind, children in descriptors.items():
        path = shared / f"{kind}.index.json"
        require(read_json(path) == manifest_index(children), f"{kind}: shared index child mismatch")
        require(publication["images"][kind] == {
            "digest": "sha256:" + digest(path.read_bytes()), "repository": f"ghcr.io/{package(kind)}",
            "tag": qualify_tag(ctl), "children": children,
            "package": expected_package(kind),
        }, f"{kind}: shared publication identity mismatch")
    return publication["images"]


def pull_check(path, native, arch, ctx, indexes):
    require(read_json(path / "context.json") == ctx, "native pull provenance mismatch")
    result_check(path, PULL)
    for kind in KINDS:
        raw, child, entries = child_evidence(native, kind, arch)
        spec = json.loads(raw)
        config = read_json(native / f"{kind}.config.json")
        require(read_json(path / f"{kind}.selection.json") == {
            "index": indexes[kind]["digest"], "child": child["digest"], "config": spec["config"]["digest"],
            "architecture": arch, "blobs": entries,
        }, f"{kind}: manifest selection mismatch")
        check_selected(read_json(path / f"{kind}.pulled.json")[0], spec, config, arch)
        inspect = read_json(path / f"{kind}.inspect.json")
        require(inspect == read_json(native / f"{kind}.inspect.json"), f"{kind}: pulled image inspection differs")
        if kind == "runtime":
            require(inspect["config"]["Healthcheck"]["Test"] == list(FROZEN.health_test), "incorrect pulled runtime health metadata")
            require((native / "runtime-server.toml").read_bytes() == (path / "runtime-server.toml").read_bytes(),
                    "pulled runtime configuration mismatch")
            require(read_json(path / "runtime-filesystem.json") == read_json(native / "runtime-filesystem.json"),
                    "pulled Micro filesystem evidence differs")
    require((path / "logs/broker.log").stat().st_size > 0, "missing broker logs")
    require((path / "harness-schema.sha256").stat().st_size > 0, "missing harness schema evidence")
    return harness_check(path, arch)


def verify(root, out, campaign, mandatory_jobs, *, standalone_run, download_result):
    require(mandatory_jobs == ["success"] * len(MANDATORY_JOBS),
            f"mandatory jobs did not all succeed: {dict(zip(MANDATORY_JOBS, mandatory_jobs))}")
    require(download_result == "success", "mandatory artifact download did not succeed")
    expected_run = preflight_run_id(standalone_run, campaign)
    ctl = read_json(root / "controller" / "controller.json")
    controller_check(ctl, campaign)
    preflight = read_json(root / "package-preflight/preflight.json")
    check_preflight(preflight, campaign, expected_run)
    require({p.name for p in root.glob("native-*") if p.is_dir()} == {f"native-{a}" for a in MACHINES}, "missing architecture")
    security = root / "security"
    require(read_json(security / "context.json") == ctl, "security source identity mismatch")
    result_check(security, SECURITY, ("sast_raw", "secrets_raw"))
    security_disposition = scan_gate(security, ctl)
    iac = read_json(security / "iac.json")["Results"]
    require(any(r["Target"] == "Containerfile" for r in iac) and not any(
        item.get("Status") == "FAIL" for row in iac for item in (row.get("Misconfigurations") or [])), "incomplete or failed IaC scan")
    descriptors = {"builder": [], "runtime": []}
    context = {}
    verdict = {"campaign": ctl, "architecture": {}, "security": security_disposition, "package_preflight": preflight}
    for arch, (machine, runner_arch) in MACHINES.items():
        path = root / f"native-{arch}"
        context[arch] = {"campaign": ctl, "architecture": arch, "host_machine": machine,
                         "runner_os": "Linux", "runner_arch": runner_arch}
        require(read_json(path / "context.json") == context[arch], f"{arch}: architecture or source identity mismatch")
        codes = result_check(path, NATIVE)
        require((path / "THIRD_PARTY_LICENSES.html").stat().st_size > 0, "missing license evidence")
        require(read_json(path / "trivy-db.json")["VulnerabilityDB"]["UpdatedAt"], "missing vulnerability DB provenance")
        scan = read_json(path / "container-scan.json")["Results"]
        require(scan and not any(row.get("Vulnerabilities") for row in scan), "empty or failed runtime vulnerability scan")
        rpms = rpm_report(path, arch)
        require(read_json(path / "runtime-rpms.json") == rpms, "inconsistent runtime RPM evidence")
        require(read_json(path / "builder.inspect.json")["release_sha256"] == read_json(path / "runtime.inspect.json")["release_sha256"],
                "release executable mismatch")
        for kind in descriptors:
            descriptors[kind].append(image_descriptor(path, kind, arch))
        verdict["architecture"][arch] = {"result": "passed", "audit": codes["audit"], "deny": codes["deny"],
                                        "runtime_rpms": rpms, "container_scan": codes["container_scan"],
                                        "sboms": {k: read_json(path / f"{k}.sbom.json") for k in KINDS}}
    verdict["indexes"] = shared_check(root, ctl, descriptors)
    for arch in MACHINES:
        evidence = verdict["architecture"][arch]
        evidence["harness"] = pull_check(root / f"pulled-{arch}", root / f"native-{arch}", arch, context[arch], verdict["indexes"])
        for kind in KINDS:
            evidence["sboms"][kind]["index_digest"] = verdict["indexes"][kind]["digest"]
    verdict["disposition"] = "READY_FOR_INDEPENDENT_REVIEW"
    write_json(out / "verdict.json", verdict)
    return verdict


def terminal_verdict(root, out, campaign, mandatory_jobs, *, standalone_run, download_result):
    # A previous local replay must not leave an accepted verdict after a rejection.
    (out / "verdict.json").unlink(missing_ok=True)
    (out / "rejection.json").unlink(missing_ok=True)
    try:
        return verify(root, out, campaign, mandatory_jobs, standalone_run=standalone_run,
                      download_result=download_result)
    except (OSError, ValueError, KeyError, TypeError, ET.ParseError) as error:
        write_json(out / "rejection.json", {
            "disposition": "HOSTED_QUALIFICATION_FAILED", "campaign": campaign,
            "mandatory_jobs": {name: mandatory_jobs[i] if i < len(mandatory_jobs) else "missing"
                               for i, name in enumerate(MANDATORY_JOBS)},
            "artifact_download": download_result, "error": f"{type(error).__name__}: {error}",
        })
        raise


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("artifacts", type=Path)
    cli.add_argument("output", type=Path)
    cli.add_argument("mandatory_jobs", nargs=len(MANDATORY_JOBS), metavar="JOB_RESULT")
    cli.add_argument("--standalone-run", required=True)
    cli.add_argument("--download-result", required=True)
    args = cli.parse_args()
    print(terminal_verdict(args.artifacts, args.output, campaign_context(), args.mandatory_jobs,
                           standalone_run=args.standalone_run, download_result=args.download_result))


if __name__ == "__main__":
    main()