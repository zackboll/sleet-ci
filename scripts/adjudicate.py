"""Check proposed stacked source-security records offline; never qualify a campaign."""

import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
import zipfile
import zlib

from hosted import architecture_context, read_result, regular
from native_archive import verified_attempt
from profiles import ARCHES, STACKED
from provenance import (COMPANION, check_qualification_checkout, digest, git, hosted_controller, qualification_profile,
                        read_json, require, sha)
from source_history import COVERAGE, expected_inventory, findings, pinned_inventory, same, verify_coverage


POLICY = "stacked-adjudication-proposal-v1"
STATUSES = ("sast_raw", "secrets_raw", "compose", "iac", "history_coverage", "scan_gate", "tracked_unchanged")
INPUTS = ("context.json", "scan-targets.json", "sast.json", "secrets.json", "compose.json", "iac.json", COVERAGE,
          *(f"results/{name}" for name in STATUSES))
TRUST = "policy/adjudication-trust.json"

def policy_digest(ci):
    # Bind the evaluator, its local dependencies and workflow/scanner inputs, not the later trust registry.
    paths = git(ci, "ls-tree", "-r", "--name-only", "-z", "HEAD", "--", "scripts", "policy", ".github/workflows")
    return record_hash({name: digest(regular(ci / name).read_bytes()) for name in paths.decode().split("\0")
                        if name and name != TRUST})


def trust_registry(ci):
    record = read_record(ci / TRUST)
    fields(record, "policy_authorizations maintainer_decisions")
    for pins in record.values():
        require(isinstance(pins, list) and len(set(pins)) == len(pins), "invalid trust registry")
        for pin in pins:
            sha(pin, 64)
    return record


def record_hash(record):
    return digest(json.dumps(record, sort_keys=True, separators=(",", ":"), allow_nan=False).encode())


def read_record(path):
    return read_json(regular(path), reject_duplicates=True)


def fields(record, keys):
    require(isinstance(record, dict) and record.keys() == set(keys.split()), "missing or unexpected record fields")


def text(value):
    require(isinstance(value, str) and value.strip() and value.isprintable(), "missing or invalid review text")
    return value


def target_inventory(source):
    paths = git(source, "ls-tree", "-r", "--name-only", "-z", "HEAD").decode().split("\0")
    return {
        "sast": sorted(p for p in paths if p.endswith(".rs")),
        "compose": sorted(p for p in paths if p.endswith((".yaml", ".yml")) and Path(p).name.startswith("compose")),
    }


def sast_findings(report, targets):
    out = []
    for row in report["results"]:
        fields(row, "check_id path start end")
        require(isinstance(row["check_id"], str) and re.fullmatch(r"[A-Za-z0-9_.-]+", row["check_id"]) and
                row["path"] in targets, "invalid SAST rule or finding outside scanned targets")
        positions = []
        for key in ("start", "end"):
            position = row[key]
            fields(position, "line col offset")
            require(all(type(i) is int for i in position.values()) and position["line"] > 0 and
                    position["col"] > 0 and position["offset"] >= 0, "invalid SAST finding position")
            positions.append((position["line"], position["col"], position["offset"]))
        require(positions[0][:2] <= positions[1][:2] and positions[0][2] <= positions[1][2],
                "inverted SAST finding position")
        out.append({"scanner": "semgrep-sast", "location": row})
    return out


def check_iac(report):
    fields(report, "SchemaVersion Results")
    rows = report["Results"]
    require(same(report["SchemaVersion"], 2) and isinstance(rows, list) and rows, "missing IaC scan results")
    containerfile = False
    for row in rows:
        summary = row["MisconfSummary"]
        require(same(row["reported_findings"], 0) and same(summary["Failures"], 0), "failing IaC scan results")
        if row["Target"] == "Containerfile" and row["Type"] == "dockerfile":
            containerfile |= type(summary["Successes"]) is int and summary["Successes"] > 0
    require(containerfile, "missing Containerfile scan coverage")


def observe(evidence, context, targets, inventory):
    """Validate an exported security-evidence directory, not a qualification verdict."""
    require(evidence.is_dir() and not evidence.is_symlink() and not (evidence / "results").is_symlink(),
            "missing or unsafe security evidence directory")
    hashes = {path: digest(regular(evidence / path).read_bytes()) for path in INPUTS}
    require(same(read_record(evidence / "context.json"), context), "wrong source, companion or attempt in security evidence")
    codes = {name: read_result(evidence / "results" / name) for name in STATUSES}
    require(all(codes[name] == 0 for name in ("compose", "iac", "history_coverage", "tracked_unchanged")),
            "failed mandatory scanner, coverage or source gate")
    coverage = verify_coverage(evidence, context, inventory)
    require(same(read_record(evidence / "scan-targets.json"), targets), "wrong source target inventory")
    reports = {name: read_record(evidence / f"{name}.json") for name in ("sast", "compose")}
    for name, report in reports.items():
        fields(report, "errors paths results")
        fields(report["paths"], "scanned")
        scanned = report["paths"]["scanned"]
        require(isinstance(scanned, list) and all(isinstance(p, str) for p in scanned) and
                targets[name] and sorted(scanned) == targets[name], f"{name}: incomplete or inconsistent target coverage")
        require(report["errors"] == [] and isinstance(report["results"], list), f"{name}: scanner error or invalid report")
    require(not reports["compose"]["results"], "unresolved Compose finding")
    require(codes["sast_raw"] == int(bool(reports["sast"]["results"])), "SAST scanner failure or inconsistent exit")
    check_iac(read_record(evidence / "iac.json"))

    rows = sast_findings(reports["sast"], targets["sast"])
    rows += [{"scanner": "gitleaks", "location": item} for item in findings(evidence / "secrets.json")["findings"]]
    by_id = {record_hash(row): row for row in rows}
    require(len(rows) == len(by_id), "duplicate scanner findings")
    require(codes["scan_gate"] == int(bool(rows)), "inconsistent legacy scan gate exit")
    require(all(digest(regular(evidence / path).read_bytes()) == value for path, value in hashes.items()),
            "security evidence changed during inspection")
    return {"policy": POLICY, "context": context, "raw_exits": {name: codes[name] for name in
            ("sast_raw", "secrets_raw", "compose", "iac")}, "gate_exits": {name: codes[name] for name in
            ("history_coverage", "scan_gate", "tracked_unchanged")}, "evidence_sha256": hashes,
            "findings": by_id, "scanner_coverage": {"history": coverage, "targets": targets}}


def attestation(record, *, extra=""):
    fields(record, "actor reference rationale " + extra)
    for key in ("actor", "reference", "rationale"):
        text(record[key])
    # These are stable, externally authenticated principal IDs, not display names.
    require(re.fullmatch(r"[a-z0-9][a-z0-9_.:-]*", record["actor"]), "invalid review principal ID")


def independent(review, approval):
    require(review["actor"] != approval["actor"] and review["reference"] != approval["reference"],
            "independent review and maintainer approval are required")


def finding_records(rows, expected, outcome):
    require(isinstance(rows, dict) and rows.keys() == expected.keys(), "unknown, unreviewed or missing finding")
    for row in rows.values():
        fields(row, "outcome rationale")
        require(row["outcome"] == outcome, "unresolved finding")
        text(row["rationale"])


def evaluate(observation, records, executable_sha256, trust):
    """Check separate records against freshly validated observations and fixed trust anchors."""
    ctl = observation["context"]["campaign"]
    subject = {"policy": POLICY, "executable_sha256": executable_sha256,
               "scanner_companion": {key: ctl["campaign"][key] for key in ("companion_repository", "ci_commit", "ci_tree")}}
    authorization = read_record(records / "policy-authorization.json")
    fields(authorization, "subject technical_review maintainer_approval")
    require(same(authorization["subject"], subject), "wrong executable policy identity")
    policy_review, policy_approval = (authorization[key] for key in ("technical_review", "maintainer_approval"))
    attestation(policy_review, extra="outcome")
    attestation(policy_approval, extra="outcome")
    independent(policy_review, policy_approval)
    require(policy_review["outcome"] == "recommend-approval" and policy_approval["outcome"] == "approve-exact-policy",
            "executable policy not approved")
    observation_hash = record_hash(observation)
    inspection = read_record(records / "inspection.json")
    fields(inspection, "observation_sha256 binary_patch_records archive_candidates outcome scope limitations receipt_sha256")
    require(inspection["observation_sha256"] == observation_hash, "inspection belongs to different observations")
    require(same(inspection["binary_patch_records"], observation["scanner_coverage"]["history"]["binary_patch_records"]) and
            same(inspection["archive_candidates"], 0) and inspection["outcome"] == "complete-no-new-indicators",
            "incomplete or unsupported supplemental inspection coverage")
    text(inspection["scope"])
    text(inspection["limitations"])
    receipt_file = regular(records / "inspection-receipt.json")
    require(sha(inspection["receipt_sha256"], 64) == digest(receipt_file.read_bytes()),
            "supplemental inspection receipt differs")
    receipt = read_record(receipt_file)
    fields(receipt, "observation_sha256 binary_patch_records archive_candidates procedure results")
    require(all(same(receipt[key], inspection[key]) for key in
                ("observation_sha256", "binary_patch_records", "archive_candidates")), "supplemental receipt scope differs")
    text(receipt["procedure"])
    text(receipt["results"])

    review = read_record(records / "technical-review.json")
    attestation(review, extra="observation_sha256 inspection_sha256 findings inspection_outcome")
    require(review["observation_sha256"] == observation_hash and review["inspection_sha256"] == record_hash(inspection) and
            review["inspection_outcome"] == "scope-verified", "missing or inconsistent independent inspection review")
    finding_records(review["findings"], observation["findings"], "verified-benign")

    decision = read_record(records / "maintainer-decision.json")
    attestation(decision, extra="technical_review_sha256 policy_authorization_sha256 findings inspection_outcome")
    independent(review, decision)
    require(decision["technical_review_sha256"] == record_hash(review) and
            decision["policy_authorization_sha256"] == record_hash(authorization) and
            decision["inspection_outcome"] == "accept-reviewed-scope", "missing or inconsistent maintainer decision")
    finding_records(decision["findings"], observation["findings"], "accept-verified-benign")
    require(record_hash(authorization) in trust["policy_authorizations"], "executable policy approval is not trusted")
    require(record_hash(decision) in trust["maintainer_decisions"], "finding decision is not trusted")
    return {"status": "RECORDS_VALIDATED", "observation_sha256": observation_hash,
            "policy_authorization_sha256": record_hash(authorization), "inspection_sha256": record_hash(inspection),
            "technical_review_sha256": record_hash(review), "maintainer_decision_sha256": record_hash(decision)}


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("evidence", type=Path, help="sanitized security-evidence directory or collected native archive")
    cli.add_argument("source", type=Path, help="clean detached checkout of the pinned source")
    cli.add_argument("--companion", required=True, help="exact locally available Git commit that ran the scanners")
    cli.add_argument("--arch", choices=ARCHES, help="architecture for single-directory intake or record validation")
    cli.add_argument("--run", type=int, required=True)
    cli.add_argument("--attempt", type=int, required=True)
    cli.add_argument("--records", type=Path, help="validate the separate review and approval records, not just observations")
    cli.add_argument("--manifest-sha256", help="independently authenticated native archive manifest SHA-256; check both architectures")
    args = cli.parse_args()
    if (args.manifest_sha256 is None or args.records is not None) and args.arch is None:
        cli.error("--arch is required for single-directory intake or record validation")
    if args.manifest_sha256 is not None and args.records is None and args.arch is not None:
        cli.error("native archive observation always checks both architectures; omit --arch")
    try:
        ci = Path(__file__).resolve().parents[1]
        require(not git(ci, "status", "--porcelain=v1", "--untracked-files=normal"), "use a clean reviewed companion checkout")
        commit = sha(args.companion)
        actual, tree = git(ci, "rev-parse", f"{commit}^{{commit}}", f"{commit}^{{tree}}").decode().split()
        require(actual == commit, "wrong scanner companion Git object")
        ctl = hosted_controller({"companion_repository": COMPANION, "ci_commit": commit, "ci_tree": tree,
                                 "run_id": args.run, "attempt": args.attempt})
        profile = qualification_profile(ctl)
        require(profile.id == STACKED, "proposal only supports the stacked hosted profile")
        check_qualification_checkout(args.source, ctl)
        inventory = expected_inventory(args.source, ctl["source"])
        require(same(inventory, pinned_inventory(profile)), "local history differs from reviewed inventory")
        targets = target_inventory(args.source)

        def read_observation(path, arch):
            return observe(path, {"campaign": ctl, **architecture_context(arch)}, targets, inventory)

        executable = policy_digest(ci)
        if args.manifest_sha256 is None:
            observations = {args.arch: read_observation(args.evidence, args.arch)}
            provenance = {}
        else:
            with verified_attempt(args.evidence, ctl, args.manifest_sha256) as (folders, provenance):
                observations = {arch: read_observation(folders[arch], arch) for arch in ARCHES}

        if args.records is not None:
            result = evaluate(observations[args.arch], args.records, executable, trust_registry(ci))
        elif args.manifest_sha256 is None:
            observation = observations[args.arch]
            result = {"status": "OBSERVED_ONLY", "observation": observation, "observation_sha256": record_hash(observation)}
        else:
            result = {"status": "OBSERVED_ONLY", "architectures": {
                arch: {"observation": observation, "observation_sha256": record_hash(observation)}
                for arch, observation in observations.items()}}
        if provenance:
            result["native_archive"] = provenance
        result["executable_sha256"] = executable
    except (ValueError, OSError, LookupError, TypeError, AttributeError, EOFError, RuntimeError, zipfile.BadZipFile,
            zlib.error, subprocess.SubprocessError) as exc:
        reason = str(exc) if type(exc) is ValueError else "missing, unreadable or malformed evidence or record"
        result = {"status": "BLOCKED", "reason": reason}
    print(json.dumps(result | {"qualification": "NOT_EVALUATED", "effective_policy": False}, indent=2, sort_keys=True))
    return int(result["status"] == "BLOCKED")


if __name__ == "__main__":
    sys.exit(main())