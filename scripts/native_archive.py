"""Validate preserved nonpublishing native artifacts without qualifying an attempt."""

from contextlib import ExitStack, contextmanager
import hashlib
from pathlib import Path
import tempfile

import hosted
from profiles import ARCHES
from provenance import hosted_controller, sha
from source_history import same
from verify_archive import (MAX_EXPANDED, MAX_ZIP, MIB, REPO, REPO_ID, extract_zip, inventory, matches, read_json,
                            regular, require)


WORKFLOW_ID = 460992619
WORKFLOW = ".github/workflows/qualify-native.yml"
JOBS = {arch: f"Non-publishing native {arch}" for arch in ARCHES} | {
    "verdict": "Require complete same-attempt AMD64 and ARM64 evidence",
}
UPLOAD = {arch: "Preserve allowlisted attempt evidence (no image layers)" for arch in ARCHES} | {
    "verdict": "Preserve terminal verdict or rejection",
}


def controller(request, repository):
    ctl = hosted_controller({"companion_repository": repository, "ci_commit": request.companion,
                             "ci_tree": request.companion_tree, "run_id": request.run, "attempt": request.attempt})
    require((request.source, request.tree) == (ctl["source"]["commit"], ctl["source"]["tree"]),
            "request does not identify the pinned native source")
    return ctl


def attempt(root, ctl):
    campaign = ctl["campaign"]
    meta = read_json(root / "attempt.json")
    matches(meta, {"id": campaign["run_id"], "run_attempt": campaign["attempt"], "head_sha": campaign["ci_commit"],
                   "head_branch": "main", "workflow_id": WORKFLOW_ID, "path": WORKFLOW,
                   "event": "workflow_dispatch", "status": "completed"}, "wrong native attempt identity")
    for key in ("repository", "head_repository"):
        matches(meta[key], {"id": REPO_ID, "full_name": REPO}, f"wrong native attempt {key}")
    conclusion = meta["conclusion"]
    require(conclusion in ("success", "failure", "cancelled", "timed_out", "startup_failure", "action_required",
                           "stale", "skipped", "neutral"), "invalid native run conclusion")
    return conclusion


def check_job(row, name, ctl):
    campaign = ctl["campaign"]
    matches(row, {"name": name, "run_id": campaign["run_id"], "run_attempt": campaign["attempt"],
                  "head_sha": campaign["ci_commit"], "status": "completed"}, f"wrong native job identity: {name}")


def check_artifact(row, name, ctl):
    campaign = ctl["campaign"]
    matches(row, {"name": name}, "wrong native artifact name")
    matches(row["workflow_run"], {"id": campaign["run_id"], "head_sha": campaign["ci_commit"],
                                  "repository_id": REPO_ID, "head_repository_id": REPO_ID},
            f"wrong native artifact run or companion SHA: {name}")


@contextmanager
def unpack(path, name, remaining, *, zip_sha256):
    with tempfile.TemporaryDirectory(prefix="sleet-native-intake-") as scratch:
        dest = Path(scratch) / name
        # Extract the checked snapshot, not a second read of the ZIP.
        with regular(path, MAX_ZIP).open("rb") as stream, tempfile.TemporaryFile(dir=scratch) as snapshot:
            digest, size = hashlib.sha256(), 0
            while chunk := stream.read(MIB):
                size += len(chunk)
                require(size <= MAX_ZIP, f"oversized native ZIP: {name}")
                digest.update(chunk)
                snapshot.write(chunk)
            require(digest.hexdigest() == zip_sha256, f"native ZIP SHA-256 mismatch: {name}")
            snapshot.seek(0)
            remaining = extract_zip(snapshot, dest, remaining)
        yield dest, remaining


def inspect(folder, role, ctl, conclusion, job_conclusion):
    if role == "verdict":
        success = conclusion == "success"
        require(success == (job_conclusion == "success"), "inconsistent native terminal job conclusion")
        name = "verdict.json" if success else "rejection.json"
        require({p.name for p in folder.iterdir()} == {name}, "missing or inconsistent native terminal record")
        record = read_json(folder / name)
        require(same(record["controller"], ctl) and record["publication"] is False and
                record["disposition"] == ("READY_FOR_INDEPENDENT_REVIEW" if success else "QUALIFICATION_FAILED"),
                "wrong native terminal disposition or controller")
        return record["disposition"]

    envelope = hosted.archive_envelope(folder, ctl, role)
    stages = envelope["stages"]
    require(stages.keys() == hosted.STAGES and all(type(code) is int and 0 <= code <= 255 for code in stages.values()),
            "invalid native stage exits")
    require(not (job_conclusion == "success" or conclusion == "success") or
            (job_conclusion == "success" and not any(stages.values())), "failed stages in a successful native job or run")
    for section in ("evidence", "security-evidence"):
        member = f"{section}/context.json"
        if member in envelope["files"]:
            require(same(read_json(folder / member), {"campaign": ctl, **hosted.architecture_context(role)}),
                    f"wrong {section} context for {role}")
    if "security-evidence/context.json" in envelope["files"]:
        require(stages["prepare"] == 0 and same(envelope["host"], hosted.architecture_context(role) | {
            "cpu_architecture": role, "podman_architecture": role, "rootless": True, "network_backend": "netavark",
        }), f"wrong native host or preparation record for {role}")
    for gate in sorted(hosted.SECURITY_GATES):
        member = f"security-evidence/results/{gate}"
        if member in envelope["files"]:
            require(hosted.read_result(folder / member) == 0 or stages["security"] != 0,
                    f"failed {gate} in a successful security stage")
    return stages


@contextmanager
def verified_attempt(root, ctl, manifest_sha256):
    """Check an archived pair against an independently authenticated manifest pin."""
    from archive_campaign import Request, validate

    pin = sha(manifest_sha256, 64)
    require(validate(root)["manifest_sha256"] == pin, "native archive does not match the trusted manifest digest")
    summary = read_json(root / "summary.json")
    require(summary["kind"] == "native_archive" and same(summary["controller"], ctl) and
            same(controller(Request(**summary["request"]), f"https://github.com/{REPO}"), ctl),
            "wrong native archive controller")
    conclusion = attempt(root, ctl)
    require(summary["hosted_conclusion"] == conclusion, "inconsistent archived hosted conclusion")
    rows = inventory(root, "artifacts.json", "artifacts")
    jobs = inventory(root, "jobs.json", "jobs")
    names = {role: hosted.artifact_name(ctl, role) for role in JOBS}
    require(rows.keys() == set(names.values()) and jobs.keys() == set(JOBS.values()) and summary["missing_roles"] == [],
            "both same-attempt architectures and the native terminal record are required")
    require({p.name for p in (root / "archives").iterdir()} == {f"{name}.zip" for name in names.values()},
            "wrong native archive ZIP set")
    folders, records, digests = {}, {}, set()
    remaining = MAX_EXPANDED
    with ExitStack() as stack:
        for role, name in names.items():
            row, job = rows[name], jobs[JOBS[role]]
            check_job(job, JOBS[role], ctl)
            check_artifact(row, name, ctl)
            require([s["conclusion"] for s in job["steps"] if s["name"] == UPLOAD[role]] == ["success"],
                    "missing or unsuccessful native upload step")
            expected = sha(row["digest"].removeprefix("sha256:"), 64)
            require(row["digest"] == f"sha256:{expected}" and expected not in digests, "invalid or duplicate native ZIP digest")
            digests.add(expected)
            folder, remaining = stack.enter_context(unpack(root / "archives" / f"{name}.zip", name, remaining, zip_sha256=expected))
            record = inspect(folder, role, ctl, conclusion, job["conclusion"])
            records[role] = {"name": name, "id": row["id"], "sha256": expected, "job_id": job["id"],
                             "job_conclusion": job["conclusion"], "record": record}
            if role in ARCHES:
                folders[role] = folder / "security-evidence"
        require(same(summary["artifacts"], records), "inconsistent native artifact summary")
        require(validate(root)["manifest_sha256"] == pin, "native archive changed during intake")
        yield folders, {"manifest_sha256": pin, "hosted_conclusion": conclusion, "artifacts": records}