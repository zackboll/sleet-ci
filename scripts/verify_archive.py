"""Replay a successful Sleet full qualification attempt from local evidence only."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import zipfile
import zlib


REPO = "zackboll/sleet-ci"
REPO_ID = 1500079590
WORKFLOW_ID = 457390909
WORKFLOW = ".github/workflows/qualify.yml"
ARTIFACTS = ("package-preflight", "controller", "native-amd64", "native-arm64", "security",
             "shared", "pulled-amd64", "pulled-arm64", "verdict")
JOB_GROUPS = {
    "PACKAGE_RESULT": ("Verify private GHCR packages for full qualification",),
    "RESOLVE_RESULT": ("resolve",),
    "NATIVE_RESULT": ("Native amd64", "Native arm64"),
    "SECURITY_RESULT": ("SAST, IaC and secrets",),
    "PUBLISH_RESULT": ("Publish isolated qualification manifests",),
    "PULL_RESULT": ("Pull and certify amd64", "Pull and certify arm64"),
}
TERMINAL_JOB = "Verify and assemble qualification evidence"
SKIPPED_JOBS = {"Lightweight GHCR setup or write verification",
                "Verify private GHCR packages with read-only Actions access"}
OUTPUTS = ("verdict.json", "verification.log")
MIB = 1024 ** 2
MAX_ZIP = 128 * MIB
MAX_EXPANDED = 1024 * MIB
MAX_MEMBERS = 10_000
RESERVED = {"CON", "PRN", "AUX", "NUL", *(f"{prefix}{n}" for prefix in ("COM", "LPT") for n in range(1, 10))}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, f"duplicate JSON key: {key!r}")
        result[key] = value
    return result


def regular(path, limit):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode), f"not a regular file: {path.name}")
    require(info.st_size <= limit, f"file exceeds size limit: {path.name}")
    return path


def read_json(path):
    result = json.loads(regular(path, 16 * MIB).read_bytes(), object_pairs_hook=unique_object)
    require(isinstance(result, dict), f"expected a JSON object: {path.name}")
    return result


def matches(row, expected, reason):
    require(all(type(row.get(k)) is type(v) and row[k] == v for k, v in expected.items()), reason)


def inventory(root, filename, field):
    data = read_json(root / filename)
    rows = data[field]
    require(isinstance(rows, list), f"invalid {field} list")
    matches(data, {"total_count": len(rows)}, f"incomplete {field} inventory")
    by_name, ids = {}, set()
    for row in rows:
        name, row_id = row["name"], row["id"]
        require(isinstance(name, str) and name not in by_name, f"duplicate or invalid {field} name: {name!r}")
        require(type(row_id) is int and row_id > 0 and row_id not in ids, f"duplicate or invalid {field} ID: {row_id!r}")
        by_name[name] = row
        ids.add(row_id)
    return by_name


def check_attempt(root, args):
    attempt = read_json(root / "attempt.json")
    matches(attempt, {"id": args.run, "run_attempt": args.attempt, "head_sha": args.companion,
                      "workflow_id": WORKFLOW_ID, "path": WORKFLOW, "event": "workflow_dispatch",
                      "status": "completed", "conclusion": "success"},
            "attempt metadata does not match a successful full campaign at the expected run, attempt and companion SHA")
    for key in ("repository", "head_repository"):
        matches(attempt[key], {"id": REPO_ID, "full_name": REPO}, f"wrong attempt {key}")

    jobs = inventory(root, "jobs.json", "jobs")
    require(jobs.keys() == {TERMINAL_JOB, *SKIPPED_JOBS, *(n for group in JOB_GROUPS.values() for n in group)},
            "missing or unexpected jobs in full attempt")
    for name, row in jobs.items():
        matches(row, {"run_id": args.run, "run_attempt": args.attempt, "head_sha": args.companion,
                      "status": "completed"}, f"wrong job identity: {name}")
        if name in SKIPPED_JOBS:
            matches(row, {"conclusion": "skipped"}, f"standalone job not skipped: {name}")
        else:
            matches(row, {"conclusion": "success"}, f"unsuccessful full qualification job: {name}")
    steps = jobs[TERMINAL_JOB]["steps"]
    for prefix in ("Run actions/download-artifact@", "Check all evidence and assemble ", "Run actions/upload-artifact@"):
        require([row["conclusion"] for row in steps if row["name"].startswith(prefix)] == ["success"],
                f"missing, duplicate or unsuccessful terminal step: {prefix}")
    return {key: jobs[names[0]]["conclusion"] for key, names in JOB_GROUPS.items()}


def check_set(actual, expected, label):
    require(actual == expected, f"{label}: missing={sorted(expected - actual)}, unexpected={sorted(actual - expected)}")


def extract_zip(stream, dest, remaining):
    """Extract regular files and directories only; never apply ZIP permissions."""
    with zipfile.ZipFile(stream) as archive:
        entries = archive.infolist()
        expanded = sum(entry.file_size for entry in entries)
        require(0 < len(entries) <= MAX_MEMBERS and expanded <= remaining, f"ZIP limits exceeded: {dest.name}")
        seen, paths = set(), {}
        for entry in entries:
            name = entry.orig_filename
            directory = entry.is_dir()
            parts = (name[:-1] if directory else name).split("/")
            allowed_mode = stat.S_IFDIR if directory else stat.S_IFREG
            require(len(name) <= 1024 and len(parts) <= 32
                    and all(re.fullmatch(r"[a-zA-Z0-9_.-]{1,255}", part) and not part.endswith(".")
                            and part.partition(".")[0].upper() not in RESERVED for part in parts)
                    and name == entry.filename and stat.S_IFMT(entry.external_attr >> 16) in (0, allowed_mode)
                    and not entry.flag_bits & 1 and entry.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
                    and (not directory or entry.file_size == 0), f"unsafe ZIP member in {dest.name}: {name!r}")
            path = tuple(parts)
            require(path not in seen, f"duplicate ZIP member in {dest.name}: {name!r}")
            seen.add(path)
            for i in range(1, len(path) + 1):
                prefix = path[:i]
                folded = tuple(part.lower() for part in prefix)
                value = (prefix, i < len(path) or directory)
                require(paths.setdefault(folded, value) == value, f"conflicting ZIP member in {dest.name}: {name!r}")
        dest.mkdir(parents=True)
        for entry in entries:
            target = dest / entry.filename
            if entry.is_dir():
                target.mkdir(parents=True, exist_ok=True)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                with archive.open(entry) as src, target.open("xb") as dst:
                    shutil.copyfileobj(src, dst)
    return remaining - expanded


def extract_artifacts(root, work, args, verified):
    artifacts = inventory(root, "artifacts.json", "artifacts")
    names = {f"{kind}-{args.attempt}" for kind in ARTIFACTS}
    check_set(artifacts.keys(), names, "artifact metadata set")
    archives = root / "archives"
    require(stat.S_ISDIR(archives.lstat().st_mode), "archives must be a local directory, not a symlink")
    check_set({p.name for p in archives.iterdir()}, {f"{name}.zip" for name in names}, "local ZIP set")
    remaining = MAX_EXPANDED
    for name in sorted(names):
        row = artifacts[name]
        matches(row["workflow_run"], {"id": args.run, "head_sha": args.companion, "repository_id": REPO_ID,
                                      "head_repository_id": REPO_ID}, f"wrong artifact run or companion SHA: {name}")
        expected = row["digest"]
        require(isinstance(expected, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", expected),
                f"missing or invalid recorded SHA-256: {name}")
        require(expected not in verified.values(), f"duplicate artifact digest: {name}")
        # GitHub's reported storage size can differ from the downloaded ZIP size.
        with regular(archives / f"{name}.zip", MAX_ZIP).open("rb") as src, tempfile.TemporaryFile(dir=work) as snapshot:
            checksum, size = hashlib.sha256(), 0
            while chunk := src.read(MIB):
                size += len(chunk)
                require(size <= MAX_ZIP, f"ZIP exceeds size limit: {name}")
                checksum.update(chunk)
                snapshot.write(chunk)
            require("sha256:" + checksum.hexdigest() == expected, f"archive SHA-256 mismatch: {name}")
            snapshot.seek(0)
            dest = work / ("original" if name == f"verdict-{args.attempt}" else f"aggregate/{name}")
            remaining = extract_zip(snapshot, dest, remaining)
        verified[name] = expected


def check_evidence_identity(work, args):
    controller = read_json(work / f"aggregate/controller-{args.attempt}/controller.json")
    matches(controller, {"run_id": args.run, "attempt": args.attempt, "ci_commit": args.companion,
                         "companion_repository": f"https://github.com/{REPO}"}, "controller campaign identity mismatch")
    matches(controller["source"], {"commit": args.source, "tree": args.tree}, "controller source identity mismatch")
    original = work / "original"
    check_set({p.name for p in original.iterdir()}, set(OUTPUTS), "archived verdict outputs")
    archived = read_json(original / "verdict.json")
    require(archived["campaign"] == controller, "archived verdict campaign differs from controller")
    return controller["source"]


def replay(work, args, jobs, summary):
    # Never execute anything from the evidence ZIPs or from the current worktree.
    # No credentials, Actions environment, Git replacement objects or lazy fetch.
    home = work / "home"
    home.mkdir()
    env = {"PATH": os.defpath, "HOME": str(home), "TMPDIR": str(work), "LC_ALL": "C",
           "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_NO_REPLACE_OBJECTS": "1",
           "GIT_NO_LAZY_FETCH": "1", "GIT_ALLOW_PROTOCOL": ":", "GIT_TERMINAL_PROMPT": "0"}

    def git(*argv):
        result = subprocess.run(["git", "--no-replace-objects", "-C", str(args.companion_repo.resolve()), *argv],
                                cwd=work, env=env, capture_output=True, timeout=60)
        require(result.returncode == 0,
                f"cannot read frozen companion revision from local Git: {result.stderr.decode(errors='replace').strip()}")
        return result.stdout

    require(git("rev-parse", "--verify", f"{args.companion}^{{commit}}").decode().strip() == args.companion,
            "local companion object does not match the expected commit")
    summary["companion_tree"] = git("rev-parse", f"{args.companion}^{{tree}}").decode().strip()
    scripts = work / "scripts"
    scripts.mkdir()
    for row in git("ls-tree", "-z", f"{args.companion}:scripts").split(b"\0")[:-1]:
        raw, name = row.decode().split("\t", 1)
        mode, kind, oid = raw.split()
        require(mode in ("100644", "100755") and kind == "blob" and re.fullmatch(r"[a-zA-Z0-9_]+\.(sh|py)", name),
                f"unsupported frozen scripts entry: {name!r}")
        (scripts / name).write_bytes(git("cat-file", "blob", oid))
    require((scripts / "verify_campaign.sh").is_file() and (scripts / "verdict.py").is_file(),
            "frozen verifier files are missing")
    # Use the same Python as the caller, including when installed outside os.defpath.
    tools = work / "bin"
    tools.mkdir()
    (tools / "python3").symlink_to(Path(sys.executable).absolute())
    result = subprocess.run(["bash", "scripts/verify_campaign.sh"], cwd=work, stdout=subprocess.DEVNULL,
                            stderr=subprocess.STDOUT, timeout=900,
                            env=env | jobs | {"PATH": f"{tools}{os.pathsep}{env['PATH']}",
                                              "PYTHONUTF8": "1", "PYTHONHASHSEED": "0",
                                              "GITHUB_REPOSITORY": REPO, "GITHUB_SHA": args.companion,
                                              "GITHUB_RUN_ID": str(args.run), "GITHUB_RUN_ATTEMPT": str(args.attempt),
                                              "ATTEMPT": str(args.attempt), "DOWNLOAD_RESULT": "success",
                                              "PACKAGE_PREFLIGHT_RUN": str(args.preflight_run)})
    summary["verifier_exit"] = result.returncode
    require(result.returncode == 0, f"frozen verifier exited {result.returncode}")
    for name in OUTPUTS:
        original = regular(work / "original" / name, 16 * MIB).read_bytes()
        recovered = regular(work / "verdict" / name, 16 * MIB).read_bytes()
        summary["outputs"][name] = {"byte_identical": original == recovered,
                                    "archived_sha256": hashlib.sha256(original).hexdigest(),
                                    "replayed_sha256": hashlib.sha256(recovered).hexdigest()}
    require(all(row["byte_identical"] for row in summary["outputs"].values()), "replayed verdict or verification log differs")
    summary["archived_disposition"] = read_json(work / "original/verdict.json")["disposition"]


def positive(value):
    if not re.fullmatch(r"[1-9][0-9]*", value):
        raise argparse.ArgumentTypeError("expected a positive decimal integer")
    return int(value)


def commit_id(value):
    if not re.fullmatch(r"[0-9a-f]{40}", value):
        raise argparse.ArgumentTypeError("expected a full lowercase Git SHA-1")
    return value


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence", type=Path, help="directory containing attempt.json, jobs.json, artifacts.json and archives/")
    parser.add_argument("--companion-repo", type=Path, default=Path(__file__).resolve().parents[1],
                        help="trusted local Git repository containing the frozen companion object (default: this checkout)")
    parser.add_argument("--scratch-dir", type=Path, default=Path("/tmp"),
                        help="existing directory outside the evidence for temporary extraction (default: /tmp)")
    parser.add_argument("--run", required=True, type=positive, help="expected full qualification run ID")
    parser.add_argument("--attempt", required=True, type=positive, help="expected full qualification attempt")
    parser.add_argument("--companion", required=True, type=commit_id, help="expected frozen companion commit")
    parser.add_argument("--source", required=True, type=commit_id, help="expected frozen Sleet commit")
    parser.add_argument("--tree", required=True, type=commit_id, help="expected frozen Sleet tree")
    parser.add_argument("--preflight-run", required=True, type=positive, help="expected standalone package preflight run ID")
    args = parser.parse_args(argv)
    summary = {"schema_version": 1, "kind": "offline_archive_replay", "status": "failed", "stage": "metadata",
               "run_id": args.run, "attempt": args.attempt, "companion_commit": args.companion,
               "source_commit": args.source, "source_tree": args.tree, "standalone_run_id": args.preflight_run,
               "verified_archives": {}, "outputs": {}}
    try:
        root = args.evidence.resolve(strict=True)
        jobs = check_attempt(root, args)
        summary["stage"] = "archives"
        scratch = args.scratch_dir.resolve(strict=True)
        require(not scratch.is_relative_to(root), "temporary directory must be outside the archived evidence")
        with tempfile.TemporaryDirectory(prefix="sleet-archive-", dir=scratch) as directory:
            work = Path(directory)
            extract_artifacts(root, work, args, summary["verified_archives"])
            summary["stage"] = "identity"
            summary["source_lock_sha256"] = check_evidence_identity(work, args)["lock_sha256"]
            summary["stage"] = "replay"
            replay(work, args, jobs, summary)
        summary.update(status="verified", stage="complete")
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RuntimeError, EOFError,
            zipfile.BadZipFile, zlib.error, subprocess.SubprocessError) as error:
        summary["error"] = str(error)
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if summary["status"] == "verified" else 1


if __name__ == "__main__":
    sys.exit(main())