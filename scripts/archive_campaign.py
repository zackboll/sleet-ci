"""Collect and validate read-only GitHub evidence for an explicit Sleet qualification attempt."""

import argparse
import ctypes
from dataclasses import asdict, dataclass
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

from verify_archive import (ARTIFACTS, JOB_GROUPS, MAX_ZIP, MIB, REPO, REPO_ID, SKIPPED_JOBS, TERMINAL_JOB,
                            WORKFLOW, WORKFLOW_ID, check_attempt, commit_id, matches, positive, read_json,
                            regular, require, unique_object)


API = f"repos/{REPO}/actions"
STANDALONE = ("package-preflight", "package-setup")
ARTIFACT_JOBS = dict(zip(ARTIFACTS, (JOB_GROUPS["PACKAGE_RESULT"][0], "resolve", *JOB_GROUPS["NATIVE_RESULT"],
                                   JOB_GROUPS["SECURITY_RESULT"][0], JOB_GROUPS["PUBLISH_RESULT"][0],
                                   *JOB_GROUPS["PULL_RESULT"], TERMINAL_JOB), strict=True))
STANDALONE_JOBS = {"package-preflight": "Verify private GHCR packages with read-only Actions access",
                   "package-setup": "Lightweight GHCR setup or write verification"}
MANIFEST = "SHA256SUMS"
STAGING_NAME = re.compile(r"\..+\.incomplete-[a-z0-9_]+")
NAMED_UPLOADS = {"Preserve native results, including failed checks"}
ERRORS = (OSError, ValueError, KeyError, TypeError, AttributeError, EOFError, RuntimeError,
          zipfile.BadZipFile, zlib.error, subprocess.SubprocessError)


@dataclass(frozen=True)
class Request:
    run: int
    attempt: int
    companion: str
    source: str
    preflight_run: int | None = None
    tree: str | None = None
    companion_tree: str | None = None  # selects nonpublishing native collection

    def __post_init__(self):
        require(type(self.run) is int and self.run > 0 and type(self.attempt) is int and self.attempt > 0,
                "expected positive run and attempt numbers")
        require(all(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{40}", value)
                    for value in (self.companion, self.source) + (() if self.tree is None else (self.tree,))),
                "expected full lowercase Git SHA-1 identities")
        require(self.preflight_run is None or type(self.preflight_run) is int and 0 < self.preflight_run < self.run,
                "expected a standalone run ID earlier than the full run")
        if self.companion_tree is not None:
            require(self.tree is not None and self.preflight_run is None and isinstance(self.companion_tree, str) and
                    re.fullmatch(r"[0-9a-f]{40}", self.companion_tree), "native collection requires both trees and no preflight")

    def record(self):
        return {key: value for key, value in asdict(self).items() if key != "companion_tree" or value is not None}


class ApiError(ValueError):
    def __init__(self, endpoint, status=None):
        self.status = status
        super().__init__(f"GET {endpoint}: " + (f"HTTP {status}" if status else "GitHub CLI failed"))


def github_get(endpoint, output, *, pages=False):
    """Write the response as received; never persist CLI diagnostics or redirect headers."""
    args = ["gh", "api", "--hostname", "github.com", "--method", "GET", endpoint]
    if pages:
        args += ["--paginate", "--slurp"]
    with output.open("xb") as stream:
        result = subprocess.run(args, stdout=stream, stderr=subprocess.PIPE, timeout=300,
                                env=os.environ | {"GH_PROMPT_DISABLED": "1", "GH_DEBUG": "", "NO_COLOR": "1"})
    if result.returncode:
        match = re.search(rb"\bHTTP ([1-5][0-9]{2})\b", result.stderr)
        raise ApiError(endpoint, int(match[1]) if match else None)


def write_json(path, data):
    with path.open("x", encoding="utf-8", newline="\n") as out:
        json.dump(data, out, indent=2, sort_keys=True)
        out.write("\n")


def checksum(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def inventory(root, endpoint, field, get):
    path = root / f"{field}-pages.json"
    get(endpoint + "?per_page=100", path, pages=True)
    pages = json.loads(regular(path, 64 * MIB).read_bytes(), object_pairs_hook=unique_object)
    require(isinstance(pages, list) and pages, f"missing {field} pages")
    rows, ids = [], set()
    total = pages[0]["total_count"]
    for page in pages:
        matches(page, {"total_count": total}, f"{field} inventory changed during pagination")
        require(isinstance(page[field], list), f"invalid {field} page")
        for row in page[field]:
            ident = row["id"]
            require(type(ident) is int and ident > 0 and ident not in ids, f"invalid or duplicate {field} ID: {ident!r}")
            ids.add(ident)
            rows.append(row)
    require(type(total) is int and len(rows) == total, f"incomplete {field} inventory")
    return rows


def evidence_json(archive, member, *, required):
    entries = [entry for entry in archive.infolist() if entry.orig_filename == member]
    if not entries and not required:
        return None
    require(len(entries) == 1 and entries[0].file_size <= 16 * MIB, f"missing, duplicate or oversized {member}")
    data = json.loads(archive.read(entries[0]), object_pairs_hook=unique_object)
    require(isinstance(data, dict), f"expected an object in {member}")
    return data


class Acquisition:
    def __init__(self, request, get, previous):
        self.request, self.get, self.previous = request, get, previous
        self.stage = "setup"
        self.issues = []
        self.source_context = None
        self.link = None
        self.preflight_report = None
        self.verdict_preflight = None

    def retrieve_zip(self, root, name, row, previous):
        expected = row.get("digest")
        require(isinstance(expected, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", expected),
                f"missing or invalid artifact SHA-256: {name}")
        path = root / "archives" / f"{name}.zip"
        partial = path.with_suffix(".zip.part")
        reused = False
        if previous is not None:
            # Do not follow symlinks into, or elsewhere within, an incomplete acquisition.
            try:
                old = previous / "archives" / path.name
                if (previous.is_dir() and not previous.is_symlink() and not old.parent.is_symlink()
                        and "sha256:" + checksum(regular(old, MAX_ZIP)) == expected):
                    with old.open("rb") as src, partial.open("xb") as dst:
                        shutil.copyfileobj(src, dst)
                    reused = True
            except (OSError, ValueError):
                if partial.exists():
                    partial.unlink()
        if not reused:
            require(row.get("expired") is False, f"expired artifact: {name}")
            self.get(f"{API}/artifacts/{row['id']}/zip", partial)
        require("sha256:" + checksum(regular(partial, MAX_ZIP)) == expected, f"archive SHA-256 mismatch: {name}")
        partial.rename(path)
        return path

    def inspect_zip(self, path, kind, campaign, successful, standalone):
        with zipfile.ZipFile(path) as archive:
            if kind in ("package-setup", "package-preflight"):
                setup = kind == "package-setup"
                report = evidence_json(archive, "setup.json" if setup else "preflight.json", required=successful)
                if report is not None:
                    operation = ("write" if setup else "read") if standalone else "read-full"
                    matches(report, {"operation": operation}, f"wrong {kind} operation")
                    matches(report["campaign"], campaign, f"wrong campaign identity: {path.name}")
                    if successful:
                        matches(report, {"passed": True}, f"unsuccessful {kind} report on successful attempt")
                    if not standalone and "standalone_run_id" in report:
                        link = report["standalone_run_id"]
                        require(type(link) is int and 0 < link < self.request.run, "invalid standalone preflight link")
                        require(self.request.preflight_run in (None, link), "wrong standalone preflight run ID")
                        self.link = link
                    if not standalone:
                        self.preflight_report = report
                return

            if kind == "verdict":
                verdict = evidence_json(archive, "verdict.json", required=successful)
                rejection = evidence_json(archive, "rejection.json", required=False)
                require(not (verdict is not None and rejection is not None), "conflicting verdict and rejection")
                if successful:
                    require(sum(info.orig_filename == "verification.log" for info in archive.infolist()) == 1,
                            "missing or duplicate original verification.log")
                    self.verdict_preflight = verdict["package_preflight"]
                if verdict is None and rejection is None:
                    return
                observed = (verdict if verdict is not None else rejection)["campaign"]
            else:
                member = {"controller": "controller.json", "shared": "publication.json"}.get(kind, "context.json")
                report = evidence_json(archive, member, required=successful)
                if report is None:
                    return
                if kind.startswith(("native-", "pulled-")):
                    matches(report, {"architecture": kind.split("-")[1]}, f"wrong architecture: {kind}")
                observed = report if kind in ("controller", "security") else report["campaign"]

        matches(observed, campaign, f"wrong campaign identity: {path.name}")
        if kind == "verdict" and rejection is not None:
            return
        source = observed["source"]
        matches(source, {"commit": self.request.source}, f"wrong Sleet source identity: {path.name}")
        require(isinstance(source.get("tree"), str) and re.fullmatch(r"[0-9a-f]{40}", source["tree"])
                and isinstance(source.get("lock_sha256"), str) and re.fullmatch(r"[0-9a-f]{64}", source["lock_sha256"]),
                f"invalid Sleet tree or lockfile identity: {path.name}")
        if self.request.tree is not None:
            matches(source, {"tree": self.request.tree}, f"wrong Sleet tree: {path.name}")
        require(self.source_context is None or self.source_context == observed,
                f"inconsistent source provenance: {path.name}")
        self.source_context = observed

    def logs(self, root, endpoint, jobs):
        result = {}
        (root / "job-logs").mkdir()
        requests = {"workflow-logs.zip": endpoint + "/logs"} | {
            f"job-logs/{row['id']}.log": f"{API}/jobs/{row['id']}/logs" for row in jobs}
        for name, url in requests.items():
            partial = root / (name + ".part")
            try:
                self.get(url, partial)
                if name.endswith(".zip"):
                    with zipfile.ZipFile(partial):
                        pass
                partial.rename(root / name)
                result[name] = "saved"
            except ApiError as error:
                if error.status not in (404, 410):
                    self.issues.append(str(error))
                else:
                    partial.unlink(missing_ok=True)
                    result[name] = f"unavailable (HTTP {error.status})"
            except ERRORS as error:
                self.issues.append(f"{name}: {error}")
        return result

    def collect_attempt(self, root, run, attempt, *, standalone=False):
        previous = (self.previous / "standalone-preflight" if standalone else self.previous) if self.previous else None
        role = "standalone preflight" if standalone else "full attempt"
        base = f"{API}/runs/{run}"
        endpoint = f"{base}/attempts/{attempt}"
        self.stage = f"{role} metadata"
        self.get(endpoint, root / "attempt.json")
        meta = read_json(root / "attempt.json")
        matches(meta, {"id": run, "run_attempt": attempt, "head_sha": self.request.companion, "workflow_id": WORKFLOW_ID,
                       "path": WORKFLOW, "event": "workflow_dispatch", "status": "completed"}, "wrong attempt identity or not completed")
        for key in ("repository", "head_repository"):
            matches(meta[key], {"id": REPO_ID, "full_name": REPO}, f"wrong attempt {key}")
        conclusion = meta["conclusion"]
        require(isinstance(conclusion, str) and re.fullmatch(r"[a-z_]+", conclusion), "missing or invalid hosted conclusion")
        successful = conclusion == "success"
        jobs = inventory(root, endpoint + "/jobs", "jobs", self.get)
        by_name = {}
        for row in jobs:
            name = row["name"]
            matches(row, {"run_id": run, "run_attempt": attempt, "head_sha": self.request.companion,
                          "status": "completed"}, f"wrong job identity: {name}")
            require(isinstance(name, str) and name not in by_name, f"invalid or duplicate job name: {name!r}")
            by_name[name] = row
        write_json(root / "jobs.json", {"total_count": len(jobs), "jobs": jobs})
        if standalone:
            require(successful and {n for n in by_name if by_name[n]["conclusion"] == "success"} == SKIPPED_JOBS,
                    "associated run is not a successful standalone preflight attempt 1")
        elif successful:
            check_attempt(root, self.request)
        else:
            require(not any(by_name.get(n, {}).get("conclusion") in ("success", "failure") for n in SKIPPED_JOBS),
                    "requested run is not a full attempt (standalone jobs ran)")

        self.stage = f"{role} artifacts"
        job_map = STANDALONE_JOBS if standalone else ARTIFACT_JOBS
        allowed = {f"{kind}-{attempt}": kind for kind in (STANDALONE if standalone else ARTIFACTS)}
        selected = {}
        for row in inventory(root, base + "/artifacts", "artifacts", self.get):
            name = row["name"]
            require(isinstance(name, str), "invalid artifact name")
            if not name.endswith(f"-{attempt}"):
                continue
            require(name in allowed and name not in selected, f"unexpected or duplicate same-attempt artifact: {name!r}")
            matches(row["workflow_run"], {"id": run, "head_sha": self.request.companion,
                                          "repository_id": REPO_ID, "head_repository_id": REPO_ID},
                    f"wrong artifact run or companion SHA: {name}")
            require(type(row.get("expired")) is bool, f"invalid artifact expiration flag: {name}")
            selected[name] = row
        write_json(root / "artifacts.json", {"total_count": len(selected), "artifacts": list(selected.values())})
        (root / "archives").mkdir()
        campaign = {"run_id": run, "attempt": attempt, "ci_commit": self.request.companion,
                    "companion_repository": f"https://github.com/{REPO}"}
        hashes = {}
        for name, kind in sorted(allowed.items()):
            job = by_name.get(job_map[kind], {})
            uploaded = any(("actions/upload-artifact@" in step["name"] or step["name"] in NAMED_UPLOADS)
                           and step["conclusion"] == "success"
                           for step in job.get("steps") or [])
            if name not in selected:
                if successful or job.get("conclusion") == "success" or uploaded:
                    self.issues.append(f"{role}: missing artifact: {name}")
                continue
            row = selected[name]
            try:
                require(row.get("digest") not in hashes.values(), f"duplicate artifact digest: {name}")
                path = self.retrieve_zip(root, name, row, previous)
                self.inspect_zip(path, kind, campaign, successful, standalone)
                hashes[name] = row["digest"]
            except ERRORS as error:
                self.issues.append(f"{role}: {name}: {error}")

        self.stage = f"{role} logs"
        logs = self.logs(root, endpoint, jobs)
        return {"run_id": run, "attempt": attempt, "hosted_conclusion": conclusion, "job_count": len(jobs),
                "url": f"https://github.com/{REPO}/actions/runs/{run}/attempts/{attempt}",
                "artifacts": {name: {"id": selected[name]["id"], "sha256": digest.removeprefix("sha256:")}
                              for name, digest in hashes.items()}, "logs": logs}

    def collect(self, root):
        if self.request.companion_tree is not None:
            return self.collect_native(root)
        full = self.collect_attempt(root, self.request.run, self.request.attempt)
        successful = full["hosted_conclusion"] == "success"
        standalone = None
        standalone_id = self.link or self.request.preflight_run
        if standalone_id is not None:
            preflight = root / "standalone-preflight"
            preflight.mkdir()
            standalone = self.collect_attempt(preflight, standalone_id, 1, standalone=True)
        self.stage = "final validation"
        require(not self.issues, "one or more evidence items could not be acquired or validated")
        if successful:
            require(self.link is not None and self.source_context is not None,
                    "successful run missing confirmed source or standalone preflight link")
            require(self.verdict_preflight == self.preflight_report, "archived verdict has different preflight provenance")
        source = self.source_context["source"] if self.source_context is not None else None
        replay = None
        if successful:
            replay = ('python3 "$SLEET_CI/scripts/verify_archive.py" "$EVIDENCE_DIR" '
                      '--companion-repo "$COMPANION_GIT" '
                      f'--run {self.request.run} --attempt {self.request.attempt} --companion {self.request.companion} '
                      f'--source {self.request.source} --tree {source["tree"]} --preflight-run {self.link}')
        summary = {"schema_version": 1, "kind": "campaign_archive", "status": "archived", "repository": REPO,
                   "request": self.request.record(), "full": full, "standalone_preflight": standalone,
                   "preflight_link_verified": self.link is not None, "source": source, "offline_replay_command": replay}
        write_json(root / "summary.json", summary)
        record = [f"Sleet qualification evidence: {full['url']}", f"Hosted conclusion: {full['hosted_conclusion']}",
                  f"Frozen companion: {self.request.companion}",
                  f"Expected Sleet source: {self.request.source} ({'confirmed' if source else 'not confirmed'})"]
        if source:
            record.append(f"Sleet tree: {source['tree']}")
        if standalone:
            record.append(f"Standalone preflight: {standalone['url']} ({'linked by report' if self.link else 'operator supplied'})")
        record += ["", "Archival is not offline verification, a new hosted qualification, or independent acceptance.",
                   "See summary.json for artifact hashes and log availability.", ""]
        if replay:
            record += ["Set SLEET_CI, EVIDENCE_DIR and COMPANION_GIT to the trusted tool checkout, this archive,",
                       "and the local frozen companion Git repository, respectively. Replay separately:", replay, ""]
        with (root / "CAMPAIGN.txt").open("x", encoding="utf-8", newline="\n") as out:
            out.write("\n".join(record))
        return summary

    def collect_native(self, root):
        import hosted
        import native_archive as native
        from verify_archive import MAX_EXPANDED

        ctl = native.controller(self.request, f"https://github.com/{REPO}")
        run, attempt = self.request.run, self.request.attempt
        base = f"{API}/runs/{run}"
        endpoint = f"{base}/attempts/{attempt}"
        self.stage = "native attempt metadata"
        self.get(endpoint, root / "attempt.json")
        conclusion = native.attempt(root, ctl)
        jobs = inventory(root, endpoint + "/jobs", "jobs", self.get)
        by_name = {}
        for row in jobs:
            name = row["name"]
            require(name in native.JOBS.values() and name not in by_name, f"unexpected or duplicate native job: {name}")
            native.check_job(row, name, ctl)
            by_name[name] = row
        write_json(root / "jobs.json", {"total_count": len(jobs), "jobs": jobs})

        self.stage = "native attempt artifacts"
        allowed = {hosted.artifact_name(ctl, role): role for role in native.JOBS}
        suffix = f"-{run}-{attempt}-{self.request.companion}"
        selected = {}
        for row in inventory(root, base + "/artifacts", "artifacts", self.get):
            name = row["name"]
            require(isinstance(name, str), "invalid native artifact name")
            if not name.endswith(suffix):
                continue
            require(name in allowed and name not in selected, f"unexpected or duplicate native artifact: {name}")
            native.check_artifact(row, name, ctl)
            require(type(row.get("expired")) is bool, f"invalid artifact expiration flag: {name}")
            selected[name] = row
        write_json(root / "artifacts.json", {"total_count": len(selected), "artifacts": list(selected.values())})
        (root / "archives").mkdir()
        artifacts, remaining = {}, MAX_EXPANDED
        for name, role in sorted(allowed.items()):
            job = by_name.get(native.JOBS[role], {})
            uploaded = [step["conclusion"] for step in job.get("steps") or [] if step["name"] == native.UPLOAD[role]]
            if name not in selected:
                if conclusion == "success" or job.get("conclusion") == "success" or "success" in uploaded:
                    self.issues.append(f"missing native artifact: {name}")
                continue
            row = selected[name]
            try:
                require(uploaded == ["success"], "missing or unsuccessful native upload step")
                sha256 = row["digest"]
                require(all(sha256 != "sha256:" + value["sha256"] for value in artifacts.values()),
                        "duplicate native artifact digest")
                path = self.retrieve_zip(root, name, row, self.previous)
                with native.unpack(path, name, remaining, zip_sha256=sha256.removeprefix("sha256:")) as (folder, remaining):
                    record = native.inspect(folder, role, ctl, conclusion, job["conclusion"])
                artifacts[role] = {"name": name, "id": row["id"], "sha256": sha256.removeprefix("sha256:"),
                                   "job_id": job["id"], "job_conclusion": job["conclusion"],
                                   "record": record}
            except ERRORS as error:
                self.issues.append(f"{name}: {error}")
        require(not self.issues, "one or more native artifacts could not be acquired or validated")
        # Unlike historical archives, native intake never needs unsanitized Actions logs.
        summary = {"schema_version": 1, "kind": "native_archive", "status": "archived", "repository": REPO,
                   "request": self.request.record(), "controller": ctl, "hosted_conclusion": conclusion,
                   "artifacts": artifacts, "missing_roles": sorted(native.JOBS.keys() - artifacts.keys())}
        write_json(root / "summary.json", summary)
        return summary


def files_in(root):
    require(stat.S_ISDIR(root.lstat().st_mode), "archive must be a real directory")
    files = {}
    pending = [root]
    while pending:
        for path in pending.pop().iterdir():
            name = path.relative_to(root).as_posix()
            mode = path.lstat().st_mode
            require(re.fullmatch(r"[a-zA-Z0-9_.-]+", path.name)
                    and (stat.S_ISREG(mode) or stat.S_ISDIR(mode)), f"unsafe archive entry: {name!r}")
            if stat.S_ISDIR(mode):
                pending.append(path)
            elif name != MANIFEST:
                files[name] = path
    return files


def manifest(root):
    return "".join(f"{checksum(path)}  {name}\n" for name, path in sorted(files_in(root).items())).encode("ascii")


def validate(root):
    expected = regular(root / MANIFEST, 16 * MIB).read_bytes()
    require(manifest(root) == expected, "manifest mismatch (changed, missing or unexpected file)")
    summary = read_json(root / "summary.json")
    matches(summary, {"schema_version": 1, "status": "archived"}, "not a completed archive")
    require(summary["kind"] in ("campaign_archive", "native_archive"), "not a completed archive")
    return {"status": "valid", "archive": str(root), "manifest_sha256": hashlib.sha256(expected).hexdigest()}


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def publish(staging, dest):
    """Publish atomically without replacing even an empty destination created concurrently (Linux)."""
    for directory, _, files in os.walk(staging, topdown=False):
        for name in files:
            with (Path(directory) / name).open("rb") as stream:
                os.fsync(stream.fileno())
        sync_dir(directory)
    rename = getattr(ctypes.CDLL(None, use_errno=True), "renameat2", None)
    require(rename is not None, "atomic no-replace directory publication requires Linux renameat2")
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    if rename(-100, os.fsencode(staging), -100, os.fsencode(dest), 1) != 0:  # AT_FDCWD, RENAME_NOREPLACE
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), str(dest))
    sync_dir(dest.parent)


def acquire(request, dest, *, previous=None, get=github_get):
    dest = dest.parent.resolve(strict=True) / dest.name
    require(not STAGING_NAME.fullmatch(dest.name), "output name is reserved for incomplete acquisitions")
    require(not os.path.lexists(dest), f"output already exists: {dest}")
    require(not any(STAGING_NAME.fullmatch(parent.name) or
                    ((parent / MANIFEST).is_file() and (parent / "summary.json").is_file())
                    for parent in dest.parents), "output must be outside existing evidence directories")
    staging = Path(tempfile.mkdtemp(prefix=f".{dest.name}.incomplete-", dir=dest.parent))
    collector = Acquisition(request, get, previous)
    try:
        saved_request = staging / "request.json"
        write_json(saved_request, request.record())
        with saved_request.open("rb") as stream:
            os.fsync(stream.fileno())
        sync_dir(staging)
        sync_dir(staging.parent)
        summary = collector.collect(staging)
        collector.stage = "manifest and publication"
        with (staging / MANIFEST).open("xb") as stream:
            stream.write(manifest(staging))
        result = validate(staging)
        publish(staging, dest)
        return summary | {"archive": str(dest), "manifest_sha256": result["manifest_sha256"]}
    except (*ERRORS, KeyboardInterrupt) as error:
        failure = {"schema_version": 1, "kind": "native_archive" if request.companion_tree else "campaign_archive",
                   "status": "incomplete", "stage": collector.stage, "error": str(error) or type(error).__name__,
                   "issues": collector.issues, "request": request.record()}
        if staging.is_dir():
            failure["incomplete"] = str(staging)
            try:
                report = staging / "failure.json"
                write_json(report, failure)
                with report.open("rb") as stream:
                    os.fsync(stream.fileno())
                sync_dir(staging)
            except OSError as report_error:
                failure["failure_report_error"] = str(report_error)
        else:
            # Publication already occurred, but the directory sync was not confirmed.
            failure.update(status="publication_unconfirmed", archive=str(dest))
        return failure


def recover(previous, dest, *, get=github_get):
    previous = previous.parent.resolve(strict=True) / previous.name
    require(STAGING_NAME.fullmatch(previous.name)
            and stat.S_ISDIR(previous.lstat().st_mode), "recovery requires a local incomplete staging directory")
    return acquire(Request(**read_json(previous / "request.json")), dest, previous=previous, get=get)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    collect = sub.add_parser("collect", help="collect a completed full attempt and any associated standalone preflight")
    collect.add_argument("--run", type=positive, required=True)
    collect.add_argument("--attempt", type=positive, required=True)
    collect.add_argument("--companion", type=commit_id, required=True)
    collect.add_argument("--source", type=commit_id, required=True)
    collect.add_argument("--tree", type=commit_id, help="independently expected Sleet source tree")
    collect.add_argument("--preflight-run", type=positive, help="independently expected standalone run (policy requires attempt 1)")
    collect.add_argument("--output", type=Path, required=True)
    native = sub.add_parser("collect-native", help="collect the original sanitized artifacts from a nonpublishing native attempt")
    native.add_argument("--run", type=positive, required=True)
    native.add_argument("--attempt", type=positive, required=True)
    native.add_argument("--companion", type=commit_id, required=True)
    native.add_argument("--companion-tree", type=commit_id, required=True)
    native.add_argument("--source", type=commit_id, required=True)
    native.add_argument("--tree", type=commit_id, required=True, help="independently expected Sleet source tree")
    native.add_argument("--output", type=Path, required=True)
    verify = sub.add_parser("validate", help="validate a completed archive against its manifest, offline")
    verify.add_argument("archive", type=Path)
    retry = sub.add_parser("recover", help="collect afresh using the saved request and recheck reusable ZIPs")
    retry.add_argument("incomplete", type=Path)
    retry.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "collect":
            result = acquire(Request(args.run, args.attempt, args.companion, args.source, args.preflight_run, args.tree), args.output)
        elif args.command == "collect-native":
            result = acquire(Request(args.run, args.attempt, args.companion, args.source,
                                     tree=args.tree, companion_tree=args.companion_tree), args.output)
        elif args.command == "recover":
            result = recover(args.incomplete, args.output)
        else:
            require(not STAGING_NAME.fullmatch(args.archive.absolute().name), "archive is an unpublished staging directory")
            result = validate(args.archive.absolute())
    except (*ERRORS, KeyboardInterrupt) as error:
        result = {"status": "failed", "error": str(error) or type(error).__name__}
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["status"] in ("archived", "valid") else 1


if __name__ == "__main__":
    sys.exit(main())