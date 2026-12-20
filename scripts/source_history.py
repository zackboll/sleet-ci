"""Measure pinned Gitleaks Git-patch coverage without exporting patches or scanner logs."""

import argparse
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile

from provenance import digest, qualification_profile, read_json, require, sha, write_json
from tools import PINS


COVERAGE = "history-coverage.json"
METHOD = "gitleaks-git-per-parent-patches-v1"
HISTORY_GATE = "history_coverage"
OID = rb"[0-9a-f]{40}"
HEADER = re.compile(rb"commit (" + OID + rb")(?: \(from (" + OID + rb")\))?")
DIFF = ("--root", "--no-renames", "--no-ext-diff", "--no-textconv", "--no-color", "--full-index",
        "--no-relative", "--src-prefix=a/", "--dst-prefix=b/", "--diff-algorithm=myers", "--no-indent-heuristic")
LOG = (*DIFF, "--diff-merges=separate", "--format=medium", "--no-abbrev-commit", "--no-decorate", "--no-notes",
       "--no-show-signature", "--topo-order", "--")
FINDING_FIELDS = {"RuleID", "File", "StartLine", "EndLine", "Commit"}


def git_env():
    return {key: value for key, value in os.environ.items() if not key.startswith(("GIT_", "GITLEAKS_"))} | {
        "LC_ALL": "C", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_NO_REPLACE_OBJECTS": "1", "GIT_NO_LAZY_FETCH": "1", "GIT_TERMINAL_PROMPT": "0"}


def git(source, *args):
    process = subprocess.run(["git", "-C", source, *args], env=git_env(), capture_output=True, timeout=180)
    require(process.returncode == 0 and not process.stderr, "Git history inventory command failed")
    return process.stdout


def check_source(source, identity):
    commit, tree = (sha(identity[key]) for key in ("commit", "tree"))
    require(git(source, "rev-parse", "HEAD", "HEAD^{tree}").decode().split() == [commit, tree],
            "wrong history source commit or tree")
    require(git(source, "rev-parse", "--is-shallow-repository") == b"false\n" and
            not git(source, "for-each-ref", "refs/replace/"), "shallow or replaced source history")
    grafts = git(source, "rev-parse", "--path-format=absolute", "--git-path", "info/grafts").decode().rstrip("\n")
    require(not Path(grafts).exists(), "grafted source history")


def patch_record(patch):
    # Strip only log's empty separator lines; source lines carry patch prefixes.
    patch = patch.rstrip(b"\n") + b"\n" if patch else b""
    files = binary = added_lines = added_bytes = 0
    hunk = previous_add = False
    for line in patch.split(b"\n")[:-1]:
        if line.startswith(b"diff --git "):
            files += 1
            hunk = False
        elif line.startswith(b"@@ "):
            hunk = True
        elif hunk and line.startswith(b"+"):
            added_lines += 1
            # Gitleaks' go-gitdiff yields additions including their LF unless
            # a no-newline marker follows this line.
            added_bytes += len(line)
        elif hunk and line == b"\\ No newline at end of file" and previous_add:
            added_bytes -= 1
        elif not hunk and line.startswith(b"Binary files ") and line.endswith(b" differ"):
            binary += 1
        previous_add = hunk and line.startswith(b"+")
    require(not patch or (patch.startswith(b"diff --git ") and files > 0), "invalid history patch body")
    return {"patch_sha256": digest(patch), "files": files, "binary_patches": binary,
            "added_lines": added_lines, "added_bytes": added_bytes}


def expected_inventory(source, identity):
    """Independent of the scanner's git-log invocation: enumerate the DAG and diff each edge."""
    check_source(source, identity)
    commits = {}
    for row in git(source, "rev-list", "--parents", identity["commit"], "--").decode().splitlines():
        commit, *parents = map(sha, row.split())
        require(commit not in commits and len(set(parents)) == len(parents), "ambiguous history graph")
        patches = []
        for parent in parents or [None]:
            revisions = [parent, commit] if parent else [commit]
            patch = git(source, "diff-tree", "-r", "-p", "-U0", "--no-commit-id", *DIFF, *revisions, "--")
            patches.append({"parent": parent, **patch_record(patch)})
        commits[commit] = {"tree": sha(git(source, "rev-parse", f"{commit}^{{tree}}").decode().strip()), "patches": patches}
    require(commits and all(edge["parent"] is None or edge["parent"] in commits for row in commits.values()
                            for edge in row["patches"]), "incomplete history graph")
    return {"method": METHOD, "source": identity, "commits": commits}


def observed_patches(stream):
    """Summarize the actual scanner subprocess input, not a separate Git log."""
    require(stream.startswith(b"commit "), "missing scanner patch input")
    observed = []
    seen = set()
    for block in (b"commit " + item for item in stream[len(b"commit "):].split(b"\ncommit ")):
        header, _, rest = block.partition(b"\n")
        match = HEADER.fullmatch(header)
        require(match is not None, "ambiguous scanner patch header")
        commit, parent = (val.decode() if val else None for val in match.groups())
        require((commit, parent) not in seen, "duplicate scanner patch header")
        seen.add((commit, parent))
        _, sep, patch = rest.partition(b"\ndiff --git ")
        observed.append({"commit": commit, "from": parent, **patch_record(sep[1:] + patch if sep else b"")})
    return sorted(observed, key=lambda row: (row["commit"], row["from"] or ""))


def capture_git(real_git, source, commit, capture, args):
    if args != ["-C", str(source), "log", "-p", "-U0", commit, *LOG]:
        # Ancillary queries (e.g. remote information) are not coverage evidence.
        os.execv(real_git, [real_git, *args])
    result = subprocess.run([real_git, *args], capture_output=True, timeout=180)
    if result.returncode or result.stderr:
        print("Scanner Git patch command failed", file=sys.stderr)
        return 2
    sys.stdout.buffer.write(result.stdout)
    sys.stdout.buffer.flush()
    with capture.open("xb") as file:
        file.write(result.stdout)
    return 0


def scanner_summary(log):
    text = log.decode(errors="replace")

    def numbers(pattern):
        return [int(value) for value in re.findall(pattern, text, re.M)]

    warnings = re.findall(r"^\S+ WRN (.*)$", text, re.M)
    leaks = numbers(r"^\S+ WRN leaks found: ([1-9][0-9]*)$")
    return {"commits": numbers(r"^\S+ INF ([0-9]+) commits scanned\.$"),
            "bytes": numbers(r"^\S+ INF scanned ~([0-9]+) bytes \([^\n]+\) in [^\n]+$"),
            "finding_totals": leaks + [0] * len(re.findall(r"^\S+ INF no leaks found$", text, re.M)),
            "diagnostics": len(warnings) - len(leaks) + len(re.findall(r"^\S+ (?:ERR|FTL|PNC) ", text, re.M)) +
            len(re.findall(r"^\S+ DBG .*command aborted", text, re.M))}


def findings(path, *, raw=False):
    rows = read_json(path, reject_duplicates=True)
    if not raw:
        require(isinstance(rows, dict) and set(rows) == {"findings"}, "invalid secret report envelope")
        rows = rows["findings"]
    require(isinstance(rows, list), "missing secret findings array")
    reduced = []
    for row in rows:
        require(isinstance(row, dict) and (FINDING_FIELDS <= row.keys() if raw else FINDING_FIELDS == row.keys()),
                "invalid secret finding fields")
        require(isinstance(row["RuleID"], str) and re.fullmatch(r"[A-Za-z0-9_.-]+", row["RuleID"]) and
                isinstance(row["File"], str) and row["File"] and all(ch.isprintable() for ch in row["File"]) and
                not Path(row["File"]).is_absolute() and ".." not in Path(row["File"]).parts and
                type(row["StartLine"]) is type(row["EndLine"]) is int and 0 <= row["StartLine"] <= row["EndLine"],
                "invalid secret finding metadata")
        sha(row["Commit"])
        reduced.append({key: row[key] for key in FINDING_FIELDS})
    return {"findings": reduced}


def scan(source, evidence, binary, context):
    identity = context["campaign"]["source"]
    check_source(source, identity)
    source, binary = source.resolve(), binary.resolve()
    require(not any(os.path.lexists(source / name) for name in (".gitleaks.toml", ".gitleaksignore")),
            "unexpected scanner policy files in the qualified source")
    with tempfile.TemporaryDirectory(prefix="sleet-history-") as directory:
        temp = Path(directory)
        raw, capture = temp / "findings.json", temp / "patches"
        shim = temp / "git"
        real_git = shutil.which("git")
        require(real_git is not None, "Git is unavailable for source-history scan")
        shim.write_text("#!/bin/sh\nexec " + shlex.join([sys.executable, str(Path(__file__).resolve()), "capture",
                                                        real_git, str(source), identity["commit"], str(capture)]) + ' "$@"\n')
        shim.chmod(0o700)
        env = git_env()
        env["PATH"] = f"{temp}:{os.environ['PATH']}"
        version = "unavailable"
        log = b""
        try:
            probe = subprocess.run([binary, "version"], cwd=temp, env=env, capture_output=True, timeout=30)
            if probe.returncode == 0 and probe.stdout.strip() == PINS["gitleaks"][1].encode() and not probe.stderr:
                version = PINS["gitleaks"][1]
            result = subprocess.run([binary, "git", "--no-banner", "--no-color", "--redact=100", "--log-level=debug",
                                     "--log-opts=" + " ".join((identity["commit"], *LOG)),
                                     "--report-format=json", "--report-path", raw, source],
                                    cwd=temp, env=env, capture_output=True, timeout=300)
            code = result.returncode if result.returncode >= 0 else 128 - result.returncode
            log = result.stdout + b"\n" + result.stderr
        except subprocess.TimeoutExpired:
            code = 124
        except OSError:
            code = 127
        patches = report_hash = None
        try:
            patches = observed_patches(capture.read_bytes())
        except (OSError, ValueError):
            pass  # Incomplete/ambiguous proof; retain scanner status and findings independently.
        try:
            report = findings(raw, raw=True)
        except (OSError, ValueError, TypeError):
            pass
        else:
            write_json(evidence / "secrets.json", report)
            report_hash = digest((evidence / "secrets.json").read_bytes())
        write_json(evidence / COVERAGE, {"method": METHOD, "context": context, "observed": patches,
                                       "scanner": {"version": version, "exit": code, "summary": scanner_summary(log),
                                                   "report_sha256": report_hash}})
    print(f"Gitleaks exit: {code}; raw patches, matches and diagnostics withheld.")
    return code


def same(left, right):
    # Strict order/field/type comparisons (in particular, JSON true is not 1).
    return json.dumps(left, sort_keys=True) == json.dumps(right, sort_keys=True)


def verify_coverage(evidence, context, expected):
    identity = context["campaign"]["source"]
    require(expected["method"] == METHOD and same(expected["source"], identity), "wrong pinned history source")
    record = read_json(evidence / COVERAGE, reject_duplicates=True)
    require(set(record) == {"method", "context", "observed", "scanner"} and record["method"] == METHOD and
            same(record["context"], context), "wrong history coverage context or method")
    wanted, optional = {}, {}
    for commit, row in expected["commits"].items():
        for edge in row["patches"]:
            parent = edge["parent"] if len(row["patches"]) > 1 else None
            key = (commit, parent)
            target = wanted if edge["files"] else optional
            target[key] = {"commit": commit, "from": parent, **{k: v for k, v in edge.items() if k != "parent"}}
    observed = record["observed"]
    require(isinstance(observed, list) and observed, "missing or ambiguous scanner patch input")
    seen = set()
    for row in observed:
        key = (row["commit"], row["from"])
        require(key not in seen and same(row, wanted.get(key, optional.get(key))), "unexpected or inconsistent scanner patch")
        seen.add(key)
    require(wanted.keys() <= seen, "incomplete scanner patch coverage")

    report_file = evidence / "secrets.json"
    report = findings(report_file)
    require(all(row["Commit"] in expected["commits"] for row in report["findings"]), "finding outside qualified history")
    raw_exit = (evidence / "results/secrets_raw").read_text()
    finding_count = len(report["findings"])
    expected_exit = int(finding_count > 0)
    require(raw_exit == f"{expected_exit}\n", "scanner failure or inconsistent raw exit")
    # Deletion-only hunks can contribute to the scanner's commit count without
    # adding bytes. Only the patch inventory and added-byte total are authoritative.
    minimum = len({row["commit"] for row in wanted.values() if row["added_lines"]})
    maximum = len({row["commit"] for row in wanted.values()})
    scanner = record["scanner"]
    summary = scanner["summary"]
    counts = summary["commits"]
    require(isinstance(counts, list) and len(counts) == 1 and type(counts[0]) is int and minimum <= counts[0] <= maximum,
            "missing or inconsistent scanner commit summary")
    added = sum(row["added_bytes"] for row in wanted.values())
    require(same(scanner, {"version": PINS["gitleaks"][1], "exit": expected_exit,
                           "report_sha256": digest(report_file.read_bytes()),
                           "summary": {"commits": counts, "bytes": [added], "finding_totals": [finding_count],
                                       "diagnostics": 0}}), "scanner failure or inconsistent scanner completion evidence")
    return {"method": METHOD, "inventory_sha256": digest(json.dumps(expected, sort_keys=True).encode()),
            "commits": len(expected["commits"]), "covered_patches": len(wanted), "added_bytes": added,
            "binary_patch_records": sum(row["binary_patches"] for row in wanted.values())}


def pinned_inventory(profile):
    return read_json(Path(__file__).resolve().parents[1] / "policy" / profile.history_inventory, reject_duplicates=True)


def main():
    if sys.argv[1:2] == ["capture"]:
        real_git, source, commit, capture, *args = sys.argv[2:]
        return capture_git(real_git, Path(source), commit, Path(capture), args)
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name, extra in (("inventory", "output"), ("scan", "binary"), ("check", None)):
        cmd = commands.add_parser(name)
        cmd.add_argument("source", type=Path)
        cmd.add_argument("evidence", type=Path)
        if extra:
            cmd.add_argument(extra, type=Path)
    args = parser.parse_args()
    context = read_json(args.evidence / "context.json", reject_duplicates=True)
    ctl = context["campaign"]
    profile = qualification_profile(ctl)
    require(profile.history_inventory is not None, "no source-history coverage policy for profile")
    if args.command == "scan":
        return scan(args.source, args.evidence, args.binary, context)
    inventory = expected_inventory(args.source, ctl["source"])
    if args.command == "inventory":
        write_json(args.output, inventory)
    else:
        require(same(inventory, pinned_inventory(profile)), "local history differs from reviewed inventory")
        print(json.dumps(verify_coverage(args.evidence, context, inventory), sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())