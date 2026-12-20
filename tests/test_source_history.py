"""Exercise the history gate using real Git objects and non-sensitive fixtures."""

import copy
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

import provenance as p
from profiles import CURRENT, HISTORICAL, PROFILES, STACKED
import source_history as h


class SourceHistoryTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.source, self.evidence = (self.root / name for name in ("source", "evidence"))
        self.source.mkdir()
        (self.evidence / "results").mkdir(parents=True)
        self.git("init", "-q", "-b", "left")
        self.git("config", "user.name", "Fixture")
        self.git("config", "user.email", "fixture@example.invalid")
        self.git("config", "commit.gpgsign", "false")
        (self.source / "Cargo.lock").write_text("# fixture lockfile\n")
        (self.source / "sample.txt").write_text("ordinary original text\n")
        self.base = self.commit("initial")

    def git(self, *args):
        return h.git(self.source, *args).decode().strip()

    def commit(self, message):
        self.git("add", "-A")
        self.git("commit", "-qm", message)
        return self.git("rev-parse", "HEAD")

    def linear(self):
        (self.source / "sample.txt").write_bytes(b"ordinary revised text without final newline")
        self.commit("linear edit")
        self.git("commit", "-qm", "empty commit", "--allow-empty")

    def merge(self):
        self.git("branch", "right")
        (self.source / "left.txt").write_text("left branch text\n")
        left = self.commit("left")
        self.git("checkout", "-q", "right")
        (self.source / "right.txt").write_text("right branch text\n")
        right = self.commit("right")
        self.git("checkout", "-q", "left")
        subprocess.run(["git", "-C", self.source, "merge", "-q", "--no-ff", "--no-commit", "right"],
                       check=True, env=h.git_env(), capture_output=True)
        (self.source / "sample.txt").write_text("introduced only at the merge\n")
        return self.commit("merge"), left, right

    def inventory(self):
        self.identity = p.identity(self.source)
        self.context = {"campaign": {"source": self.identity}, "architecture": "amd64"}
        return h.expected_inventory(self.source, self.identity)

    def verify(self, expected):
        return h.verify_coverage(self.evidence, self.context, expected)

    def scanner(self, *, code=0, report=True, log_suffix="", invoke_git=True, findings=()):
        # Exercise the production Git adapter but supply deterministic scanner
        # status/report signals. The opt-in test below uses the real binary.
        binary = self.root / "scanner"
        binary.write_text(f'''#!/usr/bin/env python3
import json
from pathlib import Path
import subprocess
import sys

if sys.argv[1] == "version":
    print("8.30.0")
    sys.exit(0)
if {invoke_git!r}:
    opts = next(a for a in sys.argv if a.startswith("--log-opts="))[11:].split()
    patches = subprocess.check_output(["git", "-C", sys.argv[-1], "log", "-p", "-U0", *opts])
    commits = set()
    added = 0
    previous_add = False
    for line in patches.splitlines(keepends=True):
        if line.startswith(b"commit "):
            commit = line.split()[1]
        if line.startswith(b"+") and not line.startswith(b"+++ "):
            commits.add(commit)
            added += len(line) - 1
            previous_add = True
        else:
            if line.startswith(b"\\\\ No newline") and previous_add:
                added -= 1
            previous_add = False
    print(f"00:00AM INF {{len(commits)}} commits scanned.")
    print(f"00:00AM INF scanned ~{{added}} bytes (fixture) in 1ms")
rows = {list(findings)!r}
if {report!r}:
    Path(sys.argv[sys.argv.index("--report-path") + 1]).write_text(json.dumps(rows))
print(f"00:00AM WRN leaks found: {{len(rows)}}" if rows else "00:00AM INF no leaks found")
print({log_suffix!r})
sys.exit({code})
''')
        binary.chmod(0o700)
        return binary

    def run_scan(self, binary):
        result = h.scan(self.source, self.evidence, binary, self.context)
        (self.evidence / "results/secrets_raw").write_text(f"{result}\n")
        return result

    def test_linear_empty_commit_and_unterminated_line(self):
        self.linear()
        expected = self.inventory()
        self.assertEqual(expected["commits"][self.identity["commit"]]["patches"][0]["files"], 0)
        self.assertIsNone(expected["commits"][self.base]["patches"][0]["parent"])
        self.assertEqual(self.run_scan(self.scanner()), 0)
        self.assertEqual(self.verify(expected)["covered_patches"], 2)

    def test_merge_only_text_against_both_parents(self):
        merge, left, right = self.merge()
        expected = self.inventory()
        self.assertEqual([edge["parent"] for edge in expected["commits"][merge]["patches"]], [left, right])
        self.assertEqual(self.run_scan(self.scanner()), 0)
        self.assertEqual(self.verify(expected)["covered_patches"], 5)
        path = self.evidence / h.COVERAGE
        record = p.read_json(path)
        without_parent = [row for row in record["observed"] if (row["commit"], row["from"]) != (merge, left)]
        p.write_json(path, record | {"observed": without_parent})
        with self.assertRaisesRegex(ValueError, "incomplete scanner patch coverage"):
            self.verify(expected)  # Same scanner commit count and byte total.
        changed = copy.deepcopy(record)
        next(row for row in changed["observed"] if row["commit"] == merge)["patch_sha256"] = "0" * 64
        p.write_json(path, changed)
        with self.assertRaisesRegex(ValueError, "inconsistent scanner patch"):
            self.verify(expected)
        p.write_json(path, record | {"observed": [*record["observed"], record["observed"][0]]})
        with self.assertRaisesRegex(ValueError, "inconsistent scanner patch"):
            self.verify(expected)

    def test_wrong_commit_tree_and_shallow_history(self):
        self.linear()
        self.inventory()
        for key in ("commit", "tree"):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "wrong history source"):
                h.expected_inventory(self.source, self.identity | {key: "0" * 40})
        shallow = self.root / "shallow"
        subprocess.run(["git", "clone", "-q", "--depth=1", self.source.as_uri(), shallow], check=True, env=h.git_env())
        with self.assertRaisesRegex(ValueError, "shallow or replaced"):
            h.expected_inventory(shallow, self.identity)

    def test_report_errors_and_scanner_execution_failures(self):
        expected = self.inventory()
        for flags, code, message in (({"code": 3}, 3, "scanner failure"),
                                     ({"report": False}, 0, None),
                                     ({"invoke_git": False}, 0, "missing or ambiguous scanner patch input"),
                                     ({"log_suffix": "00:00AM ERR private scanner diagnostic"}, 0, "completion evidence"),
                                     ({"log_suffix": "00:00AM DBG command aborted"}, 0, "completion evidence"),
                                     ({"log_suffix": "00:00AM INF scanned ~1 bytes (fixture) in 1ms"}, 0, "completion evidence")):
            with self.subTest(flags=flags):
                (self.evidence / "secrets.json").unlink(missing_ok=True)
                self.assertEqual(self.run_scan(self.scanner(**flags)), code)
                self.assertNotIn("private scanner diagnostic", (self.evidence / h.COVERAGE).read_text())
                with self.assertRaisesRegex(ValueError, message) if message else self.assertRaises(FileNotFoundError):
                    self.verify(expected)

    def test_findings_survive_sanitization_but_do_not_authorize_security(self):
        expected = self.inventory()
        sample = {"Commit": self.base, "File": "sample.txt", "RuleID": "fixture-rule", "StartLine": 1, "EndLine": 1,
                  "Secret": "private fixture contents", "Match": "private fixture match"}
        self.assertEqual(self.run_scan(self.scanner(code=1, findings=[sample])), 1)
        self.assertEqual(self.verify(expected)["covered_patches"], 1)
        report = self.evidence / "secrets.json"
        self.assertEqual(p.read_json(report), {"findings": [{k: sample[k] for k in h.FINDING_FIELDS}]})
        p.write_json(report, {"findings": []})
        (self.evidence / "results/secrets_raw").write_text("0\n")
        with self.assertRaisesRegex(ValueError, "completion evidence"):
            self.verify(expected)

    def test_duplicate_json_fails_closed(self):
        expected = self.inventory()
        self.assertEqual(self.run_scan(self.scanner()), 0)
        path = self.evidence / h.COVERAGE
        path.write_text(path.read_text().replace("{", '{"method": "wrong",', 1))
        with self.assertRaisesRegex(ValueError, "duplicate JSON fields"):
            self.verify(expected)

    def test_only_stacked_profile_requires_history_coverage(self):
        self.assertIsNone(PROFILES[HISTORICAL].history_inventory)
        self.assertIsNone(PROFILES[CURRENT].history_inventory)
        self.assertEqual(h.pinned_inventory(PROFILES[STACKED])["source"], PROFILES[STACKED].source.record())

    @unittest.skipUnless(os.environ.get("SLEET_TEST_GITLEAKS"), "set SLEET_TEST_GITLEAKS to the checksum-pinned tool")
    def test_pinned_gitleaks_with_synthetic_merge(self):
        self.merge()
        expected = self.inventory()
        self.assertEqual(self.run_scan(Path(os.environ["SLEET_TEST_GITLEAKS"])), 0)
        self.assertEqual(self.verify(expected)["covered_patches"], 5)