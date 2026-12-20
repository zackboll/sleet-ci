"""Exercise failed native export, authenticated collection and observation as one path."""

from contextlib import redirect_stdout
from dataclasses import replace
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from test_archive_campaign import FakeGitHub, zipped

import adjudicate
import archive_campaign as collector
import hosted
import native_archive as native
import profiles
from profiles import ARCHES, PROFILES, STACKED, Source
import provenance as p
from source_history import COVERAGE, METHOD, expected_inventory
from tools import PINS


class NativeIntakeTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.source, self.ci = (self.root / name for name in ("source", "companion"))
        for repo in (self.source, self.ci):
            p.git(self.root, "init", "-q", str(repo))
        for name, text in (("Cargo.lock", "# synthetic lock"), ("compose.yml", "services: {}"),
                           ("Containerfile", "# synthetic recipe"), ("scripts/update-runtime-rpms.sh", ":")):
            hosted.write_text(self.source / name, text + "\n")
        self.commit(self.source)
        parent = Source(**p.identity(self.source))
        hosted.write_text(self.source / "sample.rs", "fn main() {}\n")
        self.commit(self.source)
        p.git(self.source, "checkout", "-q", "--detach")
        source = p.identity(self.source)
        inventory = expected_inventory(self.source, source)
        p.write_json(self.ci / "policy/history.json", inventory)
        self.commit(self.ci)
        head, tree = p.git(self.ci, "rev-parse", "HEAD", "HEAD^{tree}").decode().split()
        profile = replace(PROFILES[STACKED], source=Source(**source), parent=parent, history_inventory="history.json",
                          recipe_sha256=p.digest((self.source / "Containerfile").read_bytes()),
                          rpm_script_sha256=p.digest((self.source / "scripts/update-runtime-rpms.sh").read_bytes()))
        self.enterContext(patch.object(p, "PROFILES", {STACKED: profile}))
        self.enterContext(patch.object(profiles, "PROFILES", {STACKED: profile}))
        self.enterContext(patch.object(adjudicate, "pinned_inventory",
                                     side_effect=lambda profile: p.read_json(self.ci / "policy" / profile.history_inventory)))
        self.request = collector.Request(498, 2, head, source["commit"], tree=source["tree"], companion_tree=tree)
        self.ctl = native.controller(self.request, p.COMPANION)
        self.stages = dict.fromkeys(hosted.STAGES, 0) | {"security": 1}
        self.remote = FakeGitHub()
        self.base = f"{collector.API}/runs/{self.request.run}"
        self.endpoint = self.base + "/attempts/2"
        repo = {"id": native.REPO_ID, "full_name": native.REPO}
        self.remote.responses[self.endpoint] = {"id": self.request.run, "run_attempt": 2, "head_sha": head,
                                                "head_branch": "main", "event": "workflow_dispatch", "status": "completed",
                                                "conclusion": "failure", "workflow_id": native.WORKFLOW_ID,
                                                "path": native.WORKFLOW, "repository": repo, "head_repository": repo}
        jobs, self.rows, self.files = [], {}, {}
        for i, (role, name) in enumerate(native.JOBS.items(), 1):
            jobs.append({"id": i, "name": name, "run_id": self.request.run, "run_attempt": 2, "head_sha": head,
                         "status": "completed", "conclusion": "failure",
                         "steps": [{"name": native.UPLOAD[role], "conclusion": "success"}]})
            self.rows[role] = {"id": i + 30, "name": hosted.artifact_name(self.ctl, role), "expired": False,
                               "workflow_run": {"id": self.request.run, "head_sha": head, "repository_id": native.REPO_ID,
                                                "head_repository_id": native.REPO_ID}}
            if role in ARCHES:
                self.files[role] = self.export(role, inventory)
            else:
                self.files[role] = {"rejection.json": {"controller": self.ctl, "publication": False,
                                                     "disposition": "QUALIFICATION_FAILED", "reason": "synthetic failure"}}
        self.remote.set_inventory(self.endpoint + "/jobs", "jobs", jobs)
        self.dest = self.root / "archive"

    @staticmethod
    def commit(repo):
        p.git(repo, "add", ".")
        p.git(repo, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false",
              "commit", "-qm", "synthetic intake")

    def export(self, arch, inventory, *, malformed=False):
        src = self.root / (f"runner-{arch}" + ("-broken" if malformed else ""))
        ev = src / "security-evidence"
        ctx = {"campaign": self.ctl, **hosted.architecture_context(arch)}
        targets = adjudicate.target_inventory(self.source)
        p.write_json(ev / "context.json", ctx)
        p.write_json(ev / "scan-targets.json", targets)
        p.write_json(ev / "sast.json", {"errors": [], "paths": {"scanned": targets["sast"]}, "results": [
            {"path": "sample.rs", "check_id": "synthetic-rule", "start": {"line": 1, "col": 1, "offset": 0,
                                                                          "private": "omitted fixture"},
             "end": {"line": 1, "col": 3, "offset": 2}, "extra": {"lines": "omitted fixture"}}]})
        p.write_json(ev / "compose.json", {"errors": [], "paths": {"scanned": targets["compose"]}, "results": []})
        iac = {"Target": "Containerfile", "Type": "dockerfile", "MisconfSummary": {"Successes": 1, "Failures": 0}}
        if malformed:
            (ev / "sast.json").write_text("omitted fixture\n")
            iac |= {"MisconfSummary": {"Successes": 0, "Failures": 1}, "Misconfigurations": [
                {"ID": "FIXTURE-001", "Severity": "HIGH", "Code": "omitted fixture"}]}
        p.write_json(ev / "iac.json", {"SchemaVersion": 2, "Results": [iac]})
        p.write_json(ev / "secrets.json", {"findings": [{"RuleID": "synthetic-rule", "File": "sample.rs",
                    "StartLine": 1, "EndLine": 1, "Commit": inventory["source"]["commit"]}]})
        patches = [{"commit": commit, "from": None, **{k: v for k, v in row["patches"][0].items() if k != "parent"}}
                   for commit, row in inventory["commits"].items()]
        p.write_json(ev / COVERAGE, {"method": METHOD, "context": ctx, "observed": patches, "scanner": {
            "version": PINS["gitleaks"][1], "exit": 1, "report_sha256": p.digest((ev / "secrets.json").read_bytes()),
            "summary": {"commits": [2], "bytes": [sum(row["added_bytes"] for row in patches)], "finding_totals": [1],
                        "diagnostics": 0}}})
        for gate in adjudicate.STATUSES:
            code = int(gate in {"sast_raw", "secrets_raw", "scan_gate"} or (malformed and gate == "iac"))
            hosted.write_text(ev / "results" / gate, f"{code}\n")
            hosted.write_text(ev / "logs" / f"{gate}.log", "omitted fixture\n")
        host = src / "host.json"
        p.write_json(host, hosted.architecture_context(arch) | {"cpu_architecture": arch, "podman_architecture": arch,
                                                              "rootless": True, "network_backend": "netavark"})
        out = src / hosted.artifact_name(self.ctl, arch)
        with patch.object(hosted, "expected_controller", return_value=self.ctl):
            if malformed:
                with self.assertRaisesRegex(ValueError, "withheld malformed scanner reports: sast.json"):
                    hosted.export(src, out, arch, self.stages, host)
            else:
                hosted.export(src, out, arch, self.stages, host)
        with self.assertRaisesRegex(ValueError, "failed architecture stage"):
            hosted.archive_check(out, self.ctl, arch)
        return {path.relative_to(out).as_posix(): path.read_bytes() for path in out.rglob("*") if path.is_file()}

    def collect(self, *, corrupt=False):
        old = self.rows["amd64"] | {"id": 1000, "name": self.rows["amd64"]["name"].replace("-498-2-", "-498-1-")}
        for role, row in self.rows.items():
            self.remote.set_zip(row, zipped(self.files[role]))
        if corrupt:
            self.remote.responses[f"{collector.API}/artifacts/{self.rows['amd64']['id']}/zip"] = zipped({"wrong": "wrong"})
        self.remote.set_inventory(self.base + "/artifacts", "artifacts", [*self.rows.values(), old])
        return collector.acquire(self.request, self.dest, get=self.remote)

    def observe(self, digest, *, extra=()):
        args = ["adjudicate.py", str(self.dest), str(self.source), "--companion", self.request.companion,
                "--run", str(self.request.run), "--attempt", "2", "--manifest-sha256", digest, *extra]
        with patch.object(adjudicate, "__file__", str(self.ci / "scripts/adjudicate.py")), \
                patch("sys.argv", args), redirect_stdout(io.StringIO()) as stdout:
            code = adjudicate.main()
        return code, json.loads(stdout.getvalue())

    def test_complete_failed_pair_is_observed_not_qualified(self):
        archive = self.collect()
        self.assertEqual(archive["status"], "archived", archive)
        self.assertEqual(archive["hosted_conclusion"], "failure")
        self.assertFalse(any(endpoint.endswith("/logs") or "/artifacts/1000/zip" in endpoint for endpoint in self.remote.calls))
        code, result = self.observe(archive["manifest_sha256"])
        self.assertEqual((code, result["status"], result["qualification"], result["effective_policy"]),
                         (0, "OBSERVED_ONLY", "NOT_EVALUATED", False), result)
        self.assertEqual(result["native_archive"]["artifacts"]["verdict"]["record"], "QUALIFICATION_FAILED")
        self.assertEqual(result["native_archive"]["hosted_conclusion"], "failure")
        for arch, row in result["architectures"].items():
            observation = row["observation"]
            self.assertEqual(observation["context"], {"campaign": self.ctl, **hosted.architecture_context(arch)})
            self.assertEqual(observation["raw_exits"], {"sast_raw": 1, "secrets_raw": 1, "compose": 0, "iac": 0})
            self.assertEqual(observation["gate_exits"]["scan_gate"], 1)
            self.assertEqual(len(observation["findings"]), 2)
            self.assertEqual(observation["scanner_coverage"]["history"]["covered_patches"], 2)
        self.assertNotEqual(*(result["architectures"][arch]["observation_sha256"] for arch in ARCHES))
        self.assertTrue(all(b"omitted fixture" not in data for arch in ARCHES for data in self.files[arch].values()))
        self.assertEqual(collector.validate(self.dest)["manifest_sha256"], archive["manifest_sha256"])

    def test_missing_or_malformed_report_keeps_other_evidence_but_blocks_intake(self):
        inventory = expected_inventory(self.source, self.ctl["source"])
        files = self.export("arm64", inventory, malformed=True)
        self.assertNotIn("security-evidence/sast.json", files)
        self.assertEqual(files["security-evidence/results/sast_raw"], b"1\n")
        self.assertIn(f"security-evidence/{COVERAGE}", files)
        iac = json.loads(files["security-evidence/iac.json"])["Results"][0]
        self.assertEqual(iac["findings"], [{"ID": "FIXTURE-001", "Severity": "HIGH"}])
        self.files["arm64"] = files
        archive = self.collect()
        self.assertEqual(archive["status"], "archived", archive)
        code, result = self.observe(archive["manifest_sha256"])
        self.assertEqual((code, result["status"]), (1, "BLOCKED"))
        self.assertIn("sast.json", result["reason"])

    def test_incomplete_history_blocks_even_with_consistent_zip_and_manifest(self):
        name = f"security-evidence/{COVERAGE}"
        ctx, envelope = (json.loads(self.files["arm64"][member]) for member in (name, "archive.json"))
        ctx["observed"].pop()
        data = json.dumps(ctx).encode()
        envelope["files"][name] = p.digest(data)
        self.files["arm64"] |= {name: data, "archive.json": json.dumps(envelope).encode()}
        archive = self.collect()
        self.assertEqual(archive["status"], "archived", archive)
        code, result = self.observe(archive["manifest_sha256"])
        self.assertEqual(code, 1)
        self.assertIn("incomplete scanner patch coverage", result["reason"])

    def test_success_verdict_cannot_replace_failure(self):
        rejection = self.files["verdict"]["rejection.json"]
        self.files["verdict"] = {"verdict.json": rejection | {"disposition": "READY_FOR_INDEPENDENT_REVIEW"}}
        result = self.collect()
        self.assertEqual(result["status"], "incomplete", result)
        self.assertIn("inconsistent native terminal record", result["issues"][0])

    def test_inconsistent_controller_in_either_arch_rejected_at_collection(self):
        for key in ("ci_commit", "ci_tree", "attempt", "run_id", "source", "architecture"):
            with self.subTest(key=key):
                name = "security-evidence/context.json"
                original = self.files["arm64"].copy()
                ctx, env = (json.loads(original[member]) for member in (name, "archive.json"))
                if key == "architecture":
                    ctx.update(hosted.architecture_context("amd64"))
                elif key == "source":
                    ctx["campaign"][key]["commit"] = "0" * 40
                else:
                    ctx["campaign"]["campaign"][key] = 1 if key in ("attempt", "run_id") else "0" * 40
                data = json.dumps(ctx).encode()
                env["files"][name] = p.digest(data)
                self.files["arm64"] |= {name: data, "archive.json": json.dumps(env).encode()}
                try:
                    result = self.collect()
                    self.assertEqual(result["status"], "incomplete", result)
                    self.assertIn("wrong security-evidence context", result["issues"][0])
                finally:
                    self.files["arm64"] = original

    def test_wrong_download_digest_rejected(self):
        result = self.collect(corrupt=True)
        self.assertEqual(result["status"], "incomplete", result)
        self.assertIn("archive SHA-256 mismatch", result["issues"][0])

    def test_wrong_inner_digest_rejected_even_with_valid_outer_zip_digest(self):
        self.files["arm64"]["security-evidence/results/scan_gate"] = b"0\n"
        result = self.collect()
        self.assertEqual(result["status"], "incomplete", result)
        self.assertIn("archive file inventory or bytes changed", result["issues"][0])

    def test_later_export_error_still_seals_available_security_evidence(self):
        runner = self.root / "runner-amd64"
        out = runner / hosted.artifact_name(self.ctl, "amd64")
        retry = self.root / "retry" / out.name
        retry.parent.mkdir()
        with patch.object(hosted, "expected_controller", return_value=self.ctl), \
                patch.object(hosted, "export_lifecycle_extras", side_effect=ValueError("synthetic later export error")):
            with self.assertRaisesRegex(ValueError, "synthetic later export error"):
                hosted.export(runner, retry, "amd64", self.stages, runner / "host.json")
        self.assertEqual(hosted.archive_envelope(retry, self.ctl, "amd64"), json.loads(self.files["amd64"]["archive.json"]))

    def test_changed_zip_or_rewritten_manifest_rejected(self):
        archive = self.collect()
        pin = archive["manifest_sha256"]
        path = self.dest / "archives" / (self.rows["amd64"]["name"] + ".zip")
        path.write_bytes(path.read_bytes() + b"synthetic tampering")
        code, result = self.observe(pin)
        self.assertEqual(code, 1)
        self.assertIn("manifest mismatch", result["reason"])
        updated = collector.manifest(self.dest)
        (self.dest / collector.MANIFEST).write_bytes(updated)
        code, result = self.observe(pin)
        self.assertEqual(code, 1)
        self.assertIn("trusted manifest digest", result["reason"])
        code, result = self.observe(p.digest(updated))
        self.assertEqual(code, 1)
        self.assertIn("native ZIP SHA-256 mismatch", result["reason"])

    def test_missing_arch_with_no_upload_is_archived_as_partial_not_observed(self):
        del self.rows["arm64"]
        jobs = [row for page in self.remote.responses[self.endpoint + "/jobs?per_page=100"] for row in page["jobs"]]
        next(row for row in jobs if row["name"] == native.JOBS["arm64"])["steps"] = []
        result = self.collect()
        self.assertEqual(result["missing_roles"], ["arm64"])
        code, result = self.observe(result["manifest_sha256"])
        self.assertEqual(code, 1)
        self.assertIn("both same-attempt architectures", result["reason"])