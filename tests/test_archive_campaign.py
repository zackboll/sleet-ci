"""Test acquisition without a GitHub session, plus an offline replay of the result."""

import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from test_qualification import REPO
import test_verify_archive as offline_tests
import archive_campaign as collector
import provenance as p
import verify_archive as offline


FULL, PREFLIGHT = 42, 41
HEAD = "1" * 40
BASE = collector.API


def zipped(files):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        for name, value in files.items():
            archive.writestr(zipfile.ZipInfo(name), json.dumps(value) if isinstance(value, dict) else value)
    return stream.getvalue()


class FakeGitHub:
    def __init__(self, companion=HEAD):
        self.companion = companion
        self.calls = []
        self.responses = {}
        self.download_error = {}
        for run in (FULL, PREFLIGHT):
            base = f"{BASE}/runs/{run}"
            attempt = f"{base}/attempts/1"
            repo = {"id": offline.REPO_ID, "full_name": offline.REPO}
            self.responses[attempt] = {"id": run, "run_attempt": 1, "head_sha": companion,
                                       "workflow_id": offline.WORKFLOW_ID, "path": offline.WORKFLOW,
                                       "event": "workflow_dispatch", "status": "completed", "conclusion": "success",
                                       "repository": repo, "head_repository": repo}
            self.responses[attempt + "/logs"] = zipped({"0_fixture.txt": "raw workflow log\n"})
            names = sorted({*collector.ARTIFACT_JOBS.values(), *collector.STANDALONE_JOBS.values()})
            jobs = []
            for i, name in enumerate(names, run * 100):
                skipped = (name in offline.SKIPPED_JOBS) == (run == FULL)
                jobs.append({"id": i, "run_id": run, "run_attempt": 1, "head_sha": companion, "name": name,
                             "status": "completed", "conclusion": "skipped" if skipped else "success", "steps": []})
                if not skipped:
                    self.responses[f"{BASE}/jobs/{i}/logs"] = b"raw job log\n"
                if name == offline.TERMINAL_JOB and not skipped:
                    jobs[-1]["steps"] = [{"name": step, "conclusion": "success"} for step in (
                        "Run actions/download-artifact@pinned", "Check all evidence and assemble fixture",
                        "Run actions/upload-artifact@pinned")]
            self.set_inventory(attempt + "/jobs", "jobs", jobs)
            artifacts = []
            campaign = {"run_id": run, "attempt": 1, "ci_commit": companion, "companion_repository": p.COMPANION}
            if run == FULL:
                self.full_report = {"campaign": campaign, "operation": "read-full", "passed": True,
                                    "standalone_run_id": PREFLIGHT}
            source = campaign | {"source": p.MAINTENANCE}
            for i, kind in enumerate(offline.ARTIFACTS if run == FULL else collector.STANDALONE, run * 10):
                if kind == "package-preflight":
                    files = {"preflight.json": self.full_report if run == FULL else
                             {"campaign": campaign, "operation": "read", "passed": True}}
                elif kind == "package-setup":
                    files = {"setup.json": {"campaign": campaign, "operation": "write", "passed": True}}
                elif kind == "verdict":
                    files = {"verdict.json": {"campaign": source, "package_preflight": self.full_report},
                             "verification.log": "fixture\n"}
                elif kind == "controller":
                    files = {"controller.json": source}
                elif kind == "security":
                    files = {"context.json": source}
                elif kind == "shared":
                    files = {"publication.json": {"campaign": source}}
                else:
                    files = {"context.json": {"campaign": source, "architecture": kind.split("-")[1]}, "kind": kind}
                artifact = {"id": i, "name": f"{kind}-1", "expired": False, "workflow_run": {
                    "id": run, "head_sha": companion, "repository_id": offline.REPO_ID, "head_repository_id": offline.REPO_ID,
                }}
                self.set_zip(artifact, zipped(files))
                artifacts.append(artifact)
            if run == FULL:
                # Run-scoped artifact pages can contain other attempts, including duplicate names.
                artifacts.extend(artifacts[0] | {"id": ident, "name": "package-preflight-2", "expired": True}
                                 for ident in (999, 1000))
            self.set_inventory(base + "/artifacts", "artifacts", artifacts)

    def set_inventory(self, path, field, rows):
        self.responses[path + "?per_page=100"] = [
            {"total_count": len(rows), field: rows[i:i+3]} for i in range(0, len(rows), 3)
        ] or [{"total_count": 0, field: []}]

    def rows(self, run, field):
        endpoint = f"{BASE}/runs/{run}" + ("/attempts/1" if field == "jobs" else "") + f"/{field}"
        return [row for page in self.responses[endpoint + "?per_page=100"] for row in page[field]]

    def artifact(self, kind):
        return next(row for row in self.rows(FULL, "artifacts") if row["name"] == f"{kind}-1")

    def set_zip(self, row, data):
        row["digest"] = "sha256:" + hashlib.sha256(data).hexdigest()
        self.responses[f"{BASE}/artifacts/{row['id']}/zip"] = data

    def __call__(self, endpoint, path, *, pages=False):
        self.calls.append(endpoint)
        assert pages == endpoint.endswith("?per_page=100")
        with path.open("xb") as out:
            if endpoint in self.download_error:
                out.write(b"interrupted bytes")
                raise self.download_error[endpoint]
            if endpoint not in self.responses:
                raise collector.ApiError(endpoint, 404)
            data = self.responses[endpoint]
            out.write(data if isinstance(data, bytes) else (json.dumps(data) + "\n").encode())


class CollectionTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.workspace = Path(directory.name)
        self.output = self.workspace / "result"
        self.github = FakeGitHub()
        self.request = collector.Request(FULL, 1, HEAD, p.MAINTENANCE["commit"])

    def collect(self, *, status="archived", issue=None):
        result = collector.acquire(self.request, self.output, get=self.github)
        self.assertEqual(result["status"], status, result)
        self.assertEqual(self.output.exists(), status == "archived")
        if status == "incomplete":
            report = json.loads((Path(result["incomplete"]) / "failure.json").read_bytes())
            self.assertEqual(report, result)
        if issue:
            self.assertIn(issue, result["error"] + " " + str(result["issues"]))
        return result

    def test_acquisition_and_pagination(self):
        result = self.collect()
        self.assertEqual(result["full"]["job_count"], 11)
        self.assertTrue(result["preflight_link_verified"])
        self.assertEqual(result["standalone_preflight"]["attempt"], 1)
        self.assertEqual(len(result["full"]["artifacts"]), 9)
        self.assertEqual(len(result["standalone_preflight"]["artifacts"]), 2)
        self.assertIn("--preflight-run 41", result["offline_replay_command"])
        self.assertEqual(collector.validate(self.output)["manifest_sha256"], result["manifest_sha256"])
        self.assertEqual(len(json.loads((self.output / "artifacts-pages.json").read_bytes())), 4)
        self.assertNotIn(f"{BASE}/artifacts/999/zip", self.github.calls)
        path = "attempt.json"
        self.assertEqual((self.output / path).read_text(), json.dumps(self.github.responses[f"{BASE}/runs/42/attempts/1"]) + "\n")
        self.assertIn("unavailable (HTTP 404)", result["full"]["logs"].values())
        second = collector.acquire(self.request, self.workspace / "again", get=self.github)
        self.assertEqual(second["manifest_sha256"], result["manifest_sha256"])
        (self.output / "job-logs/new.log").write_text("unexpected")
        with self.assertRaisesRegex(ValueError, "manifest mismatch"):
            collector.validate(self.output)
        (self.output / "job-logs/new.log").unlink()
        (self.output / "linked").symlink_to(self.output / "job-logs", target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "unsafe archive entry"):
            collector.validate(self.output)

    def test_incomplete_pagination(self):
        self.github.responses[f"{BASE}/runs/42/artifacts?per_page=100"].pop()
        self.collect(status="incomplete", issue="incomplete artifacts inventory")

    def test_missing_artifact(self):
        rows = self.github.rows(FULL, "artifacts")
        rows.remove(self.github.artifact("controller"))
        self.github.set_inventory(f"{BASE}/runs/42/artifacts", "artifacts", rows)
        self.collect(status="incomplete", issue="missing artifact: controller-1")

    def test_duplicate_artifact(self):
        rows = self.github.rows(FULL, "artifacts")
        rows.append(self.github.artifact("controller") | {"id": 3000})
        self.github.set_inventory(f"{BASE}/runs/42/artifacts", "artifacts", rows)
        self.collect(status="incomplete", issue="duplicate same-attempt artifact")

    def test_expired_artifact(self):
        self.github.artifact("controller")["expired"] = True
        result = self.collect(status="incomplete", issue="expired artifact: controller-1")
        self.assertTrue((Path(result["incomplete"]) / "archives/verdict-1.zip").is_file())

    def test_hash_mismatch(self):
        self.github.artifact("controller")["digest"] = "sha256:" + "0" * 64
        result = self.collect(status="incomplete", issue="archive SHA-256 mismatch")
        self.assertTrue((Path(result["incomplete"]) / "archives/controller-1.zip.part").is_file())

    def test_transient_download_failure_leaves_partial_and_collects_other_evidence(self):
        endpoint = f"{BASE}/artifacts/{self.github.artifact('controller')['id']}/zip"
        self.github.download_error[endpoint] = collector.ApiError(endpoint, 502)
        result = self.collect(status="incomplete", issue="HTTP 502")
        incomplete = Path(result["incomplete"])
        self.assertEqual((incomplete / "archives/controller-1.zip.part").read_bytes(), b"interrupted bytes")
        self.assertTrue((incomplete / "standalone-preflight/workflow-logs.zip").is_file())

    def test_wrong_attempt_or_campaign(self):
        for target, change, issue in (
            ("attempt", {"run_attempt": 2}, "wrong attempt identity"),
            ("attempt", {"head_sha": "0" * 40}, "wrong attempt identity"),
            ("job", {"run_attempt": 2}, "wrong job identity"),
            ("artifact", {"id": 40}, "wrong artifact run"),
        ):
            with self.subTest(target=target, change=change):
                self.github = FakeGitHub()
                row = {"attempt": self.github.responses[f"{BASE}/runs/42/attempts/1"],
                       "job": self.github.rows(FULL, "jobs")[0],
                       "artifact": self.github.artifact("controller")["workflow_run"]}[target]
                row.update(change)
                self.collect(status="incomplete", issue=issue)

    def test_same_attempt_name_does_not_override_zip_identity(self):
        self.github.set_zip(self.github.artifact("controller"), zipped({"controller.json": {
            "run_id": FULL, "attempt": 2, "ci_commit": HEAD, "companion_repository": p.COMPANION, "source": p.MAINTENANCE,
        }}))
        self.collect(status="incomplete", issue="wrong campaign identity")

    def test_wrong_source_and_preflight(self):
        self.request = collector.Request(FULL, 1, HEAD, "0" * 40, preflight_run=40)
        result = self.collect(status="incomplete", issue="wrong Sleet source identity")
        self.assertIn("wrong standalone preflight run ID", str(result["issues"]))

    def test_existing_destination_and_concurrent_destination(self):
        self.output.symlink_to(self.workspace / "missing")
        with self.assertRaisesRegex(ValueError, "output already exists"):
            self.collect()
        self.assertEqual(self.github.calls, [])
        self.output.unlink()
        original = collector.publish

        def concurrent(staging, dest):
            dest.mkdir()
            original(staging, dest)

        with patch.object(collector, "publish", concurrent):
            result = collector.acquire(self.request, self.output, get=self.github)
        self.assertEqual(result["status"], "incomplete")
        self.assertEqual(list(self.output.iterdir()), [])

    def test_interrupted_download_and_safe_recovery(self):
        broken = f"{BASE}/artifacts/{self.github.artifact('native-amd64')['id']}/zip"
        reused = f"{BASE}/artifacts/{self.github.artifact('controller')['id']}/zip"
        redownloaded = f"{BASE}/artifacts/{self.github.artifact('native-arm64')['id']}/zip"
        self.github.download_error[broken] = KeyboardInterrupt()
        result = self.collect(status="incomplete", issue="KeyboardInterrupt")
        incomplete = Path(result["incomplete"])
        # A hard kill cannot write a report, and corrupt files are never trusted for recovery.
        (incomplete / "failure.json").unlink()
        corrupt = incomplete / "archives/native-arm64-1.zip"
        corrupt.write_bytes(b"not the original")
        saved = collector.manifest(incomplete)
        self.github.download_error.clear()
        self.github.calls.clear()
        self.github.artifact("controller")["expired"] = True
        recovered = collector.recover(incomplete, self.output, get=self.github)
        self.assertEqual(recovered["status"], "archived", recovered)
        self.assertIn(broken, self.github.calls)
        self.assertIn(redownloaded, self.github.calls)
        self.assertNotIn(reused, self.github.calls)
        self.assertEqual(saved, collector.manifest(incomplete))
        with self.assertRaisesRegex(ValueError, "outside existing evidence"):
            collector.recover(incomplete, self.output / "nested", get=self.github)
        with self.assertRaisesRegex(ValueError, "requires a local incomplete"):
            collector.recover(self.output, self.workspace / "different", get=self.github)

    def test_failed_and_cancelled_attempts_are_archived_without_replay_claim(self):
        for conclusion in ("failure", "cancelled"):
            with self.subTest(conclusion=conclusion):
                self.github = FakeGitHub()
                self.output = self.workspace / conclusion
                self.github.responses[f"{BASE}/runs/42/attempts/1"]["conclusion"] = conclusion
                for job in self.github.rows(FULL, "jobs"):
                    job.update(conclusion="skipped" if job["name"] in offline.SKIPPED_JOBS else conclusion, steps=[])
                rows = []
                if conclusion == "failure":
                    row = self.github.artifact("verdict")
                    self.github.set_zip(row, zipped({"rejection.json": {"campaign": self.github.full_report["campaign"]},
                                                     "verification.log": "rejected\n"}))
                    rows.append(row)
                self.github.set_inventory(f"{BASE}/runs/42/artifacts", "artifacts", rows)
                result = self.collect()
                self.assertEqual(result["full"]["hosted_conclusion"], conclusion)
                self.assertEqual(len(result["full"]["artifacts"]), len(rows))
                self.assertIsNone(result["source"])
                self.assertIsNone(result["offline_replay_command"])

    def test_gh_transport_is_noninteractive_get_and_does_not_save_stderr(self):
        path = self.workspace / "body"
        with patch.object(collector.subprocess, "run", return_value=subprocess.CompletedProcess(
            [], 1, stderr=b"gh: HTTP 410 (do not record credentials or signed URLs)"
        )) as run:
            with self.assertRaisesRegex(collector.ApiError, r"^GET .*: HTTP 410$"):
                collector.github_get("some/endpoint", path, pages=True)
            self.assertEqual(run.call_args.args[0], ["gh", "api", "--hostname", "github.com", "--method", "GET",
                                                    "some/endpoint", "--paginate", "--slurp"])
            self.assertEqual(run.call_args.kwargs["env"]["GH_PROMPT_DISABLED"], "1")
        self.assertEqual(path.read_bytes(), b"")


class ReplayCompatibilityTests(unittest.TestCase):
    def test_replay_of_collected_synthetic_evidence(self):
        fixture = offline_tests.OfflineArchiveTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        gh = FakeGitHub(fixture.head)
        endpoint = f"{BASE}/runs/42/attempts/1"
        gh.responses[endpoint] = json.loads((fixture.evidence / "attempt.json").read_bytes())
        gh.set_inventory(endpoint + "/jobs", "jobs", json.loads((fixture.evidence / "jobs.json").read_bytes())["jobs"])
        for row in gh.rows(FULL, "artifacts"):
            if row["name"].endswith("-1"):
                gh.set_zip(row, (fixture.archives / (row["name"] + ".zip")).read_bytes())
        dest = fixture.workspace / "collected"
        report = collector.acquire(collector.Request(FULL, 1, fixture.head, p.MAINTENANCE["commit"]), dest, get=gh)
        self.assertEqual(report["status"], "archived", report)
        result = subprocess.run([sys.executable, str(REPO / "scripts/verify_archive.py"), str(dest),
                                 "--run", str(FULL), "--attempt", "1", "--companion", fixture.head,
                                 "--source", p.MAINTENANCE["commit"], "--tree", report["source"]["tree"],
                                 "--preflight-run", str(PREFLIGHT), "--companion-repo", str(fixture.companion)],
                                text=True, capture_output=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        outputs = json.loads(result.stdout)["outputs"]
        self.assertEqual(set(outputs), set(offline.OUTPUTS))
        self.assertTrue(all(row["byte_identical"] for row in outputs.values()))