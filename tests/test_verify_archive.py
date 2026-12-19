"""Exercise the offline CLI with the real verifier and synthetic hosted evidence."""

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
import unittest
import warnings
import zipfile

from test_qualification import EvidenceFixture, REPO, harness_fixture
import provenance as p
import verify_archive as archive


class OfflineArchiveTests(EvidenceFixture, unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.workspace = Path(temp.name)
        self.companion = self.workspace / "companion"
        scripts = self.companion / "scripts"
        shutil.copytree(REPO / "scripts", scripts, ignore=shutil.ignore_patterns("__pycache__"))
        # Freeze the existing verifier with fixture-specific harness identities only.
        verifier = scripts / "profiles.py"
        text = verifier.read_text()
        for name, digest in harness_fixture()[2].items():
            text, count = re.subn(rf'\b{name.lower()}="[a-f0-9]+"', f'{name.lower()}="{digest}"', text)
            self.assertEqual(count, 1)
        verifier.write_text(text)
        p.git(self.companion, "init", "-q")
        p.git(self.companion, "add", "scripts")
        p.git(self.companion, "-c", "user.name=CI Test", "-c", "user.email=test@example.invalid", "commit", "-qm", "fixture")
        self.head = p.git(self.companion, "rev-parse", "HEAD").decode().strip()
        super().setUp()
        hosted = self.workspace / "hosted"
        hosted.mkdir()
        shutil.copytree(scripts, hosted / "scripts")
        for kind in archive.ARTIFACTS[:-1]:
            shutil.copytree(self.root / kind, hosted / "aggregate" / f"{kind}-1")
        env = {"GITHUB_REPOSITORY": archive.REPO, "GITHUB_SHA": self.head, "GITHUB_RUN_ID": "42",
               "GITHUB_RUN_ATTEMPT": "1", "ATTEMPT": "1", "PACKAGE_PREFLIGHT_RUN": "41",
               "DOWNLOAD_RESULT": "success", **dict.fromkeys(archive.JOB_GROUPS, "success")}
        expected = subprocess.run(["bash", "scripts/verify_campaign.sh"], cwd=hosted, capture_output=True,
                                  env=os.environ | env, text=True)
        self.assertEqual(expected.returncode, 0, expected.stdout + expected.stderr)
        # A mutable worktree must not be the source of the replayed verifier.
        (scripts / "verify_campaign.sh").write_text("exit 77\n")

        self.evidence = self.workspace / "archive"
        self.archives = self.evidence / "archives"
        self.archives.mkdir(parents=True)
        repository = {"id": archive.REPO_ID, "full_name": archive.REPO}
        p.write_json(self.evidence / "attempt.json", {
            "id": 42, "run_attempt": 1, "head_sha": self.head, "workflow_id": archive.WORKFLOW_ID,
            "path": archive.WORKFLOW, "event": "workflow_dispatch", "status": "completed", "conclusion": "success",
            "repository": repository, "head_repository": repository,
        })
        job_names = [n for group in archive.JOB_GROUPS.values() for n in group]
        jobs = [{"name": name, "id": i, "run_id": 42, "run_attempt": 1, "head_sha": self.head,
                 "status": "completed", "conclusion": "skipped" if name in archive.SKIPPED_JOBS else "success"}
                for i, name in enumerate([*job_names, *sorted(archive.SKIPPED_JOBS), archive.TERMINAL_JOB], 1)]
        jobs[-1]["steps"] = [{"name": name, "conclusion": "success"} for name in (
            "Run actions/download-artifact@pinned", "Check all evidence and assemble verdict", "Run actions/upload-artifact@pinned")]
        p.write_json(self.evidence / "jobs.json", {"total_count": len(jobs), "jobs": jobs})

        artifacts = []
        for i, kind in enumerate(archive.ARTIFACTS, 1):
            name = f"{kind}-1"
            root = hosted / "verdict" if kind == "verdict" else hosted / "aggregate" / kind
            path = self.archives / f"{name}.zip"
            with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as out:
                for file in sorted(root.rglob("*")):
                    if file.is_file():
                        out.write(file, file.relative_to(root).as_posix())
            artifacts.append({"id": i, "name": name, "digest": self.checksum(path), "workflow_run": {
                "id": 42, "head_sha": self.head, "repository_id": archive.REPO_ID, "head_repository_id": archive.REPO_ID,
            }})
        p.write_json(self.evidence / "artifacts.json", {"total_count": len(artifacts), "artifacts": artifacts})

    def campaign(self):
        return super().campaign() | {"ci_commit": self.head}

    @staticmethod
    def checksum(path):
        return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()

    def edit_json(self, name, edit):
        path = self.evidence / name
        data = p.read_json(path)
        edit(data)
        p.write_json(path, data)

    def update_digest(self, name):
        self.edit_json("artifacts.json", lambda data: next(row for row in data["artifacts"] if row["name"] == name)
                       .update(digest=self.checksum(self.archives / f"{name}.zip")))

    def run_cli(self, *, success=False, stage=None, error=None, **options):
        flags = {"companion-repo": self.companion, "run": 42, "attempt": 1, "companion": self.head,
                 "source": p.MAINTENANCE["commit"], "tree": p.MAINTENANCE["tree"], "preflight-run": 41,
                 "scratch-dir": self.workspace} | options
        result = subprocess.run([sys.executable, str(REPO / "scripts/verify_archive.py"), str(self.evidence),
                                 *(s for key, value in flags.items() for s in (f"--{key}", str(value)))],
                                text=True, capture_output=True, timeout=30)
        self.assertEqual(result.returncode, 0 if success else 1, result.stdout + result.stderr)
        summary = json.loads(result.stdout)
        self.assertEqual(summary["kind"], "offline_archive_replay")
        self.assertEqual(summary["status"], "verified" if success else "failed")
        if stage:
            self.assertEqual(summary["stage"], stage, summary)
        if error:
            self.assertIn(error, summary["error"])
        self.assertEqual(list(self.workspace.glob("sleet-archive-*")), [])
        return summary

    def test_valid_replay_preserves_original_evidence(self):
        def snapshot():
            return {file.relative_to(self.evidence): (file.stat().st_mode, file.stat().st_mtime_ns,
                    self.checksum(file) if file.is_file() else None) for file in self.evidence.rglob("*")}

        original = snapshot()
        summary = self.run_cli(success=True, stage="complete")
        self.assertEqual(summary["verifier_exit"], 0)
        self.assertEqual(summary["archived_disposition"], "READY_FOR_INDEPENDENT_REVIEW")
        self.assertEqual(set(summary["verified_archives"]), {f"{kind}-1" for kind in archive.ARTIFACTS})
        self.assertEqual(set(summary["outputs"]), set(archive.OUTPUTS))
        self.assertTrue(all(row["byte_identical"] for row in summary["outputs"].values()))
        self.assertEqual(snapshot(), original)

    def test_missing_archive(self):
        (self.archives / "native-amd64-1.zip").unlink()
        self.run_cli(stage="archives", error="missing=['native-amd64-1.zip']")

    def test_extra_archive(self):
        shutil.copyfile(self.archives / "controller-1.zip", self.archives / "controller-copy.zip")
        self.run_cli(stage="archives", error="unexpected=['controller-copy.zip']")

    def test_duplicate_metadata(self):
        def duplicate(data):
            data["artifacts"][1]["id"] = data["artifacts"][0]["id"]

        self.edit_json("artifacts.json", duplicate)
        self.run_cli(stage="archives", error="duplicate or invalid artifacts ID")

    def test_corrupted_archive(self):
        path = self.archives / "controller-1.zip"
        path.write_bytes(path.read_bytes()[:-8])
        self.run_cli(stage="archives", error="archive SHA-256 mismatch")
        self.update_digest("controller-1")
        self.run_cli(stage="archives", error="not a zip file")

    def test_incorrect_checksums(self):
        for digest, error in (("sha256:" + "f" * 64, "archive SHA-256 mismatch"), ("", "invalid recorded SHA-256")):
            with self.subTest(digest=digest):
                self.edit_json("artifacts.json", lambda data: data["artifacts"][0].update(digest=digest))
                self.run_cli(stage="archives", error=error)

    def test_wrong_expected_run_or_attempt(self):
        self.run_cli(stage="metadata", error="attempt metadata", run=43)
        self.run_cli(stage="metadata", error="attempt metadata", attempt=2)

    def test_wrong_job_attempt(self):
        self.edit_json("jobs.json", lambda data: data["jobs"][0].update(run_attempt=2))
        self.run_cli(stage="metadata", error="wrong job identity")

    def test_terminal_download_must_succeed(self):
        self.edit_json("jobs.json", lambda data: data["jobs"][-1]["steps"][0].update(conclusion="failure"))
        self.run_cli(stage="metadata", error="unsuccessful terminal step: Run actions/download-artifact@")

    def test_wrong_artifact_run(self):
        self.edit_json("artifacts.json", lambda data: data["artifacts"][0]["workflow_run"].update(id=43))
        self.run_cli(stage="archives", error="wrong artifact run")

    def test_wrong_companion_revision(self):
        self.run_cli(stage="metadata", error="attempt metadata", companion="a" * 40)

    def test_frozen_revision_must_exist_locally(self):
        empty = self.workspace / "empty"
        p.git(self.workspace, "init", "-q", str(empty))
        self.run_cli(stage="replay", error="cannot read frozen companion revision from local Git", **{"companion-repo": empty})

    def test_wrong_source_identity(self):
        self.run_cli(stage="identity", error="controller source identity mismatch", source="b" * 40)
        self.run_cli(stage="identity", error="controller source identity mismatch", tree="c" * 40)

    def test_wrong_preflight_run_is_rejected_by_frozen_verifier(self):
        summary = self.run_cli(stage="replay", error="frozen verifier exited", **{"preflight-run": 40})
        self.assertNotEqual(summary["verifier_exit"], 0)

    def test_verdict_and_log_mismatch_independently(self):
        path = self.archives / "verdict-1.zip"
        with zipfile.ZipFile(path) as original:
            files = {name: original.read(name) for name in archive.OUTPUTS}
        for changed in files:
            with self.subTest(changed=changed):
                with zipfile.ZipFile(path, "w") as out:
                    for name, data in files.items():
                        out.writestr(name, data + (b"\n" if name == changed else b""))
                self.update_digest("verdict-1")
                summary = self.run_cli(stage="replay", error="replayed verdict or verification log differs")
                self.assertFalse(summary["outputs"][changed]["byte_identical"])

    def test_unsafe_members_and_duplicate_paths(self):
        link = zipfile.ZipInfo("link")
        link.create_system = 3
        link.external_attr = (stat.S_IFLNK | 0o777) << 16
        name = "controller-1"
        path = self.archives / f"{name}.zip"
        original = path.read_bytes()
        for member, error in (("../../escaped", "unsafe ZIP member"), ("/absolute", "unsafe ZIP member"),
                              ("D:\\file", "unsafe ZIP member"), (link, "unsafe ZIP member"),
                              ("controller.json/child", "conflicting ZIP member"), ("CONTROLLER.JSON", "conflicting ZIP member"),
                              ("controller.json", "duplicate ZIP member")):
            with self.subTest(member=member):
                path.write_bytes(original)
                with zipfile.ZipFile(path, "a") as out, warnings.catch_warnings():
                    warnings.filterwarnings("ignore", message="Duplicate name:")
                    out.writestr(member, "../../escaped")
                self.update_digest(name)
                self.run_cli(stage="archives", error=error)
        self.assertFalse((self.workspace / "escaped").exists())

    def test_scratch_must_not_be_in_evidence(self):
        self.run_cli(stage="archives", error="outside the archived evidence", **{"scratch-dir": self.evidence})