import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import provenance as p
import verdict as v


class ControllerTests(unittest.TestCase):
    def test_rejects_untrusted_request_before_io(self):
        with patch.object(p, "fetch") as fetch:
            for bad in ("bugfixes", "a" * 39, "f" * 40 + "\n", "$(touch /tmp/example)"):
                with self.subTest(bad=bad), self.assertRaises(ValueError):
                    p.resolve(bad)
            fetch.assert_not_called()

    def test_wrong_checkout_identity_and_dirty_lock(self):
        with tempfile.TemporaryDirectory() as directory:
            checkout = Path(directory)
            subprocess.run(["git", "init", "-q", directory], check=True)
            (checkout / "Cargo.lock").write_text("version = 4\n")
            p.git(checkout, "add", "Cargo.lock")
            p.git(checkout, "-c", "user.name=CI Test", "-c", "user.email=test@example.invalid",
                  "commit", "-qm", "fixture")
            p.git(checkout, "checkout", "-q", "--detach", "HEAD")
            good = p.identity(checkout)
            p.clean_checkout(checkout, good)
            for key, size in (("commit", 40), ("tree", 40), ("lock_sha256", 64)):
                with self.subTest(key=key), self.assertRaisesRegex(ValueError, "identity|mismatch"):
                    p.clean_checkout(checkout, good | {key: "0" * size})
            (checkout / "Cargo.lock").write_text("version = 3\n")
            with self.assertRaisesRegex(ValueError, "tracked source changed"):
                p.clean_checkout(checkout, good)

    def test_controller_rejects_different_gitlab_object(self):
        with patch.object(p, "fetch", side_effect=lambda path, *args: path), patch.object(
            p, "identity", side_effect=[p.INITIAL, p.INITIAL | {"tree": "a" * 40}]
        ):
            with self.assertRaisesRegex(ValueError, "GitHub/GitLab"):
                p.resolve(p.INITIAL["commit"])


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.out = self.root / "verdict"
        self.context = {"companion_repository": p.COMPANION, "ci_commit": "1" * 40, "run_id": 42, "attempt": 1}
        self.ctl = self.context | {
            "source_repository": p.GITHUB, "authoritative_repository": p.GITLAB, "source": p.INITIAL,
            "remote_sources": {p.GITHUB: p.INITIAL, p.GITLAB: p.INITIAL}, "requested_ref": p.INITIAL["commit"],
            "schema": {"commit": p.SCHEMA_REF, "files": p.SCHEMA_FILES},
            "harness": {"index": p.HARNESS_INDEX, "platforms": p.HARNESS_PLATFORMS},
        }
        p.write_json(self.root / "controller/controller.json", self.ctl)
        sec = self.root / "security"
        self.result_files(sec, v.SECURITY)
        p.write_json(sec / "context.json", self.ctl)
        p.write_json(sec / "secrets.json", {"findings": []})
        for name in ("sast", "compose"):
            p.write_json(sec / f"{name}.json", {"paths": {"scanned": ["fixture"]}, "results": [], "errors": []})
        p.write_json(sec / "iac.json", {"Results": [{"Target": "Containerfile"}]})
        for arch, (machine, github_arch) in v.MACHINES.items():
            fixture = self.root / f"native-{arch}"
            self.result_files(fixture, v.NATIVE)
            p.write_json(fixture / "context.json", {"campaign": self.ctl, "architecture": arch,
                         "host_machine": machine, "runner_os": "Linux", "runner_arch": github_arch})
            p.write_json(fixture / "harness.image.json", {"digest": p.HARNESS_PLATFORMS[arch], "architecture": arch})
            p.write_json(fixture / "validation.json", {"meta": {"tier": "exhaustive", "target_url": "ws://sleet:9000",
                         "total": 1, "passed": 1, "failed": 0}, "results": [{"tier": "exhaustive", "passed": True, "actual": "accept"}]})
            p.write_json(fixture / "validation-failures.json", {"results": []})
            suite = ET.Element("testsuite", tests="72", failures="0", errors="0", skipped="0")
            for i in range(72):
                ET.SubElement(suite, "testcase", name=f"case-{i}")
            ET.ElementTree(suite).write(fixture / "junit.xml")
            (fixture / "THIRD_PARTY_LICENSES.html").write_text("fixture license")
            (fixture / "logs/broker.log").write_text("fixture broker log")
            p.write_json(fixture / "trivy-db.json", {"VulnerabilityDB": {"UpdatedAt": "fixture"}})
            p.write_json(fixture / "container-scan.json", {"Results": [{"Target": "fixture"}]})
            for kind in ("builder", "runtime"):
                self.image_files(fixture, kind, arch)

    @staticmethod
    def result_files(root, results):
        (root / "results").mkdir(parents=True)
        (root / "logs").mkdir()
        for name in results:
            (root / "results" / name).write_text("0\n")
            (root / "logs" / f"{name}.log").write_text("fixture")

    @staticmethod
    def image_files(root, kind, arch):
        plat = {"os": "linux", "architecture": arch}
        config = root / f"{kind}.config.json"
        layer = "sha256:" + "b" * 64
        p.write_json(config, plat | {"rootfs": {"diff_ids": [layer]}})
        manifest = root / f"{kind}.manifest.json"
        p.write_json(manifest, {"schemaVersion": 2, "mediaType": v.MANIFEST_MEDIA,
                     "config": {"digest": "sha256:" + p.digest(config.read_bytes()), "size": config.stat().st_size},
                     "layers": [{"digest": layer}]})
        image_digest = "sha256:" + p.digest(manifest.read_bytes())
        p.write_json(root / f"{kind}.image.json", {"digest": image_digest, "platform": plat, "size": manifest.stat().st_size})
        p.write_json(root / f"{kind}.inspect.json", {"Architecture": arch, "schema_files": p.SCHEMA_FILES,
                     "RootFS": {"Layers": [layer]}, "release_sha256": "c" * 64})
        cdx = root / f"{kind}.cdx.json"
        p.write_json(cdx, {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": ["fixture"]})
        p.write_json(root / f"{kind}.sbom.json", {"architecture": arch, "image_digest": image_digest,
                     "sha256": p.digest(cdx.read_bytes()), "components": 1})

    def verify(self):
        return v.verify(self.root, self.out, self.context)

    def test_complete_case(self):
        result = self.verify()
        self.assertEqual(result["architecture"].keys(), v.MACHINES.keys())
        self.assertEqual(len(result["indexes"]["runtime"]["children"]), 2)

    def test_wrong_source_across_jobs(self):
        path = self.root / "native-arm64/context.json"
        evidence = p.read_json(path)
        evidence["campaign"]["source"]["commit"] = "a" * 40
        p.write_json(path, evidence)
        with self.assertRaisesRegex(ValueError, "source identity mismatch"):
            self.verify()

    def test_missing_result(self):
        (self.root / "native-arm64/results/all_features_test").unlink()
        with self.assertRaisesRegex(ValueError, "missing results"):
            self.verify()

    def test_nonzero_audit_and_test_exits(self):
        for name in ("audit", "deny", "test", "all_features_test"):
            with self.subTest(check=name):
                path = self.root / "native-arm64/results" / name
                path.write_text("1")
                with self.assertRaisesRegex(ValueError, f"failing results.*{name}"):
                    self.verify()
                path.write_text("0")

    def test_architecture_missing(self):
        shutil.rmtree(self.root / "native-arm64")
        with self.assertRaisesRegex(ValueError, "missing architecture"):
            self.verify()

    def test_smoke_presented_as_exhaustive(self):
        path = self.root / "native-amd64/validation.json"
        report = p.read_json(path)
        report["meta"]["tier"] = "smoke"
        p.write_json(path, report)
        with self.assertRaisesRegex(ValueError, "not exhaustive"):
            self.verify()
        report["meta"]["tier"] = "exhaustive"
        report["results"][0]["tier"] = "smoke"
        p.write_json(path, report)
        with self.assertRaisesRegex(ValueError, "exhaustive variants absent"):
            self.verify()

    def test_junit_skip_is_not_success(self):
        path = self.root / "native-amd64/junit.xml"
        root = ET.parse(path)
        root.getroot().set("skipped", "1")
        ET.SubElement(root.getroot()[0], "skipped")
        root.write(path)
        with self.assertRaisesRegex(ValueError, "JUnit evidence"):
            self.verify()