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
from image_content import verify_blobs
from package_setup import SETUP_TAG, fixture as setup_fixture
from native_evidence import HEALTH_TEST, PULL, healthcheck
from runtime_evidence import AFTER, BEFORE, FILES, GLIBC, MICRO_ENV, RPM_ARCH, rpm_report
from security_evidence import SAST, SECRET
from shared import KINDS, child_evidence, expected_package, package, qualify_tag

REPO = Path(__file__).resolve().parents[1]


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

    def test_only_exact_maintenance_source_can_transfer(self):
        good = {"source": p.MAINTENANCE, "requested_ref": p.MAINTENANCE["commit"], "runtime_recipe": p.MAINTENANCE_RECIPE,
                "remote_sources": {p.GITHUB: p.MAINTENANCE, p.GITLAB: p.MAINTENANCE}}
        p.publication_source(good)
        for key in ("commit", "tree", "lock_sha256"):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "reviewed maintenance source"):
                p.publication_source(good | {"source": p.MAINTENANCE | {key: "0" * len(p.MAINTENANCE[key])}})
        for changed in ({"source": p.INITIAL}, {"requested_ref": "bugfixes"}, {"remote_sources": {p.GITHUB: p.MAINTENANCE}},
                        {"runtime_recipe": p.MAINTENANCE_RECIPE | {"containerfile_sha256": "0" * 64}}):
            with self.subTest(changed=changed), self.assertRaisesRegex(ValueError, "reviewed maintenance source"):
                p.publication_source(good | changed)


def harness_fixture():
    rows = [{"variant_id": f"type:strategy:{i}", "message_type": "type", "strategy": "strategy",
             "tier": "exhaustive", "expected": "accept" if i < 260 else "reject"} for i in range(8795)]
    suite = ET.Element("testsuite", tests="72", failures="0", errors="0", skipped="0")
    for i in range(72):
        ET.SubElement(suite, "testcase", classname="tests.cert.test_fixture", name=f"case-{i}")
    pins = {"VARIANT_INVENTORY": v.inventory_hash(v.variant_identities(rows)),
            "CERT_INVENTORY": v.inventory_hash(sorted((c.get("classname"), c.get("name")) for c in suite))}
    return rows, suite, pins


class EvidenceFixture:
    def campaign(self):
        return {"companion_repository": p.COMPANION, "ci_commit": "1" * 40, "run_id": 42, "attempt": 1}

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.out = self.root / "verdict"
        self.context = self.campaign()
        p.write_json(self.root / "package-preflight/preflight.json", {
            "campaign": self.context, "operation": "read-full", "passed": True, "standalone_run_id": 41,
            "packages": {kind: {"package": expected_package(kind), "tag": SETUP_TAG,
                                "manifest": setup_fixture("amd64")[1]["digest"], "anonymous_denial": 403} for kind in KINDS},
        })
        self.ctl = self.context | {
            "source_repository": p.GITHUB, "authoritative_repository": p.GITLAB, "source": p.MAINTENANCE,
            "remote_sources": {p.GITHUB: p.MAINTENANCE, p.GITLAB: p.MAINTENANCE}, "requested_ref": p.MAINTENANCE["commit"],
            "runtime_recipe": p.MAINTENANCE_RECIPE,
            "schema": {"commit": p.SCHEMA_REF, "files": p.SCHEMA_FILES},
            "harness": {"index": p.HARNESS_INDEX, "platforms": p.HARNESS_PLATFORMS},
        }
        p.write_json(self.root / "controller/controller.json", self.ctl)
        sec = self.root / "security"
        self.result_files(sec, v.SECURITY | {"sast_raw", "secrets_raw"})
        p.write_json(sec / "context.json", self.ctl)
        p.write_json(sec / "secrets.json", {"findings": []})
        for name in ("sast", "compose"):
            p.write_json(sec / f"{name}.json", {"paths": {"scanned": ["fixture"]}, "results": [], "errors": []})
        p.write_json(sec / "scan-targets.json", {"sast": ["fixture"], "compose": ["fixture"]})
        p.write_json(sec / "iac.json", {"Results": [{"Target": "Containerfile"}]})
        shared = self.root / "shared"
        descriptors = {kind: [] for kind in KINDS}
        rows, suite, pins = harness_fixture()
        for name, value in pins.items():
            patcher = patch.object(v, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        for arch, (machine, github_arch) in v.MACHINES.items():
            fixture = self.root / f"native-{arch}"
            self.result_files(fixture, v.NATIVE)
            p.write_json(fixture / "context.json", {"campaign": self.ctl, "architecture": arch,
                         "host_machine": machine, "runner_os": "Linux", "runner_arch": github_arch})
            pulled = self.root / f"pulled-{arch}"
            self.result_files(pulled, PULL)
            shutil.copyfile(fixture / "context.json", pulled / "context.json")
            p.write_json(fixture / "harness.image.json", {"digest": p.HARNESS_PLATFORMS[arch], "architecture": arch})
            meta = {"tier": "exhaustive", "target_url": "ws://sleet:9000", "config": "/harness/config/sleet.yaml", "failed": 0}
            p.write_json(fixture / "harness.inventory.json", rows)
            p.write_json(fixture / "validation.json", {"meta": meta | {"total": 8795, "passed": 8795},
                         "results": [row | {"passed": True, "actual": row["expected"],
                                             "error_code": None if row["expected"] == "accept" else "Invalid-Message"}
                                     for row in rows]})
            p.write_json(fixture / "validation-failures.json", {"meta": meta | {"total": 0, "passed": 0}, "results": []})
            ET.ElementTree(suite).write(fixture / "junit.xml")
            (fixture / "THIRD_PARTY_LICENSES.html").write_text("fixture license")
            (fixture / "logs/broker.log").write_text("fixture broker log")
            p.write_json(fixture / "trivy-db.json", {"VulnerabilityDB": {"UpdatedAt": "fixture"}})
            for kind in ("builder", "runtime"):
                self.image_files(fixture, kind, arch)
                raw, child, entries = child_evidence(fixture, kind, arch)
                descriptors[kind].append(child)
                inspection = p.read_json(fixture / f"{kind}.inspect.json")
                p.write_json(pulled / f"{kind}.pulled.json", [inspection])
                p.write_json(pulled / f"{kind}.inspect.json", inspection)
                p.write_json(pulled / f"{kind}.selection.json", {"child": child["digest"], "blobs": entries,
                             "config": p.read_json(fixture / f"{kind}.manifest.json")["config"]["digest"], "architecture": arch})
            for name in ("harness.image.json", "harness.inventory.json", "validation.json", "validation-failures.json", "junit.xml"):
                shutil.copyfile(fixture / name, pulled / name)
            (pulled / "logs/broker.log").write_text("fixture broker log")
            (pulled / "harness-schema.sha256").write_text("fixture schema")
            for path in (fixture, pulled):
                (path / "runtime-server.toml").write_text("fixture config")
                p.write_json(path / "runtime-filesystem.json", {key: "a" * 64 for key in FILES})
            self.runtime_rpms(fixture, arch)
        images = {}
        for kind, entries in descriptors.items():
            path = shared / f"{kind}.index.json"
            p.write_json(path, v.manifest_index(entries))
            identity = "sha256:" + p.digest(path.read_bytes())
            images[kind] = {"digest": identity, "children": entries, "repository": f"ghcr.io/{package(kind)}",
                            "tag": qualify_tag(self.ctl), "package": expected_package(kind)}
            for arch in v.MACHINES:
                selection = self.root / f"pulled-{arch}/{kind}.selection.json"
                p.write_json(selection, p.read_json(selection) | {"index": identity})
        p.write_json(shared / "publication.json", {"campaign": self.ctl, "images": images})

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
        p.write_json(config, plat | {"rootfs": {"diff_ids": [layer]},
                     "config": {"Labels": {"org.opencontainers.image.source": p.COMPANION}}})
        manifest = root / f"{kind}.manifest.json"
        p.write_json(manifest, {"schemaVersion": 2, "mediaType": v.MANIFEST_MEDIA,
                     "config": {"digest": "sha256:" + p.digest(config.read_bytes()), "size": config.stat().st_size},
                      "layers": [{"digest": layer, "size": 1}]})
        image_digest = "sha256:" + p.digest(manifest.read_bytes())
        p.write_json(root / f"{kind}.image.json", {"digest": image_digest, "platform": plat, "size": manifest.stat().st_size})
        config_desc = p.read_json(manifest)["config"]
        p.write_json(root / f"{kind}.content.json", {"manifest_digest": image_digest, "platform": arch,
                     "pulled_config_id": config_desc["digest"], "blobs": [config_desc, {"digest": layer, "size": 1}]})
        runtime_config = {"Env": sorted(MICRO_ENV), "User": "1000", "WorkingDir": "/opt/sleet", "Entrypoint": ["sleet"],
                          "Healthcheck": {"Test": HEALTH_TEST, "Interval": 10_000_000_000, "Timeout": 3_000_000_000, "Retries": 3}}
        p.write_json(root / f"{kind}.inspect.json", {"Architecture": arch, "schema_files": p.SCHEMA_FILES,
                     "Os": "linux", "Id": config_desc["digest"], "RootFS": {"Layers": [layer]},
                      "release_sha256": "c" * 64, "config": runtime_config if kind == "runtime" else {}})
        cdx = root / f"{kind}.cdx.json"
        p.write_json(cdx, {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": ["fixture"]})
        p.write_json(root / f"{kind}.sbom.json", {"architecture": arch, "image_digest": image_digest,
                     "sha256": p.digest(cdx.read_bytes()), "components": 1})

    @staticmethod
    def runtime_rpms(path, arch):
        machine = RPM_ARCH[arch]
        before = {"almalinux-release": ("0:10.3-15.el10", machine), "gpg-pubkey": ("0:c2a1e572-668fe8ef", "(none)"),
                  **{pkg: (BEFORE, machine) for pkg in GLIBC}}
        after = before | {pkg: (AFTER, machine) for pkg in GLIBC}
        (path / "logs/runtime_build.log").write_text("\n".join(
            f"Runtime RPM inventory {phase} update:\n" + "".join(f"{n}\t{v}\t{a}\n" for n, (v, a) in sorted(rows.items()))
            for phase, rows in (("before", before), ("after", after))))
        ref = f"127.0.0.1:5500/sleet/runtime@{p.read_json(path / 'runtime.image.json')['digest']}"
        packages = []
        for name, (evr, rpmarch) in after.items():
            version, release = evr.removeprefix("0:").split("-", 1)
            packages.append({"Name": name, "Version": version, "Release": release, "AnalyzedBy": "rpm",
                             "Arch": "None" if rpmarch == "(none)" else rpmarch})
        p.write_json(path / "container-scan.json", {"ArtifactName": ref, "Metadata": {"OS": {"Family": "alma", "Name": "10.3"},
                     "ImageID": p.read_json(path / "runtime.manifest.json")["config"]["digest"], "RepoDigests": [ref]},
                     "Results": [{"Type": "alma", "Class": "os-pkgs", "Packages": packages}]})
        p.write_json(path / "runtime-rpms.json", rpm_report(path, arch))

    def verify(self, statuses=None):
        return v.terminal_verdict(self.root, self.out, self.context, ["success"] * 6 if statuses is None else statuses,
                                  standalone_run="41", download_result="success")


class EvidenceTests(EvidenceFixture, unittest.TestCase):
    def test_complete_case(self):
        result = self.verify()
        self.assertEqual(result["architecture"].keys(), v.MACHINES.keys())
        self.assertEqual(len(result["indexes"]["runtime"]["children"]), 2)
        self.assertEqual(result["disposition"], "READY_FOR_INDEPENDENT_REVIEW")
        self.assertEqual(p.read_json(self.out / "verdict.json"), result)
        self.assertFalse((self.out / "rejection.json").exists())
        self.assertEqual(result["architecture"]["arm64"]["harness"]["actual_outcomes"], {"accept": 260, "reject": 8535})

    def test_runtime_rpm_transaction_or_scan_mismatch(self):
        path = self.root / "native-arm64/logs/runtime_build.log"
        snapshot = path.read_text()
        path.write_text(snapshot.replace(f"glibc\t{AFTER}", f"glibc\t{BEFORE}"))
        with self.assertRaisesRegex(ValueError, "unexpected Micro RPM changes"):
            self.verify()
        path.write_text(snapshot)
        scan_path = self.root / "native-arm64/container-scan.json"
        scan = p.read_json(scan_path)
        scan["Results"][0]["Packages"].pop()
        p.write_json(scan_path, scan)
        with self.assertRaisesRegex(ValueError, "scanned runtime RPM inventory differs"):
            self.verify()

    def test_runtime_remediation_evidence_is_required(self):
        path = self.root / "native-arm64/runtime-rpms.json"
        original = p.read_json(path)
        path.unlink()
        with self.assertRaises(FileNotFoundError):
            self.verify()
        p.write_json(path, original)
        path = self.root / "pulled-arm64/runtime-filesystem.json"
        p.write_json(path, p.read_json(path) | {FILES[0]: "b" * 64})
        with self.assertRaisesRegex(ValueError, "pulled Micro filesystem evidence differs"):
            self.verify()

    def test_runtime_scan_child_mismatch(self):
        scan_path = self.root / "native-arm64/container-scan.json"
        p.write_json(scan_path, p.read_json(scan_path) | {"ArtifactName": "unrelated-image"})
        with self.assertRaisesRegex(ValueError, "runtime scan is not bound"):
            self.verify()

    def test_runtime_environment_and_health_timing_are_required(self):
        path = self.root / "native-amd64/runtime.inspect.json"
        original = p.read_json(path)
        config = original["config"]
        changes = ({"Env": ["SLEET_METRICS_PORT=21312"]},
                   {"Healthcheck": config["Healthcheck"] | {"Retries": 1}})
        for change in changes:
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, "runtime environment|health-check timing"):
                p.write_json(path, original | {"config": config | change})
                self.verify()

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
        for name in ("validate", "builder_environment", "audit", "deny", "test", "all_features_test"):
            with self.subTest(check=name):
                path = self.root / "native-arm64/results" / name
                path.write_text("126" if name == "validate" else "1")
                with self.assertRaisesRegex(ValueError, f"failing results.*{name}"):
                    self.verify()
                path.write_text("0")

    def test_architecture_missing(self):
        shutil.rmtree(self.root / "native-arm64")
        with self.assertRaisesRegex(ValueError, "missing architecture"):
            self.verify()

    def test_smoke_presented_as_exhaustive(self):
        path = self.root / "pulled-amd64/validation.json"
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
        path = self.root / "pulled-amd64/junit.xml"
        root = ET.parse(path)
        root.getroot().set("skipped", "1")
        ET.SubElement(root.getroot()[0], "skipped")
        root.write(path)
        with self.assertRaisesRegex(ValueError, "JUnit evidence"):
            self.verify()

    def test_aggregate_count_does_not_hide_duplicate_variant(self):
        path = self.root / "pulled-amd64/validation.json"
        report = p.read_json(path)
        report["results"][-1] = report["results"][0]
        p.write_json(path, report)
        with self.assertRaisesRegex(ValueError, "variants absent, substituted or duplicated"):
            self.verify()

    def test_aggregate_count_does_not_hide_replaced_junit_case(self):
        path = self.root / "pulled-amd64/junit.xml"
        root = ET.parse(path)
        root.getroot()[0].set("name", root.getroot()[1].get("name"))
        root.write(path)
        with self.assertRaisesRegex(ValueError, "JUnit evidence"):
            self.verify()

    def test_unexpected_campaign(self):
        for field, value in (("attempt", 2), ("run_id", 43), ("ci_commit", "e" * 40)):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "wrong CI run"):
                v.verify(self.root, self.out, self.context | {field: value}, ["success"] * 6,
                         standalone_run="41", download_result="success")

    def test_mandatory_job_must_succeed(self):
        self.verify()  # An accepted replay must not survive another replay's rejection.
        for i, name in enumerate(v.MANDATORY_JOBS):
            for result in ("cancelled", "skipped", "failure", "missing"):
                with self.subTest(job=name, result=result):
                    statuses = ["success"] * 6
                    statuses[i] = result
                    with self.assertRaisesRegex(ValueError, "mandatory jobs"):
                        self.verify(statuses)
                    self.assertEqual(p.read_json(self.out / "rejection.json")["mandatory_jobs"][name], result)
                    self.assertFalse((self.out / "verdict.json").exists())

    def test_terminal_report_without_controller_or_download(self):
        (self.root / "controller/controller.json").unlink()
        with self.assertRaisesRegex(ValueError, "mandatory jobs"):
            self.verify(["success", "skipped", "skipped", "skipped", "skipped", "skipped"])
        self.assertIn("mandatory jobs", p.read_json(self.out / "rejection.json")["error"])
        with self.assertRaises(FileNotFoundError):
            self.verify()
        self.assertIn("controller.json", p.read_json(self.out / "rejection.json")["error"])
        with self.assertRaisesRegex(ValueError, "artifact download"):
            v.terminal_verdict(self.root, self.out, self.context, ["success"] * 6,
                               standalone_run="41", download_result="failure")
        self.assertEqual(p.read_json(self.out / "rejection.json")["artifact_download"], "failure")
        self.assertFalse((self.out / "verdict.json").exists())

    def test_missing_or_changed_package_preflight_rejected(self):
        path = self.root / "package-preflight/preflight.json"
        data = p.read_json(path)
        path.unlink()
        with self.assertRaises(FileNotFoundError):
            self.verify()
        for change in ({"campaign": self.context | {"attempt": 2}}, {"passed": False}, {"standalone_run_id": None},
                       {"standalone_run_id": 40},
                       {"packages": {"builder": data["packages"]["builder"]}}):
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, "package preflight"):
                p.write_json(path, data | change)
                self.verify()
        data["packages"]["builder"]["package"]["visibility"] = "public"
        p.write_json(path, data)
        with self.assertRaisesRegex(ValueError, "invalid package preflight"):
            self.verify()
        self.assertFalse((self.out / "verdict.json").exists())

    def test_scanner_failure_and_missing_or_partial_scan(self):
        sec = self.root / "security"
        status = sec / "results/sast_raw"
        status.write_text("2")
        with self.assertRaisesRegex(ValueError, "scanner error"):
            self.verify()
        status.unlink()
        with self.assertRaisesRegex(ValueError, "missing results"):
            self.verify()
        status.write_text("0")
        report = sec / "sast.json"
        original = p.read_json(report)
        p.write_json(report, original | {"errors": [{"type": "PartialParsing"}]})
        with self.assertRaisesRegex(ValueError, "partial parsing"):
            self.verify()
        p.write_json(report, original | {"paths": {"scanned": []}})
        with self.assertRaisesRegex(ValueError, "missing or unexpected scanned paths"):
            self.verify()

    def test_only_exact_known_findings_are_review_candidates(self):
        sec = self.root / "security"
        report = p.read_json(sec / "sast.json")
        check_id, file, start, start_col, end, end_col = SAST
        finding = {"check_id": check_id, "path": file, "start": {"line": start, "col": start_col},
                   "end": {"line": end, "col": end_col}}
        p.write_json(sec / "sast.json", report | {"results": [finding]})
        (sec / "results/sast_raw").write_text("1")
        secret = dict(zip(("RuleID", "File", "StartLine", "EndLine", "Commit"), SECRET, strict=True))
        p.write_json(sec / "secrets.json", {"findings": [secret]})
        (sec / "results/secrets_raw").write_text("1")
        self.assertEqual(self.verify()["security"]["accepted_exact_source_false_positives"], ["sast", "secrets"])
        p.write_json(sec / "secrets.json", {"findings": [secret, secret | {"Commit": "f" * 40}]})
        with self.assertRaisesRegex(ValueError, "new, unrelated or duplicate findings"):
            self.verify()

    def test_child_content_evidence_mismatch(self):
        path = self.root / "native-arm64/runtime.content.json"
        p.write_json(path, p.read_json(path) | {"pulled_config_id": "sha256:" + "f" * 64})
        with self.assertRaisesRegex(ValueError, "mismatched child content"):
            self.verify()

    def test_missing_shared_index_or_pull(self):
        index = self.root / "shared/builder.index.json"
        snapshot = index.read_bytes()
        index.unlink()
        with self.assertRaises(FileNotFoundError):
            self.verify()
        index.write_bytes(snapshot)
        shutil.rmtree(self.root / "pulled-arm64")
        with self.assertRaises(FileNotFoundError):
            self.verify()

    def test_replaced_shared_platform_or_child(self):
        path = self.root / "shared/runtime.index.json"
        original = path.read_bytes()
        for key, value in (("platform", {"os": "linux", "architecture": "ppc64le"}), ("digest", "sha256:" + "f" * 64)):
            path.write_bytes(original)
            index = p.read_json(path)
            index["manifests"][0][key] = value
            p.write_json(path, index)
            with self.assertRaisesRegex(ValueError, "shared index child mismatch"):
                self.verify()

    def test_pull_selection_and_layer_content(self):
        path = self.root / "pulled-arm64/runtime.selection.json"
        selection = p.read_json(path)
        for key, value in (("child", "sha256:" + "f" * 64), ("blobs", selection["blobs"][:-1])):
            p.write_json(path, selection | {key: value})
            with self.assertRaisesRegex(ValueError, "manifest selection mismatch"):
                self.verify()
        p.write_json(path, selection)
        pulled = path.with_name("runtime.pulled.json")
        info, = p.read_json(pulled)
        p.write_json(pulled, [info | {"Id": "f" * 64}])
        with self.assertRaisesRegex(ValueError, "selected child config"):
            self.verify()

    def test_runtime_health_and_sbom_mismatch(self):
        for prefix in ("native", "pulled"):
            path = self.root / f"{prefix}-amd64/runtime.inspect.json"
            info = p.read_json(path)
            info["config"]["Healthcheck"]["Test"] = ["NONE"]
            p.write_json(path, info)
        with self.assertRaisesRegex(ValueError, "runtime health metadata"):
            self.verify()
        path = self.root / "native-amd64/builder.sbom.json"
        p.write_json(path, p.read_json(path) | {"image_digest": "sha256:" + "f" * 64})
        with self.assertRaisesRegex(ValueError, "wrong SBOM binding"):
            self.verify()


class InfrastructureTests(unittest.TestCase):
    def test_podman_healthcheck_representations(self):
        for info in ({"Config": {}, "HealthCheck": {"Test": HEALTH_TEST}},
                     {"Config": {}, "Healthcheck": {"Test": HEALTH_TEST}},
                     {"Config": {"Healthcheck": {"Test": HEALTH_TEST}}}):
            with self.subTest(info=info):
                self.assertEqual(healthcheck(info)["Test"], HEALTH_TEST)

    def test_healthcheck_absent_wrong_or_conflicting(self):
        for info in ({"Config": {}}, {"Config": {}, "HealthCheck": {"Test": ["NONE"]}},
                     {"Config": {"Healthcheck": {"Test": HEALTH_TEST}}, "HealthCheck": {"Test": ["NONE"]}}):
            with self.subTest(info=info), self.assertRaisesRegex(ValueError, "healthcheck absent"):
                healthcheck(info)

    def test_workflow_verification_failure_survives_tee(self):
        self.assertIn("run: bash scripts/verify_campaign.sh", (REPO / ".github/workflows/qualify.yml").read_text())
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            (work / "scripts").mkdir()
            (work / "scripts/verdict.py").write_text("print('deliberate rejection')\nraise SystemExit(37)\n")
            result = subprocess.run(["bash", REPO / "scripts/verify_campaign.sh"], cwd=work, capture_output=True,
                                    env=os.environ | {"ATTEMPT": "1", "PACKAGE_RESULT": "success", "RESOLVE_RESULT": "success",
                                      "NATIVE_RESULT": "success", "SECURITY_RESULT": "success",
                                      "PUBLISH_RESULT": "success", "PULL_RESULT": "success"})
            self.assertEqual(result.returncode, 37)
            self.assertIn("deliberate rejection", (work / "verdict/verification.log").read_text())

    def test_terminal_script_rejects_r4_job_outcomes_without_artifacts(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            (work / "scripts").symlink_to(REPO / "scripts", target_is_directory=True)
            result = subprocess.run(["bash", REPO / "scripts/verify_campaign.sh"], cwd=work, capture_output=True,
                                    env=os.environ | {"ATTEMPT": "1", "PACKAGE_RESULT": "success", "RESOLVE_RESULT": "skipped",
                                                      "NATIVE_RESULT": "skipped", "SECURITY_RESULT": "skipped", "PUBLISH_RESULT": "skipped",
                                                      "PULL_RESULT": "skipped", "DOWNLOAD_RESULT": "failure", "PACKAGE_PREFLIGHT_RUN": "41",
                                                      "GITHUB_REPOSITORY": "zackboll/sleet-ci", "GITHUB_SHA": "1" * 40,
                                                      "GITHUB_RUN_ID": "42", "GITHUB_RUN_ATTEMPT": "1"})
            self.assertNotEqual(result.returncode, 0)
            rejection = p.read_json(work / "verdict/rejection.json")
            self.assertEqual(rejection["mandatory_jobs"]["resolve"], "skipped")
            self.assertIn("mandatory jobs", rejection["error"])
            self.assertFalse((work / "verdict/verdict.json").exists())

    def test_content_blob_verification(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            value = p.digest(b"good")
            entry = {"digest": "sha256:" + value, "size": 4}
            manifest = {"config": entry, "layers": [entry]}
            blob = root / "docker/registry/v2/blobs/sha256" / value[:2] / value / "data"
            with self.assertRaisesRegex(ValueError, "missing or truncated blob"):
                verify_blobs(root, manifest)
            blob.parent.mkdir(parents=True)
            blob.write_bytes(b"evil")
            with self.assertRaisesRegex(ValueError, "blob digest mismatch"):
                verify_blobs(root, manifest)
            blob.write_bytes(b"good")
            self.assertEqual(verify_blobs(root, manifest), [entry, entry])