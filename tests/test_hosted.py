"""Exercise the non-publishing route and verify both evidence shapes without runners."""

import copy
from dataclasses import replace
import os
from pathlib import Path
import re
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

import test_local_lifecycle
from test_qualification import REPO, harness_fixture
from test_workflow import routing
import hosted as h
import native_evidence as native
import provenance as p
from profiles import ARCHES, HISTORICAL, PROFILES, STACKED
from runtime_evidence import FILES, GLIBC, RPM_ARCH, rpm_report, sbom_binding
import shared
from source_history import COVERAGE, METHOD, pinned_inventory
from verdict import MANIFEST_MEDIA, image_descriptor, inventory_hash, variant_identities


CAMPAIGN = {"companion_repository": p.COMPANION, "ci_commit": "a" * 40, "ci_tree": "b" * 40,
            "run_id": 712, "attempt": 3}


class HostedConfigurationTests(unittest.TestCase):
    def test_only_manual_main_dispatch_with_minimal_permissions(self):
        workflow_dir = REPO / ".github/workflows"
        for workflow in workflow_dir.glob("*.yml"):
            text = workflow.read_text()
            self.assertRegex(text, r"\non:\n  workflow_dispatch:\n")
            self.assertEqual(re.findall(r"^  ([\w-]+):", text.partition("\non:\n")[2].partition("\n\n")[0], re.M),
                             ["workflow_dispatch"], workflow.name)
        text = (workflow_dir / "qualify-native.yml").read_text()
        graph = routing(text)
        self.assertEqual(set(graph), {"native", "verdict"})
        self.assertEqual(graph["verdict"][0], ("native",))
        for _, condition in graph.values():
            for gate in ("github.repository == 'zackboll/sleet-ci'", "github.event_name == 'workflow_dispatch'",
                         "github.ref == 'refs/heads/main'"):
                self.assertIn(gate, condition)
        self.assertRegex(text, r"(?m)^permissions:\n  contents: read\n\n")
        self.assertEqual(text.count("permissions:"), 1)
        self.assertEqual(set(re.findall(r"- arch: (\S+)\n +runner: (\S+)", text)),
                         {("amd64", "ubuntu-24.04"), ("arm64", "ubuntu-24.04-arm")})
        self.assertNotRegex(text, r"packages:|secrets\.|github\.token|continue-on-error:|actions/cache|self-hosted|qemu|shared\.py|push:")
        self.assertEqual(set(re.findall(r"uses: (actions/[\w-]+)@[0-9a-f]{40}", text)),
                         {"actions/checkout", "actions/upload-artifact", "actions/download-artifact"})
        self.assertEqual(text.count("persist-credentials: false"), 2)
        self.assertIn("needs.native.result", text)
        self.assertIn("steps.download.outcome", text)
        self.assertIn("fail-fast: false", text)
        self.assertRegex(text, r"Preserve allowlisted attempt evidence \(no image layers\)\n +if: \$\{\{ !cancelled\(\) \}\}")

    def test_loopback_only_push_and_no_workflow_image_upload(self):
        native_text = (REPO / "scripts/native.sh").read_text()
        self.assertEqual(native_text.count("podman push"), 1)
        self.assertIn("registry=127.0.0.1:5500", native_text)
        self.assertIn('-p "$registry:5000"', native_text)
        self.assertIn('"docker://$registry/sleet/$kind:qualification"', native_text)
        driver = (REPO / "scripts/hosted_native.sh").read_text()
        self.assertRegex(driver, r'--root "\$SLEET_LOCAL_ISOLATED_STORE" --runroot "\$SLEET_ISOLATED_RUNROOT"')
        self.assertNotRegex(driver, r"docker (?:login|push)|podman (?:login|push)|GHCR_TOKEN|shared\.py|image save")
        self.assertTrue(h.PROFILE.nonpublishing_hosted)
        with patch.object(shared, "Registry") as registry, patch.object(p, "fetch") as fetch:
            ctl = p.hosted_controller(CAMPAIGN)
            for operation, args in ((shared.publish, (None, None, None)), (shared.pull, ("arm64", None, None, None))):
                with self.assertRaisesRegex(ValueError, "only the reviewed maintenance"):
                    operation(ctl, *args)
            with self.assertRaisesRegex(ValueError, "unsupported hosted source"):
                p.resolve(h.PROFILE.source.commit)
            registry.assert_not_called()
            fetch.assert_not_called()

    def test_preflight_rejects_unreviewed_source_and_wrong_event_before_fetch(self):
        with patch.object(h, "git") as git:
            with self.assertRaises(ValueError):
                h.prepare(REPO, "a" * 40)
            with patch.dict(os.environ, {"GITHUB_EVENT_NAME": "pull_request", "GITHUB_REF": "refs/heads/main"}):
                with self.assertRaisesRegex(ValueError, "explicit dispatch"):
                    h.prepare(REPO, h.PROFILE.source.commit)
            git.assert_not_called()

    def test_renaming_local_profile_cannot_make_a_hosted_controller(self):
        ctl = p.hosted_controller(CAMPAIGN)
        self.assertEqual(p.qualification_profile(ctl).id, STACKED)
        for key in ("source", "baseline", "harness", "schema", "runtime_recipe", "remote_sources"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                p.qualification_profile(ctl | {key: {}})
        with self.assertRaises(ValueError):
            p.qualification_profile(p.local_controller() | {"profile": STACKED})

    def test_independent_cpu_and_podman_checks_reject_runner_label_alone(self):
        env = {"RUNNER_ARCH": "ARM64", "RUNNER_OS": "Linux", "RUNNER_TEMP": "/tmp/job",
               "SLEET_LOCAL_ISOLATED_STORE": "/tmp/job/graph", "SLEET_ISOLATED_RUNROOT": "/tmp/job/run"}
        with patch.dict(os.environ, env), patch.object(h.platform, "machine", return_value="aarch64"), \
                patch.object(h.os, "getuid", return_value=1001), patch.object(h.Path, "read_text") as cpu, \
                patch.object(h.subprocess, "check_output") as info:
            info.return_value = "arm64 true netavark /tmp/job/graph /tmp/job/run\n"
            cpu.return_value = "CPU architecture\t: 8\n"
            self.assertEqual(h.native_host("arm64")["cpu_architecture"], "arm64")
            cpu.return_value = "vendor_id : GenuineIntel\n"
            with self.assertRaisesRegex(ValueError, "physical CPU"):
                h.native_host("arm64")
            info.return_value = "arm64 true netavark /not/disposable /tmp/job/run\n"
            with self.assertRaisesRegex(ValueError, "disposable rootless"):
                h.native_host("arm64")


class HostedEvidenceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.ctl = p.hosted_controller(CAMPAIGN)
        self.archives = self.root / "aggregate"
        self.archives.mkdir()

    @staticmethod
    def statuses(path, gates):
        for name in gates:
            h.write_text(path / "results" / name, "0\n")
            h.write_text(path / "logs" / f"{name}.log", "")

    @staticmethod
    def write_image(build, kind, arch, config, manifest, inspection, bom):
        cfg = build / f"{kind}.config.json"
        p.write_json(cfg, config)
        config_id = "sha256:" + p.digest(cfg.read_bytes())
        manifest = manifest | {"config": {"digest": config_id, "size": cfg.stat().st_size}}
        mf = build / f"{kind}.manifest.json"
        p.write_json(mf, manifest)
        child = "sha256:" + p.digest(mf.read_bytes())
        p.write_json(build / f"{kind}.inspect.json", inspection | {"Id": config_id.removeprefix("sha256:")})
        p.write_json(build / f"{kind}.image.json", {"digest": child, "local_id": config_id, "mediaType": MANIFEST_MEDIA,
                     "size": mf.stat().st_size, "platform": {"architecture": arch, "os": "linux"}})
        p.write_json(build / f"{kind}.content.json", {"manifest_digest": child, "pulled_config_id": config_id,
                     "platform": arch, "blobs": [manifest["config"], *manifest["layers"]]})
        bom["metadata"] = {"component": {"type": "container", "name": f"127.0.0.1:5500/sleet/{kind}", "version": child}}
        p.write_json(build / f"{kind}.cdx.json", bom)
        p.write_json(build / f"{kind}.sbom.json", sbom_binding(build, kind, arch, child, h.PROFILE))

    def builder_fixture(self, build, arch):
        # From the reviewed builder recipe; do not derive expected values from the verifier.
        env = ["LANG=C.UTF-8", "PATH=/usr/local/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
               "RUSTUP_HOME=/usr/local/rustup", "CARGO_HOME=/usr/local/cargo", "CARGO_INCREMENTAL=0",
               "CARGO_TARGET_DIR=/build/target", "CARGO_PROFILE_DEV_DEBUG=0", "CARGO_PROFILE_TEST_DEBUG=0",
               "SLEET_SCHEMA_PATH=/build/spec/002.5.0/UCI_MessageDefinitions_v2_5_0.xsd"]
        startup = {"WorkingDir": "/build", "Cmd": ["/bin/bash"], "Env": env,
                   "Labels": {"org.opencontainers.image.source": "https://github.com/zackboll/sleet-ci"}}
        layers = ["sha256:" + p.digest(f"{arch} builder base layer".encode()),
                  "sha256:" + p.digest(f"{arch} builder output layer".encode())]
        config = {"architecture": arch, "os": "linux", "config": startup | {"User": "", "Entrypoint": []},
                  "rootfs": {"type": "layers", "diff_ids": layers}}
        inspection = {"Architecture": arch, "Os": "linux", "RootFS": {"Type": "layers", "Layers": layers},
                      "config": startup, "schema_files": p.SCHEMA_FILES, "release_sha256": "c" * 64}
        manifest = {"schemaVersion": 2, "mediaType": MANIFEST_MEDIA, "layers": [
            {"digest": "sha256:" + p.digest(f"compressed {layer}".encode()), "size": 1000}
            for layer in layers]}
        bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
            {"name": "gcc", "purl": f"pkg:rpm/gcc?arch={RPM_ARCH[arch]}"}]}
        self.write_image(build, "builder", arch, config, manifest, inspection, bom)

    def exported_fixture(self, arch):
        ci = self.root / arch
        build, scan, life = (ci / x for x in ("evidence", "security-evidence", "lifecycle"))
        profile = h.PROFILE
        # Both profiles intentionally share the reviewed recipe and runtime contract.
        info, config, child = test_local_lifecycle.LifecycleBindingTests.fixture(self, build, arch)
        self.statuses(build, h.NATIVE_GATES)
        p.write_json(build / "results.json", dict.fromkeys(h.NATIVE_GATES, 0))
        update = profile.bases[-1]
        p.write_json(build / "base-images.json", {"architecture": arch, "update_index": f"{update.tag}@sha256:{update.index}",
                     "images": [{"ref": base.ref(arch), "id": "a" * 64} for base in profile.bases]})
        self.builder_fixture(build, arch)
        machine = RPM_ARCH[arch]
        before = {"almalinux-release": ["0:10.3-15.el10", machine], "gpg-pubkey": ["0:c2a1e572-668fe8ef", "(none)"],
                  **{pkg: [profile.glibc_before, machine] for pkg in sorted(GLIBC)}}
        after = before | {pkg: [profile.glibc_after, machine] for pkg in GLIBC}
        rpm_rows = lambda inventory: "".join(f"{pkg}\t{evr}\t{rpm_arch}\n" for pkg, (evr, rpm_arch) in inventory.items())
        h.write_text(build / "logs/runtime_build.log", "/etc/pki/rpm-gpg/RPM-GPG-KEY-AlmaLinux-10: OK\n" +
                     "Runtime RPM inventory before update:\n" + rpm_rows(before) + "Updated packages\n" +
                     "Runtime RPM inventory after update:\n" + rpm_rows(after) +
                     f"Verified glibc glibc-common glibc-minimal-langpack updated to {profile.glibc_after} on {machine}\n")
        ref = f"127.0.0.1:5500/sleet/runtime@{child}"
        packages = []
        for pkg, (evr, rpm_arch) in after.items():
            epoch, version_release = evr.split(":", 1)
            version, release = version_release.split("-", 1)
            packages.append({"Name": pkg, "Epoch": int(epoch), "Version": version, "Release": release,
                             "Arch": "None" if rpm_arch == "(none)" else rpm_arch, "AnalyzedBy": "rpm"})
        p.write_json(build / "runtime-filesystem.json", dict.fromkeys(FILES, "b" * 64))
        p.write_json(build / "container-scan.json", {"ArtifactName": ref, "Metadata": {
            "RepoDigests": [ref], "ImageID": config, "OS": {"Family": "alma", "Name": "10.3"}},
            "Results": [{"Class": "os-pkgs", "Type": "alma", "Packages": packages}]})
        p.write_json(build / "runtime-rpms.json", rpm_report(build, arch, profile))
        p.write_json(build / "trivy-db.json", {"VulnerabilityDB": {"Version": 2}})
        h.write_text(build / "logs/advisory_db.log", f"/cargo/advisory-db https://github.com/RustSec/advisory-db.git\n{'a'*40} time\n"
                     f"/cargo/advisory-dbs/db https://github.com/RustSec/advisory-db\n{'a'*40} time\n")
        for name in ("THIRD_PARTY_LICENSES.html", "Sleet-LICENSE", "UCI-LICENSE"):
            h.write_text(build / name, "sample license\n")
        h.write_text(build / "logs/builder_tools.log", "unnecessary-runner-metadata\n")
        h.write_text(ci / "transfer" / "layer.tar", "image bytes must not leave runner")
        h.write_text(ci / ".env", "unused credential")
        self.statuses(scan, h.SECURITY_GATES | h.SECURITY_RAW)
        p.write_json(scan / "context.json", {"campaign": self.ctl, **h.architecture_context(arch)})
        targets = {"sast": ["a.rs"], "compose": ["compose.yaml"]}
        p.write_json(scan / "scan-targets.json", targets)
        for key, name in (("sast", "sast"), ("compose", "compose")):
            p.write_json(scan / f"{name}.json", {"paths": {"scanned": targets[key]}, "errors": [], "results": [],
                         "private": "scanner details omitted"})
        p.write_json(scan / "secrets.json", {"findings": []})
        # Fixture only: the source-history tests exercise actual patch capture
        # in synthetic repositories. The archive test never needs Sleet objects.
        inventory = pinned_inventory(profile)
        observed = [{"commit": commit, "from": edge["parent"] if len(row["patches"]) > 1 else None,
                     **{k: v for k, v in edge.items() if k != "parent"}}
                    for commit, row in inventory["commits"].items() for edge in row["patches"] if edge["files"]]
        p.write_json(scan / COVERAGE, {"method": METHOD, "context": p.read_json(scan / "context.json"), "observed": observed,
                                      "scanner": {"version": "8.30.0", "exit": 0, "summary": {"commits": [15],
                                                  "bytes": [3136681], "finding_totals": [0], "diagnostics": 0},
                                                  "report_sha256": p.digest((scan / "secrets.json").read_bytes())}})
        p.write_json(scan / "iac.json", {"SchemaVersion": 2, "Results": [{"Target": "Containerfile", "Type": "dockerfile",
                     "MisconfSummary": {"Successes": 1, "Failures": 0}}]})
        self.statuses(life, h.LIFECYCLE_GATES)
        p.write_json(life / "controller.json", self.ctl)
        p.write_json(life / "runtime.podman-inspect.json", [info | {"GraphDriver": {"Data": "/private/runner/path"}}])
        p.write_json(life / "runtime.association.json", native.bind_lifecycle_runtime(build, self.ctl, arch, info, config))
        for name, gate in (("default", "default_image"), ("harness", "harness_runtime_image")):
            p.write_json(life / f"{name}.state.json", {"Status": "exited", "ExitCode": 0, "OOMKilled": False})
            h.write_text(life / f"logs/{name}-broker.log", "received SIGTERM\nshutdown complete\n")
            h.write_text(life / f"logs/{name}_shutdown.log", "broker-id\npodman_stop_exit=0 stop_ms=40\n")
            h.write_text(life / f"logs/{gate}.log", f"container_image={config}\n")
        h.write_text(life / "logs/schema.log", "".join(f"{sha}  /opt/harness/spec/{file}\n" for file, sha in p.SCHEMA_FILES.items()))
        rows, suite, _ = harness_fixture()
        port = profile.harness()["platforms"][arch]
        p.write_json(life / "harness.image.json", {"architecture": arch, "digest": port})
        p.write_json(life / "harness.inventory.json", rows)
        meta = {"tier": "exhaustive", "target_url": "ws://sleet:9000", "config": "/harness/config/sleet.yaml",
                "total": len(rows), "passed": len(rows), "failed": 0}
        p.write_json(life / "validation.json", {"meta": meta, "results": [row | {"actual": row["expected"], "passed": True,
                     "error_code": "Invalid-Message" if row["expected"] == "reject" else None} for row in rows]})
        p.write_json(life / "validation-failures.json", {"meta": meta | {"total": 0, "passed": 0}, "results": []})
        suite.set("hostname", "unnecessary-runner-metadata")
        for name in ("junit.xml", "junit-smoke.xml"):
            h.ET.ElementTree(suite).write(life / name)
        cert_pins = {"cert_inventory": inventory_hash(sorted((x.get("classname", ""), x.get("name", "")) for x in suite)),
                     "variant_inventory": inventory_hash(variant_identities(rows))}
        with patch.object(h, "PROFILE", replace(profile, **cert_pins)):
            p.write_json(life / "cert.json", h.harness_check(life, arch, h.PROFILE) | {
                "smoke": h.cert_junit(life / "junit-smoke.xml", h.PROFILE.cert_count, h.PROFILE.cert_inventory),
            })
        output = self.archives / h.artifact_name(self.ctl, arch)
        host = ci / "host.json"
        p.write_json(host, h.architecture_context(arch) | {"cpu_architecture": arch, "podman_architecture": arch,
                     "rootless": True, "network_backend": "netavark"})
        with patch.object(h, "expected_controller", return_value=self.ctl):
            h.export(ci, output, arch, dict.fromkeys(h.STAGES, 0), host)
        return output, replace(profile, **cert_pins)

    def test_both_architectures_required_and_offline_reproduces_terminal_verdict(self):
        amd64, profile = self.exported_fixture("amd64")
        with self.assertRaisesRegex(ValueError, "exactly one AMD64 and one ARM64"):
            h.verify(self.archives, self.ctl)
        arm64, _ = self.exported_fixture("arm64")
        with patch.object(h, "PROFILE", profile):
            result = h.verify(self.archives, self.ctl)
            self.assertEqual(set(result["architectures"]), set(ARCHES))
            self.assertFalse(result["publication"])
            for arch, folder in zip(ARCHES, (amd64, arm64), strict=True):
                self.assertEqual(result["architectures"][arch]["source_history_coverage"]["covered_patches"], 17)
                images = result["architectures"][arch]["images"]
                self.assertNotEqual(images["builder"]["digest"], images["runtime"]["digest"])
                for kind in h.KINDS:
                    sbom = p.read_json(folder / "evidence" / f"{kind}.sbom.json")
                    self.assertEqual((images[kind]["digest"], arch), (sbom["image_digest"], sbom["architecture"]))
            out = self.root / "verdict.json"
            p.write_json(out, result)
            zips = self.root / "zips"
            zips.mkdir()
            for folder in (amd64, arm64):
                with ZipFile(zips / f"{folder.name}.zip", "w") as zip_file:
                    for path in folder.rglob("*"):
                        if path.is_file():
                            zip_file.write(path, path.relative_to(folder))
            terminal = zips / f"{h.artifact_name(self.ctl, 'verdict')}.zip"
            with ZipFile(terminal, "w") as archive:
                archive.write(out, out.name)
            self.assertEqual(h.verify_zips(zips, self.ctl), result)
            with ZipFile(terminal, "w") as archive:
                archive.writestr("rejection.json", "{}")
            with self.assertRaisesRegex(ValueError, "terminal verdict"):
                h.verify_zips(zips, self.ctl)

    def test_missing_or_incomplete_coverage_blocks_the_verdict_even_with_green_gates(self):
        self.exported_fixture("amd64")
        arch = "arm64"
        archive, profile = self.exported_fixture(arch)
        path = archive / "security-evidence" / COVERAGE
        original = p.read_json(path)
        envelope = archive / "archive.json"
        metadata = p.read_json(envelope)
        for record, error, message in (
            (None, FileNotFoundError, "history-coverage.json"),
            (original | {"observed": original["observed"][:-1]}, ValueError, "incomplete scanner patch coverage"),
            (original | {"context": original["context"] | h.architecture_context("amd64")}, ValueError,
             "wrong history coverage context"),
            (original | {"context": original["context"] | {"campaign": self.ctl | {"source": {}}}}, ValueError,
             "wrong history coverage context"),
        ):
            with self.subTest(message=message):
                if record is None:
                    path.unlink()
                else:
                    p.write_json(path, record)
                p.write_json(envelope, metadata | {"files": h.inventory(archive)})
                with patch.object(h, "PROFILE", profile), self.assertRaisesRegex(error, message):
                    h.verify(self.archives, self.ctl)

    def test_complete_coverage_does_not_override_blocking_findings(self):
        archive, profile = self.exported_fixture("amd64")
        security = archive / "security-evidence"
        coverage_path, secrets_path = (security / name for name in (COVERAGE, "secrets.json"))
        coverage = p.read_json(coverage_path)
        p.write_json(secrets_path, {"findings": [{"Commit": self.ctl["source"]["commit"], "File": "fixture",
                                                  "RuleID": "fixture", "StartLine": 1, "EndLine": 1}]})
        h.write_text(security / "results/secrets_raw", "1\n")
        scanner = coverage["scanner"]
        p.write_json(coverage_path, coverage | {"scanner": scanner | {
            "exit": 1, "summary": scanner["summary"] | {"finding_totals": [1]},
            "report_sha256": p.digest(secrets_path.read_bytes()),
        }})
        self.assert_archive_rejects(archive, "amd64", profile, "secrets: new, unrelated or duplicate findings")

    @staticmethod
    def image_records(path, kind):
        return [p.read_json(path / f"{kind}.{part}.json") for part in ("config", "manifest", "inspect", "cdx")]

    def assert_archive_rejects(self, archive, arch, profile, message):
        envelope = archive / "archive.json"
        p.write_json(envelope, p.read_json(envelope) | {"files": h.inventory(archive)})
        with patch.object(h, "PROFILE", profile), self.assertRaisesRegex(ValueError, message):
            h.archive_check(archive, self.ctl, arch)

    def test_rejects_duplicate_manifest_or_config_even_with_role_named_sbom(self):
        for arch in ARCHES:
            archive, profile = self.exported_fixture(arch)
            native_path = archive / "evidence"
            for recompressed in (False, True):
                with self.subTest(arch=arch, recompressed=recompressed):
                    config, manifest, inspection, bom = self.image_records(native_path, "runtime")
                    if recompressed:
                        manifest["layers"][0]["digest"] = "sha256:" + "d" * 64
                    self.write_image(native_path, "builder", arch, config, manifest, inspection, bom)
                    # Each role still satisfies the shared descriptor check on its own.
                    builder = image_descriptor(native_path, "builder", arch, profile)
                    runtime = image_descriptor(native_path, "runtime", arch, profile)
                    self.assertEqual(builder["digest"] != runtime["digest"], recompressed)
                    self.assert_archive_rejects(archive, arch, profile, "distinct manifest and config identities")

    def test_rejects_reassigned_configurations_even_with_consistent_identity_records(self):
        for arch in ARCHES:
            archive, profile = self.exported_fixture(arch)
            path = archive / "evidence"
            records = {kind: self.image_records(path, kind) for kind in h.KINDS}
            for kind, other, message in (("builder", "runtime", "builder startup"), ("runtime", "builder", "runtime healthcheck")):
                with self.subTest(arch=arch, kind=kind):
                    cfg, manifest, inspection, bom = copy.deepcopy(records[kind])
                    cfg["config"] = records[other][0]["config"]
                    inspection["config"] = records[other][2]["config"]
                    self.write_image(path, kind, arch, cfg, manifest, inspection, bom)
                    self.assert_archive_rejects(archive, arch, profile, message)
                    self.write_image(path, kind, arch, *copy.deepcopy(records[kind]))

    def test_rejects_missing_incompatible_or_conflicting_role_configuration(self):
        for arch in ARCHES:
            archive, profile = self.exported_fixture(arch)
            path = archive / "evidence"
            for kind, field, change, message in (
                ("builder", "WorkingDir", None, "builder startup"),
                ("builder", "Env", ["CARGO_HOME=/usr/local/cargo"], "builder toolchain or schema"),
                ("builder", "Env", ["CARGO_HOME=/usr/local/cargo", "CARGO_HOME=/other"], "ambiguous builder"),
                ("builder", "Cmd", ["/bin/false"], "builder configuration differs"),
                ("runtime", "Healthcheck", None, "runtime healthcheck"),
                ("runtime", "HealthCheck", {"Test": ["NONE"]}, "runtime healthcheck"),
                ("runtime", "Healthcheck", {"Test": ["CMD", "/usr/local/bin/sleet", "--health-check"],
                                           "Interval": 10**10, "Timeout": 3 * 10**9, "Retries": 3}, "health-check timing"),
                ("runtime", "Labels", {}, "runtime schema labels"),
                ("runtime", "Env", list(PROFILES[HISTORICAL].runtime_env), "reviewed Micro contract"),
                ("runtime", "User", "0", "wrong runtime startup"),
            ):
                with self.subTest(arch=arch, kind=kind, field=field, change=change):
                    original = self.image_records(path, kind)
                    cfg, manifest, inspection, bom = copy.deepcopy(original)
                    if change is None:
                        del cfg["config"][field]
                    else:
                        cfg["config"][field] = change
                    self.write_image(path, kind, arch, cfg, manifest, inspection, bom)
                    self.assert_archive_rejects(archive, arch, profile, message)
                    self.write_image(path, kind, arch, *original)

    def test_rejects_missing_or_ambiguous_inspection_configuration(self):
        for arch in ARCHES:
            archive, profile = self.exported_fixture(arch)
            for kind in h.KINDS:
                with self.subTest(arch=arch, kind=kind):
                    inspection = archive / "evidence" / f"{kind}.inspect.json"
                    original = inspection.read_text()
                    record = p.read_json(inspection)
                    del record["config"]
                    p.write_json(inspection, record)
                    self.assert_archive_rejects(archive, arch, profile, f"missing {kind} image configuration")
                    # A last-key-wins parser would see the original valid configuration.
                    inspection.write_text(original.replace("{", '{"config": {},', 1))
                    self.assert_archive_rejects(archive, arch, profile, "duplicate JSON fields")
                    inspection.write_text(original)

                    inventory = archive / "evidence" / f"{kind}.content.json"
                    original = inventory.read_text()
                    inventory.write_text(original.replace("{", '{"blobs": [],', 1))
                    self.assert_archive_rejects(archive, arch, profile, "duplicate JSON fields")
                    inventory.write_text(original)

    def test_rejects_inconsistent_image_associations_or_release_hashes(self):
        for arch in ARCHES:
            archive, profile = self.exported_fixture(arch)
            path = archive / "evidence"
            for kind in h.KINDS:
                for part, field, change, message in (
                    ("inspect", "Id", "0" * 64, "selected child config"),
                    ("inspect", "Os", "darwin", "selected child config"),
                    ("inspect", "Architecture", "arm64" if arch == "amd64" else "amd64", "image inspection mismatch"),
                    ("inspect", "RootFS", {"Type": "layers", "Layers": []}, "image config content"),
                    ("inspect", "release_sha256", "0" * 64, "runtime binary differs"),
                    ("image", "local_id", "sha256:" + "0" * 64, "image identity differs"),
                    ("image", "mediaType", "other", "image identity differs"),
                    ("content", "pulled_config_id", "sha256:" + "0" * 64, "content verification"),
                    ("content", "blobs", [], "content verification"),
                    ("sbom", "image_digest", "sha256:" + "0" * 64, "SBOM binding"),
                ):
                    with self.subTest(arch=arch, kind=kind, part=part, field=field):
                        file = path / f"{kind}.{part}.json"
                        record = p.read_json(file)
                        p.write_json(file, record | {field: change})
                        self.assert_archive_rejects(archive, arch, profile, message)
                        p.write_json(file, record)

    def test_hosted_verification_does_not_accept_current_or_historical_controller(self):
        historical = {"source": p.MAINTENANCE, "requested_ref": p.MAINTENANCE["commit"],
                      "runtime_recipe": p.MAINTENANCE_RECIPE, "remote_sources": {p.GITHUB: p.MAINTENANCE, p.GITLAB: p.MAINTENANCE},
                      "harness": PROFILES[HISTORICAL].harness()}
        for ctl in (historical, p.local_controller()):
            self.assertNotEqual(p.qualification_profile(ctl).id, STACKED)
            for arch in ARCHES:
                with self.subTest(arch=arch, profile=ctl.get("profile", HISTORICAL)), \
                     self.assertRaisesRegex(ValueError, "requires the stacked hosted profile"):
                    h.qualification_check(self.root, ctl, arch)

    def test_archive_rejects_stage_gate_profile_and_attempt_mixups(self):
        archive, profile = self.exported_fixture("amd64")
        envelope = archive / "archive.json"
        original = p.read_json(envelope)
        mutant = copy.deepcopy(original)
        mutant["controller"]["campaign"]["attempt"] += 1
        for change, message in ((mutant, "campaign"), (original | {"controller": p.local_controller()}, "profile"),
                                (original | {"architecture": "arm64"}, "architecture"),
                                (original | {"stages": original["stages"] | {"security": 1}}, "failed architecture stage")):
            p.write_json(envelope, change)
            with self.assertRaisesRegex(ValueError, message):
                h.archive_check(archive, self.ctl, "amd64")
        with patch.object(h, "PROFILE", profile):
            p.write_json(envelope, original)
            (archive / "evidence/results/doc").write_text("101\n")
            with self.assertRaisesRegex(ValueError, "inventory or bytes changed"):
                h.archive_check(archive, self.ctl, "amd64")
            p.write_json(envelope, original | {"files": h.inventory(archive)})
            with self.assertRaisesRegex(ValueError, "failing results.*doc"):
                h.archive_check(archive, self.ctl, "amd64")
            (archive / "evidence/results/doc").unlink()
            p.write_json(envelope, original | {"files": h.inventory(archive)})
            with self.assertRaisesRegex(ValueError, "missing results.*doc"):
                h.archive_check(archive, self.ctl, "amd64")

    def test_rejects_swapped_security_context_and_extra_file_even_if_rehashed(self):
        archive, profile = self.exported_fixture("amd64")
        envelope = archive / "archive.json"
        original = p.read_json(envelope)
        security = archive / "security-evidence/context.json"
        p.write_json(security, {"campaign": self.ctl, **h.architecture_context("arm64")})
        p.write_json(envelope, original | {"files": h.inventory(archive)})
        with patch.object(h, "PROFILE", profile), self.assertRaisesRegex(ValueError, "mixed native, security"):
            h.archive_check(archive, self.ctl, "amd64")
        h.write_text(archive / "unexpected-layer.tar", "not evidence")
        p.write_json(envelope, original | {"files": h.inventory(archive)})
        with self.assertRaisesRegex(ValueError, "non-allowlisted archive content"):
            h.archive_check(archive, self.ctl, "amd64")

    def test_export_does_not_copy_credential_or_image_files_or_host_paths(self):
        archive, _ = self.exported_fixture("arm64")
        paths = h.inventory(archive)
        self.assertFalse(any(path.endswith((".env", ".tar", "podman-inspect.json")) for path in paths))
        for path in paths:
            for text in (b"unused credential", b"image bytes must not leave runner", b"unnecessary-runner-metadata", b"/private/runner/path"):
                self.assertNotIn(text, (archive / path).read_bytes())