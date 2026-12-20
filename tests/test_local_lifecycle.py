import copy
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from test_profiles import CURRENT_PROFILE, config
from test_qualification import REPO
from image_content import MANIFEST_MEDIA
import native_evidence as native
import provenance as p
from runtime_evidence import GLIBC, RPM_ARCH, sbom_binding
from verdict import MACHINES


class LifecycleBindingTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.ctl = p.local_controller()

    def fixture(self, path, arch):
        profile = CURRENT_PROFILE
        machine, runner = MACHINES[arch]
        p.write_json(path / "context.json", {"campaign": self.ctl, "architecture": arch, "host_machine": machine,
                                             "runner_os": "Linux", "runner_arch": runner})
        (path / "results").mkdir()
        (path / "logs").mkdir()
        for name in native.LIFECYCLE_BUILD_RESULTS:
            (path / "results" / name).write_text("0\n")
            (path / "logs" / f"{name}.log").touch()
        layer_id = "sha256:" + "a" * 64
        rootfs = {"Type": "layers", "Layers": [layer_id]}
        runtime = config(profile) | {"Labels": native.RUNTIME_SCHEMA_LABELS.copy()}
        cfg = path / "runtime.config.json"
        p.write_json(cfg, {"architecture": arch, "os": "linux", "config": runtime,
                           "rootfs": {"type": "layers", "diff_ids": [layer_id]}})
        config_id = "sha256:" + p.digest(cfg.read_bytes())
        manifest = {"schemaVersion": 2, "mediaType": MANIFEST_MEDIA,
                    "config": {"digest": config_id, "size": cfg.stat().st_size},
                    "layers": [{"digest": "sha256:" + "b" * 64, "size": 1234}]}
        mf = path / "runtime.manifest.json"
        p.write_json(mf, manifest)
        child = "sha256:" + p.digest(mf.read_bytes())
        inspect = {"Id": config_id.removeprefix("sha256:"), "Architecture": arch, "Os": "linux", "RootFS": rootfs}
        p.write_json(path / "runtime.inspect.json", inspect | {"release_sha256": "c" * 64,
                      "schema_files": p.SCHEMA_FILES, "config": runtime})
        p.write_json(path / "runtime.image.json", {"digest": child, "local_id": config_id, "mediaType": MANIFEST_MEDIA,
                     "size": mf.stat().st_size, "platform": {"architecture": arch, "os": "linux"}})
        p.write_json(path / "runtime.content.json", {"manifest_digest": child, "pulled_config_id": config_id,
                     "platform": arch, "blobs": [manifest["config"], *manifest["layers"]]})
        version = profile.glibc_after.removeprefix("0:")
        p.write_json(path / "runtime.cdx.json", {"bomFormat": "CycloneDX", "specVersion": "1.6", "metadata": {
            "component": {"type": "container", "name": "127.0.0.1:5500/sleet/runtime", "version": child}},
            "components": [{"name": pkg, "version": version, "purl": f"pkg:rpm/{pkg}@{version}?arch={RPM_ARCH[arch]}"}
                           for pkg in sorted(GLIBC)]})
        p.write_json(path / "runtime.sbom.json", sbom_binding(path, "runtime", arch, child, profile))
        # A failed full qualification cannot become a pass by binding lifecycle inputs.
        (path / "results" / "doc").write_text("101\n")
        p.write_json(path / native.LIFECYCLE_INPUT, native.lifecycle_input(path, self.ctl, arch))
        return inspect | {"Config": runtime, "Digest": "sha256:" + "d" * 64}, config_id, child

    def test_valid_binding_on_both_platforms_is_lifecycle_only(self):
        for arch in MACHINES:
            with self.subTest(arch=arch):
                path = self.root / arch
                info, config_id, child = self.fixture(path, arch)
                result = native.bind_lifecycle_runtime(path, self.ctl, arch, info, config_id)
                self.assertEqual(result["scope"], "lifecycle-only")
                self.assertEqual(result["native_input"], p.read_json(path / native.LIFECYCLE_INPUT))
                self.assertEqual(result["native_input"]["runtime"]["digest"], child)
                self.assertEqual(result["native_input"]["runtime_config_id"], config_id)
                self.assertNotEqual(info["Digest"], child)
                self.assertEqual((path / "results" / "doc").read_text(), "101\n")

    def test_binding_does_not_clear_failed_full_native_qualification(self):
        path = self.root / "native"
        info, config_id, _ = self.fixture(path, "amd64")
        self.assertEqual(native.bind_lifecycle_runtime(path, self.ctl, "amd64", info, config_id)["scope"], "lifecycle-only")
        for name in native.NATIVE | {"base_images", "lifecycle_input"}:
            if not (path / "results" / name).exists():
                (path / "results" / name).write_text("0\n")
        controller = self.root / "controller.json"
        p.write_json(controller, self.ctl)
        result = subprocess.run([sys.executable, REPO / "scripts/native_evidence.py", controller, path,
                                 "amd64", "finish"], capture_output=True, text=True, timeout=15)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("failed required results: [('doc', 101)]", result.stderr)
        self.assertEqual(p.read_json(path / "results.json")["doc"], 101)

    def test_rejects_missing_evidence_and_failed_runtime_input_gate(self):
        for i, name in enumerate(("context.json", native.LIFECYCLE_INPUT, "runtime.content.json", "runtime.cdx.json",
                                  "runtime.config.json", "runtime.manifest.json", "runtime.sbom.json", "results/runtime_sbom")):
            with self.subTest(name=name):
                path = self.root / str(i)
                info, config_id, _ = self.fixture(path, "amd64")
                (path / name).unlink()
                with self.assertRaises(FileNotFoundError):
                    native.bind_lifecycle_runtime(path, self.ctl, "amd64", info, config_id)
        path = self.root / "failed"
        info, config_id, _ = self.fixture(path, "amd64")
        (path / "results/runtime_sbom").write_text("1\n")
        with self.assertRaisesRegex(ValueError, "runtime_sbom"):
            native.bind_lifecycle_runtime(path, self.ctl, "amd64", info, config_id)

    def test_rejects_other_campaign_profile_source_and_native_platform(self):
        path = self.root / "native"
        info, config_id, _ = self.fixture(path, "amd64")
        context = p.read_json(path / "context.json")
        for keys, value in ((["campaign", "profile"], "other"), (["campaign", "scope"], "hosted"),
                            (["campaign", "source", "commit"], "0" * 40), (["campaign", "source", "tree"], "0" * 40),
                            (["architecture"], "arm64"), (["host_machine"], "aarch64"), (["runner_arch"], "ARM64")):
            with self.subTest(keys=keys):
                changed = copy.deepcopy(context)
                obj = changed
                for key in keys[:-1]:
                    obj = obj[key]
                obj[keys[-1]] = value
                p.write_json(path / "context.json", changed)
                with self.assertRaisesRegex(ValueError, "campaign or architecture"):
                    native.bind_lifecycle_runtime(path, self.ctl, "amd64", info, config_id)

    def test_rejects_swapped_or_modified_native_runtime_records(self):
        for i, (name, field, value, error) in enumerate((
            ("runtime.image.json", "digest", "sha256:" + "0" * 64, "manifest descriptor"),
            ("runtime.image.json", "local_id", "sha256:" + "0" * 64, "image/inspection"),
            ("runtime.manifest.json", "schemaVersion", 1, "manifest descriptor"),
            ("runtime.config.json", "os", "darwin", "config content"),
            ("runtime.content.json", "pulled_config_id", "sha256:" + "0" * 64, "content verification"),
            ("runtime.sbom.json", "sha256", "0" * 64, "SBOM binding"),
            ("runtime.inspect.json", "release_sha256", "0" * 64, "does not match build evidence"),
        )):
            with self.subTest(name=name, field=field):
                path = self.root / str(i)
                info, config_id, _ = self.fixture(path, "amd64")
                record = p.read_json(path / name)
                p.write_json(path / name, record | {field: value})
                with self.assertRaisesRegex(ValueError, error):
                    native.bind_lifecycle_runtime(path, self.ctl, "amd64", info, config_id)

    def test_rejects_wrong_requested_or_selected_image_and_layers(self):
        path = self.root / "native"
        info, config_id, _ = self.fixture(path, "amd64")
        with self.assertRaisesRegex(ValueError, "requested runtime"):
            native.bind_lifecycle_runtime(path, self.ctl, "amd64", info, "0" * 64)
        for changes in ({"Id": "0" * 64}, {"Architecture": "arm64"}, {"Os": "darwin"}, {"RootFS": {"Layers": []}}):
            with self.subTest(changes=changes), self.assertRaisesRegex(ValueError, "selected child config or filesystem"):
                native.bind_lifecycle_runtime(path, self.ctl, "amd64", info | changes, config_id)

    def test_shell_preflights_binding_before_any_container_or_network(self):
        path = self.root / "native"
        info, config_id, _ = self.fixture(path, "amd64")
        source = self.root / "source"
        source.mkdir()
        bin_dir = self.root / "bin"
        bin_dir.mkdir()
        inspection, controller, calls = (self.root / name for name in ("inspect.json", "controller.json", "podman.log"))
        p.write_json(inspection, [info])
        p.write_json(controller, self.ctl)

        def stub(name, body):
            script = bin_dir / name
            script.write_text("#!/usr/bin/env bash\n" + body + "\n")
            script.chmod(0o755)

        stub("id", "echo 1000")
        stub("uname", "echo x86_64")
        # Stub the fixed detached checkout, but execute the actual binding CLI.
        stub("python3", '''case "$2" in
            local-controller) cp "$FIXTURE_CONTROLLER" "$4" ;;
            *) if [[ ${5:-} == source ]]; then exit 0; fi; exec "$REAL_PYTHON" "$@" ;;
        esac''')
        stub("podman", '''echo "$*" >> "$CALLS"
            case "$*" in
                'info --format {{.Host.Arch}}:{{.Host.Security.Rootless}}') echo amd64:true ;;
                'info --format '*|version) : ;;
                "image inspect $RUNTIME") cat "$FIXTURE_INSPECTION" ;;
                *) exit 42 ;;
            esac''')
        env = {**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}", "REAL_PYTHON": sys.executable,
               "FIXTURE_INSPECTION": str(inspection), "FIXTURE_CONTROLLER": str(controller),
               "CALLS": str(calls), "RUNTIME": config_id.removeprefix("sha256:")}
        for missing in (False, True):
            with self.subTest(missing=missing):
                ev = self.root / f"lifecycle-{missing}"
                if missing:
                    (path / native.LIFECYCLE_INPUT).unlink()
                calls.write_text("")
                result = subprocess.run(["bash", REPO / "scripts/local_lifecycle.sh", "amd64", source, path,
                                         config_id, ev], env=env, capture_output=True, text=True, timeout=15)
                self.assertNotEqual(result.returncode, 0)  # Valid binding stops at the stubbed harness lookup.
                self.assertEqual((ev / "runtime.association.json").exists(), not missing)
                self.assertEqual((ev / "results/runtime_binding").read_text().strip() == "0", not missing)
                observed = calls.read_text().splitlines()
                self.assertFalse(any(line.startswith(("run ", "network ")) for line in observed))
                self.assertEqual(any(line.startswith("image inspect registry.gitlab.com/") for line in observed), not missing)


class RunnerDocumentationTests(unittest.TestCase):
    def test_arm64_requirements_are_generic_native_and_non_publishing(self):
        guide = (REPO / "docs/versioned-profiles.md").read_text()
        self.assertNotIn("readiness at the R1 inspection", guide)
        arm64 = guide.split("### Native ARM64 runner requirements", 1)[1].split("Future hosted qualification", 1)[0]
        for requirement in ("GitHub-hosted native ARM64 Linux runners are preferred", "`aarch64`", "rootless Podman/Buildah",
                            "CPU, memory, and disk-backed", "bridge DNS", "AlmaLinux BaseOS", "CycloneDX", "`NOT_EXECUTED`",
                            "does not authorize hosted execution or publication"):
            self.assertIn(requirement, arm64)