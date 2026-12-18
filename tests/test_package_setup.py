import gzip
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import package_setup as setup
import provenance
import shared

REPO = Path(__file__).resolve().parents[1]


class PackageSetupTests(unittest.TestCase):
    def test_only_fixed_new_destinations_are_authorized(self):
        self.assertEqual([shared.package(k) for k in shared.KINDS],
                         ["zackboll/sleet-ci-qual-r4-builder", "zackboll/sleet-ci-qual-r4-runtime"])
        for bad in (shared.PROBE, "sleet-ci-builder", "other", "../builder"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                shared.package(bad)

    def test_metadata_needs_private_visibility_owner_and_link(self):
        expected = shared.expected_package("builder")
        document = {"name": expected["name"], "owner": {"login": "zackboll"}, "visibility": "private",
                    "repository": {"full_name": "zackboll/sleet-ci"}}
        self.assertEqual(shared.check_package_metadata("builder", document), expected)
        for field, wrong in (("visibility", "public"), ("visibility", "internal"), ("owner", {"login": "other"}),
                             ("repository", None), ("repository", {"full_name": "zackboll/sleet"}), ("name", "wrong")):
            with self.subTest(field=field, wrong=wrong), self.assertRaisesRegex(ValueError, f"expected package {field}"):
                shared.check_package_metadata("builder", document | {field: wrong})

    def test_fixture_only_contains_synthetic_marker(self):
        for arch in shared.ARCHES:
            manifest, descriptor, ((config_entry, config), (layer_entry, layer)) = setup.fixture(arch, linked=True)
            self.assertEqual(descriptor["digest"], shared.manifest_identity(manifest))
            self.assertEqual(config_entry["digest"], shared.manifest_identity(config))
            self.assertEqual(layer_entry["digest"], shared.manifest_identity(layer))
            cfg = json.loads(config)
            self.assertEqual(cfg["architecture"], arch)
            self.assertEqual(cfg["config"], {"Labels": {"org.opencontainers.image.source": provenance.COMPANION}})
            self.assertEqual(cfg["rootfs"]["diff_ids"], [shared.manifest_identity(gzip.decompress(layer))])
            with tarfile.open(fileobj=io.BytesIO(layer), mode="r:gz") as archive:
                self.assertEqual(archive.getnames(), ["registry-setup-marker.txt"])
                self.assertIn(b"No Sleet data.", archive.extractfile("registry-setup-marker.txt").read())
            _, _, ((_, unlinked), _) = setup.fixture(arch)
            self.assertEqual(json.loads(unlinked)["config"], {"Labels": {}})

    def test_anonymous_success_and_infrastructure_errors_are_not_denial(self):
        with patch.object(setup, "Registry") as registry:
            get = registry.return_value.get_manifest
            with self.assertRaisesRegex(ValueError, "accessible anonymously"):
                setup.anonymous_denial("builder", "fixture", setup.MANIFEST_MEDIA)
            for status in (401, 403, 404, 500):
                get.side_effect = HTTPError("https://ghcr.io", status, "fixture", None, None)
                if status == 500:
                    with self.assertRaises(HTTPError):
                        setup.anonymous_denial("builder", "fixture", setup.MANIFEST_MEDIA)
                else:
                    self.assertEqual(setup.anonymous_denial("builder", "fixture", setup.MANIFEST_MEDIA), status)

    def test_no_real_publication_if_either_destination_is_missing_or_public(self):
        campaign = {"run_id": 42, "attempt": 1, "ci_commit": "1" * 40}
        with patch.object(shared, "publication_source"), patch.object(shared, "verify_package") as verify, \
                patch.object(shared, "Registry") as registry:
            verify.side_effect = [shared.expected_package("builder"), ValueError("public or missing metadata")]
            with self.assertRaisesRegex(ValueError, "public or missing"):
                shared.publish(campaign, None, None, None)
            registry.assert_not_called()
            verify.side_effect = shared.expected_package
            registry.return_value.check_new_tags.return_value = False
            with self.assertRaisesRegex(ValueError, "not provisioned"):
                shared.publish(campaign, None, None, None)
            registry.return_value.put_blob.assert_not_called()
            registry.return_value.put_manifest.assert_not_called()

    def test_probe_stops_after_first_child_if_visibility_is_public(self):
        result = {}
        with patch.object(setup, "Registry") as registry, patch.object(setup, "write_child") as write, \
                patch.object(setup, "verify_package", side_effect=ValueError("public")):
            registry.return_value.check_new_tags.return_value = False
            write.return_value = {"digest": "fixture"}
            with self.assertRaisesRegex(ValueError, "public"):
                setup.reproduce({}, result)
            self.assertEqual(result, {"amd64": {"child": "fixture"}})
            write.assert_called_once()
            registry.return_value.put_manifest.assert_not_called()

    def test_owner_seed_refuses_hosted_and_unattended_execution(self):
        with patch.object(setup.sys.stdin, "isatty", return_value=True), patch.dict(setup.os.environ, {"GITHUB_ACTIONS": "true"}), \
                patch.object(setup.getpass, "getpass") as password:
            with self.assertRaisesRegex(ValueError, "outside GitHub Actions"):
                setup.owner_seed()
            password.assert_not_called()

    def test_full_gate_requires_the_exact_standalone_run(self):
        campaign = {"run_id": 42, "ci_commit": "1" * 40}
        run = {"id": 41, "run_attempt": 1, "head_sha": campaign["ci_commit"], "event": "workflow_dispatch",
               "path": ".github/workflows/qualify.yml", "repository": {"full_name": shared.REPOSITORY},
               "conclusion": "success", "status": "completed"}
        jobs = [{"name": job, "conclusion": "success"} for job in setup.STANDALONE_JOBS]
        setup.check_standalone(campaign, run, jobs)
        for change in ({"id": 42}, {"run_attempt": 2}, {"head_sha": "a" * 40}, {"conclusion": "failure"}):
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, "successful standalone"):
                setup.check_standalone(campaign, run | change, jobs)
        with self.assertRaisesRegex(ValueError, "successful standalone"):
            setup.check_standalone(campaign, run, jobs[:1])

    def test_malformed_full_dispatch_fails_before_registry_or_api_calls(self):
        source = provenance.MAINTENANCE["commit"]
        invalid = (("", "41"), ("bugfixes", "41"), ("a" * 40, "41"),
                   (source, ""), (source, "041"), (source, "42"), (source, "41\n"))
        with tempfile.TemporaryDirectory() as directory:
            report = Path(directory) / "report.json"
            for sha, preflight in invalid:
                with self.subTest(sha=sha, preflight=preflight):
                    result = subprocess.run([sys.executable, REPO / "scripts/package_setup.py", "read-full", report],
                                            capture_output=True, text=True, env=os.environ | {
                                                "GITHUB_REPOSITORY": shared.REPOSITORY, "GITHUB_SHA": "1" * 40,
                                                "GITHUB_RUN_ID": "42", "GITHUB_RUN_ATTEMPT": "1",
                                                "REQUESTED_SHA": sha, "PACKAGE_PREFLIGHT_RUN": preflight,
                                            })
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("full qualification requires", result.stderr)
                    self.assertFalse(provenance.read_json(report)["passed"])
                    self.assertNotIn("standalone_run_id", provenance.read_json(report))