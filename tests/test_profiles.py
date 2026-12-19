import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from test_qualification import EvidenceFixture
import native_evidence as native
from profiles import ARCHES, CURRENT, HISTORICAL, PROFILES, profile_by_id
import provenance as p
from runtime_evidence import GLIBC, RPM_ARCH, rpm_report, runtime_config, sbom_binding
import shared
import verdict


CURRENT_PROFILE = PROFILES[CURRENT]


def config(profile):
    return {"Env": list(profile.runtime_env), "User": "1000", "Entrypoint": ["sleet"], "WorkingDir": "/opt/sleet",
            "Healthcheck": {"Test": list(profile.health_test), "Interval": profile.health_interval * 10**9,
                            "StartPeriod": profile.health_start * 10**9, "Timeout": 3 * 10**9, "Retries": 3}}


class ProfileTests(unittest.TestCase):
    def test_exact_current_controller_and_historical_compatibility(self):
        self.assertIs(p.qualification_profile(p.local_controller()), CURRENT_PROFILE)
        historical = {"source": p.MAINTENANCE, "requested_ref": p.MAINTENANCE["commit"],
                      "runtime_recipe": p.MAINTENANCE_RECIPE, "remote_sources": {p.GITHUB: p.MAINTENANCE, p.GITLAB: p.MAINTENANCE},
                      "harness": PROFILES[HISTORICAL].harness()}
        self.assertIs(p.qualification_profile(historical), PROFILES[HISTORICAL])
        self.assertIs(p.qualification_profile(historical | {"profile": HISTORICAL}), PROFILES[HISTORICAL])
        self.assertIsNot(p.local_controller()["source"], p.local_controller()["source"])

    def test_unknown_or_unprofiled_current_rejected(self):
        ctl = p.local_controller()
        for name in (None, "", "latest", []):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "unknown qualification profile"):
                profile_by_id(name)
        del ctl["profile"]
        with self.assertRaisesRegex(ValueError, "source identity"):
            p.qualification_profile(ctl)

    def test_controller_rejects_missing_and_inconsistent_nested_identity(self):
        for section, key in (("source", "commit"), ("source", "tree"), ("source", "lock_sha256"),
                             ("runtime_recipe", "rpm_script_sha256"), ("runtime_recipe", "parent"),
                             ("baseline", "tree"), ("harness", "tag"), ("harness", "platforms"), ("schema", "files")):
            with self.subTest(section=section, key=key), self.assertRaises(ValueError):
                ctl = p.local_controller()
                del ctl[section][key]
                p.qualification_profile(ctl)
        ctl = p.local_controller()
        ctl["harness"]["platforms"]["arm64"] = ctl["harness"]["platforms"]["amd64"]
        with self.assertRaisesRegex(ValueError, "controller differs"):
            p.qualification_profile(ctl)

    def test_publication_and_pull_remain_historical_only(self):
        ctl = p.local_controller()
        with patch.object(p, "fetch") as fetch, self.assertRaisesRegex(ValueError, "unsupported hosted source"):
            p.resolve(ctl["source"]["commit"])
        fetch.assert_not_called()
        with patch.object(shared, "Registry") as registry:
            for operation, args in ((shared.publish, (None, None, None)), (shared.pull, ("amd64", None, None, None))):
                with self.subTest(operation=operation), self.assertRaisesRegex(ValueError, "only the reviewed maintenance"):
                    operation(ctl, *args)
            registry.assert_not_called()

    def test_runtime_config_rejects_legacy_or_conflicting_payload(self):
        current = config(CURRENT_PROFILE)
        runtime_config(current, CURRENT_PROFILE)
        for field, value in (("Env", [current["Env"][0]]), ("Cmd", ["sh"])):
            with self.subTest(field=field), self.assertRaises(ValueError):
                runtime_config(current | {field: value}, CURRENT_PROFILE)
        with self.assertRaises(ValueError):
            runtime_config(config(PROFILES[HISTORICAL]), CURRENT_PROFILE)
        health = current["Healthcheck"]
        with self.assertRaisesRegex(ValueError, "timing changed"):
            native.healthcheck({"Config": {"Healthcheck": health}, "Healthcheck": health | {"StartPeriod": 0}}, CURRENT_PROFILE)

    def test_native_base_selection_rejects_wrong_index_child(self):
        with tempfile.TemporaryDirectory() as tmp:
            for arch in ARCHES:
                refs = [base.ref(arch) for base in CURRENT_PROFILE.bases]
                inspect = [json.dumps([{"Architecture": arch, "Os": "linux", "Id": str(i) * 64,
                                        "Digest": ref.split("@", 1)[1]}]).encode() for i, ref in enumerate(refs)]
                with patch.object(native, "podman", side_effect=[*inspect, b"2" * 64]):
                    native.base_images(Path(tmp), CURRENT_PROFILE, arch)
                with patch.object(native, "podman", side_effect=[*inspect, b"0" * 64]), self.assertRaisesRegex(ValueError, "update index"):
                    native.base_images(Path(tmp), CURRENT_PROFILE, arch)

    def test_sbom_subject_and_package_identity_for_each_arch(self):
        image = "sha256:" + "c" * 64
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            for arch in ARCHES:
                version = CURRENT_PROFILE.glibc_after.removeprefix("0:")
                bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "metadata": {"component": {
                    "type": "container", "name": "127.0.0.1:5500/sleet/runtime", "version": image}},
                    "components": [{"name": pkg, "version": version, "purl": f"pkg:rpm/{pkg}@{version}?arch={RPM_ARCH[arch]}"}
                                   for pkg in sorted(GLIBC)]}
                file = path / "runtime.cdx.json"
                p.write_json(file, bom)
                self.assertEqual(sbom_binding(path, "runtime", arch, image, CURRENT_PROFILE)["sha256"], p.digest(file.read_bytes()))
                with self.assertRaisesRegex(ValueError, "subject manifest"):
                    sbom_binding(path, "runtime", arch, "sha256:" + "d" * 64, CURRENT_PROFILE)
                bad = copy.deepcopy(bom)
                bad["components"][0]["purl"] += "bad"
                p.write_json(file, bad)
                with self.assertRaisesRegex(ValueError, "SBOM RPM identity"):
                    sbom_binding(path, "runtime", arch, image, CURRENT_PROFILE)


class CurrentEvidenceTests(EvidenceFixture, unittest.TestCase):
    def test_harness_legacy_digest_cannot_use_current_profile(self):
        with self.assertRaisesRegex(ValueError, "wrong harness image"):
            verdict.harness_check(self.root / "pulled-amd64", "amd64", CURRENT_PROFILE)

    def test_signed_transaction_and_exact_rpm_inventory_required(self):
        for arch in ARCHES:
            path = self.root / f"native-{arch}"
            inspection = p.read_json(path / "runtime.inspect.json")
            p.write_json(path / "runtime.inspect.json", inspection | {"config": config(CURRENT_PROFILE)})
            log = path / "logs/runtime_build.log"
            transaction = log.read_text().replace(p.PROFILES[HISTORICAL].glibc_after, CURRENT_PROFILE.glibc_after)
            log.write_text(transaction)
            with self.assertRaisesRegex(ValueError, "signed-transaction evidence"):
                rpm_report(path, arch, CURRENT_PROFILE)
            log.write_text("/etc/pki/rpm-gpg/RPM-GPG-KEY-AlmaLinux-10: OK\n" + transaction + "\n" +
                           f"Verified glibc glibc-common glibc-minimal-langpack updated to {CURRENT_PROFILE.glibc_after} on {RPM_ARCH[arch]}\n")
            scan = p.read_json(path / "container-scan.json")
            for pkg in scan["Results"][0]["Packages"]:
                if pkg["Name"] in GLIBC:
                    pkg["Release"] = CURRENT_PROFILE.glibc_after.split("-", 1)[1]
            p.write_json(path / "container-scan.json", scan)
            result = rpm_report(path, arch, CURRENT_PROFILE)
            self.assertEqual(result["after"]["glibc"], [CURRENT_PROFILE.glibc_after, RPM_ARCH[arch]])
            log.write_text(log.read_text().replace(f"{CURRENT_PROFILE.glibc_after}\t{RPM_ARCH[arch]}",
                                                    f"{CURRENT_PROFILE.glibc_after}\tnoarch", 1))
            with self.assertRaisesRegex(ValueError, "unexpected Micro RPM changes"):
                rpm_report(path, arch, CURRENT_PROFILE)