"""Prepare the exact staged objects and verify non-publishing native evidence offline."""

import argparse
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET

from native_evidence import (LIFECYCLE_INPUT, MAIN, NATIVE, RUNTIME_SCHEMA_LABELS, bind_lifecycle_runtime,
                             check_selected, checksums, healthcheck)
from profiles import ARCHES, PROFILES, STACKED
from provenance import (COMPANION, GITHUB, GITLAB, SCHEMA_DIR, SCHEMA_FILES, SCHEMA_REF, SCHEMA_REPO, SCHEMA_TREE,
                        SCHEMA_VERSION, campaign_context, check_qualification_checkout, digest, fetch, git,
                        hosted_controller, qualification_profile, read_json, require, sha, verify_harness_index, write_json)
from runtime_evidence import rpm_report, runtime_config
from security_evidence import scan_gate
from source_history import COVERAGE, HISTORY_GATE, pinned_inventory, same, verify_coverage
from verdict import MACHINES, SECURITY, cert_junit, harness_check, image_descriptor, result_check
from verify_archive import MAX_EXPANDED, MAX_ZIP, extract_zip

PROFILE = PROFILES[STACKED]
NATIVE_GATES = NATIVE | {"base_images", "lifecycle_input", "locked_dependencies", "builder_inspect"}
SECURITY_RAW = {"sast_raw", "secrets_raw"}
SECURITY_GATES = SECURITY | {HISTORY_GATE}
LIFECYCLE_GATES = frozenset("runtime_binding harness_image health_negative default_start default_image default_ready "
                            "default_shutdown default_remove schema harness_inventory harness_start "
                            "harness_runtime_image harness_ready preflight smoke exhaustive harness_shutdown "
                            "harness_remove network_remove final_source cert_verify".split())
STAGES = {"prepare", "native", "security", "lifecycle", "cleanup"}
KINDS = ("builder", "runtime")
# The maintained recipe puts these in the builder stage, not the Micro runtime.
BUILDER_ENV = {"RUSTUP_HOME": "/usr/local/rustup", "CARGO_HOME": "/usr/local/cargo", "CARGO_INCREMENTAL": "0",
               "CARGO_TARGET_DIR": "/build/target", "CARGO_PROFILE_DEV_DEBUG": "0", "CARGO_PROFILE_TEST_DEBUG": "0",
               "SLEET_SCHEMA_PATH": f"/build/spec/{SCHEMA_VERSION}/{MAIN}"}
NATIVE_FILES = {"context.json", "base-images.json", LIFECYCLE_INPUT, "runtime-rpms.json", "runtime-filesystem.json",
                "container-scan.json", "trivy-db.json", "results.json", "THIRD_PARTY_LICENSES.html", "Sleet-LICENSE",
                "UCI-LICENSE"} | {f"{kind}.{part}.json" for kind in KINDS for part in
                                 ("manifest", "config", "inspect", "content", "image", "cdx", "sbom")}
LIFECYCLE_FILES = {"controller.json", "runtime.association.json", "harness.image.json", "harness.inventory.json",
                   "validation.json", "validation-failures.json", "junit.xml", "junit-smoke.xml", "cert.json"}
SECURITY_FILES = {"context.json", "scan-targets.json", "sast.json", "compose.json", "iac.json", "secrets.json", COVERAGE}
NATIVE_LOGS = {"runtime_build", "advisory_db", "native"}
LIFECYCLE_LOGS = {"schema", "default_image", "harness_runtime_image", "default_shutdown", "harness_shutdown"}
GROUPS = (("security-evidence", SECURITY_GATES | SECURITY_RAW, SECURITY_FILES, set()),
          ("evidence", NATIVE_GATES, NATIVE_FILES, NATIVE_LOGS),
          ("lifecycle", LIFECYCLE_GATES, LIFECYCLE_FILES, LIFECYCLE_LOGS))


def allowed_paths():
    result = {f"lifecycle/{name}" for name in ("runtime-selection.json", "default.shutdown.json", "harness.shutdown.json")}
    for folder, gates, files, _ in GROUPS:
        result.update(f"{folder}/{name}" for name in files)
        for gate in gates:
            result.update((f"{folder}/results/{gate}", f"{folder}/logs/{gate}.log"))
    return result


def context(ci):
    require(os.environ["GITHUB_EVENT_NAME"] == "workflow_dispatch" and os.environ["GITHUB_REF"] == "refs/heads/main",
            "non-publishing campaign requires an explicit dispatch on main")
    campaign = campaign_context()
    require(campaign["ci_commit"] == sha(os.environ["REQUESTED_COMPANION_SHA"]), "dispatch did not name the running companion SHA")
    require(git(ci, "rev-parse", "HEAD").decode().strip() == campaign["ci_commit"], "wrong companion checkout")
    return {**campaign, "ci_tree": git(ci, "rev-parse", "HEAD^{tree}").decode().strip()}


def expected_controller(ci):
    return hosted_controller(context(ci))


def check_controller(ci, path):
    ctl = read_json(path)
    require(ctl == expected_controller(ci), "controller belongs to a different campaign")
    return ctl


def prepare(ci, requested):
    require(sha(requested) == PROFILE.source.commit, "dispatch requires the exact reviewed stacked source")
    ctl = expected_controller(ci)
    source = ci / "source"
    source.mkdir(mode=0o755)
    git(source, "init", "--quiet")
    # The authoritative fork must serve the full reachable history for Gitleaks.
    git(source, "fetch", "--no-tags", GITLAB, requested)
    require(git(source, "rev-parse", "--is-shallow-repository").strip() == b"false", "shallow source history")
    git(source, "checkout", "--quiet", "--detach", "FETCH_HEAD")
    check_qualification_checkout(source, ctl)
    with tempfile.TemporaryDirectory() as tmp:
        mirror, schema = (Path(tmp, name) for name in ("mirror", "schema"))
        mirror.mkdir()
        schema.mkdir()
        # Do not let GitLab's local objects satisfy the mirror's fetch.
        git(mirror, "init", "--quiet")
        git(mirror, "fetch", "--no-tags", "--depth=2", GITHUB, f"{requested}:refs/heads/staged")
        # Depth two includes the parent for the check (depth one would hide it).
        git(mirror, "checkout", "--quiet", "--detach", "refs/heads/staged")
        check_qualification_checkout(mirror, ctl)
        fetch(schema, SCHEMA_REPO, SCHEMA_REF)
        require(git(schema, "rev-parse", "FETCH_HEAD^{tree}").decode().strip() == SCHEMA_TREE and all(
            digest(git(schema, "show", f"FETCH_HEAD:{SCHEMA_DIR}/{name}")) == value for name, value in SCHEMA_FILES.items()),
            "pinned UCI schema differs from reviewed objects")
    verify_harness_index(PROFILE)
    write_json(ci / "controller/controller.json", ctl)


def native_host(arch):
    machine, runner = MACHINES[arch]
    cpu = Path("/proc/cpuinfo").read_text()
    cpu_pattern = {"amd64": r"^vendor_id\s*:\s*(GenuineIntel|AuthenticAMD)$",
                   "arm64": r"^CPU architecture\s*:\s*(8|9)$"}[arch]
    info = subprocess.check_output([
        "podman", "info", "--format",
        "{{.Host.Arch}} {{.Host.Security.Rootless}} {{.Host.NetworkBackend}} {{.Store.GraphRoot}} {{.Store.RunRoot}}",
    ], text=True, timeout=30).strip()
    store = Path(os.environ["SLEET_LOCAL_ISOLATED_STORE"])
    runroot = Path(os.environ["SLEET_ISOLATED_RUNROOT"])
    require(store.is_relative_to(Path(os.environ["RUNNER_TEMP"])) and
            runroot.is_relative_to(Path(os.environ["RUNNER_TEMP"])) and
            info == f"{arch} true netavark {store} {runroot}" and os.getuid() != 0, "not a disposable rootless native store")
    require(os.environ["RUNNER_ARCH"] == runner and os.environ["RUNNER_OS"] == "Linux" and
            platform.system() == "Linux" and platform.machine() == machine and re.search(cpu_pattern, cpu, re.M),
            "runner metadata, kernel or physical CPU architecture mismatch")
    return architecture_context(arch) | {"cpu_architecture": arch, "podman_architecture": arch,
                                         "rootless": True, "network_backend": "netavark"}


def architecture_context(arch):
    machine, runner = MACHINES[arch]
    return {"architecture": arch, "host_machine": machine, "runner_os": "Linux", "runner_arch": runner}


def artifact_name(ctl, arch):
    run = ctl["campaign"]
    return f"{STACKED}-{arch}-{run['run_id']}-{run['attempt']}-{run['ci_commit']}"


def regular(path):
    require(path.is_file() and not path.is_symlink(), f"missing or unsafe evidence file: {path.name}")
    return path


def inventory(path):
    require(path.is_dir() and not path.is_symlink(), "missing or unsafe archive directory")
    files = {}
    for root, dirs, names in os.walk(path):
        for name in dirs:
            require(not (Path(root) / name).is_symlink(), "symlink archive directory")
        for name in names:
            file = regular(Path(root) / name)
            rel = file.relative_to(path).as_posix()
            if rel != "archive.json":
                files[rel] = digest(file.read_bytes())
    return files


def write_text(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def read_result(file):
    text = regular(file).read_text()
    require(re.fullmatch(r"(0|[1-9][0-9]{0,2})\n", text) and int(text) <= 255, "invalid gate exit status")
    return int(text)


def copy_statuses(src, dest, gates, keep):
    for gate in sorted(gates):
        status, log = src / "results" / gate, src / "logs" / f"{gate}.log"
        if status.is_file():
            write_text(dest / "results" / gate, f"{read_result(status)}\n")
        if log.is_file():
            # Nonessential command output and tool/host paths stay on the VM.
            text = regular(log).read_text(errors="replace") if gate in keep else "Command output withheld.\n"
            if gate == "native":
                text = "\n".join(line for line in text.splitlines() if re.fullmatch(
                    r"(runner_arch=(X64|ARM64)|machine=(x86_64|aarch64))", line)) + "\n"
            elif gate == "runtime_build":
                text = "\n".join(line for line in text.splitlines() if re.fullmatch(
                    r"(Runtime RPM inventory (before|after) update:|"
                    r"[a-zA-Z0-9_.+-]+\t[0-9]+:[^\s]+\t[a-zA-Z0-9_()]+|"
                    r"/etc/pki/rpm-gpg/RPM-GPG-KEY-AlmaLinux-10: OK|"
                    r"Verified glibc glibc-common glibc-minimal-langpack updated to [0-9]+:[^\s]+ on (x86_64|aarch64))", line)) + "\n"
                # Keep the two inventories separate when removing unrelated build output.
                text = text.replace("Runtime RPM inventory after update:", "\nRuntime RPM inventory after update:")
            elif gate == "advisory_db":
                text = "\n".join(line for line in text.splitlines() if re.fullmatch(
                    r"(\S+ https://github\.com/RustSec/advisory-db(?:\.git)?|[0-9a-f]{40} \S+)", line)) + "\n"
            elif gate in ("default_shutdown", "harness_shutdown"):
                text = "\n".join(line for line in text.splitlines() if re.fullmatch(r"podman_stop_exit=\d+ stop_ms=\d+", line)) + "\n"
            write_text(dest / "logs" / f"{gate}.log", text)


def copy_files(src, dest, names):
    for name in sorted(names):
        path = src / name
        if not path.is_file():
            continue
        target = dest / name
        target.parent.mkdir(parents=True, exist_ok=True)
        if name in {"junit.xml", "junit-smoke.xml"}:
            # Retain only the fields the CERT gate actually verifies. In particular
            # omit container hostnames, timestamps and captured diagnostic streams.
            root = ET.Element("testsuites")
            for suite in ET.parse(regular(path)).iter("testsuite"):
                reduced = ET.SubElement(root, "testsuite", {key: suite.attrib[key] for key in
                                        ("tests", "failures", "errors", "skipped") if key in suite.attrib})
                for case in suite.findall("testcase"):
                    row = ET.SubElement(reduced, "testcase", {key: case.attrib[key] for key in
                                        ("classname", "name") if key in case.attrib})
                    for tag in ("failure", "error", "skipped"):
                        if case.find(tag) is not None:
                            ET.SubElement(row, tag)
            ET.ElementTree(root).write(target, encoding="utf-8")
        else:
            shutil.copyfile(regular(path), target)


def reduced_scanner_report(path):
    def select(row, keys, kind, required=()):
        require(isinstance(row, dict) and set(required) <= row.keys(), "missing scanner metadata")
        selected = {key: row[key] for key in keys.split() if key in row}
        require(all(type(value) is kind for value in selected.values()), "invalid scanner metadata")
        return selected

    report = read_json(regular(path), reject_duplicates=True)
    if path.name != "iac.json":
        scanned = report["paths"]["scanned"]
        require(isinstance(scanned, list) and all(isinstance(p, str) for p in scanned) and
                isinstance(report["errors"], list) and isinstance(report["results"], list), "invalid Semgrep report")
        return {"errors": ["scanner error"] * len(report["errors"]), "paths": {"scanned": scanned}, "results": [
            select(row, "check_id path", str, ("check_id", "path")) |
            {key: select(row[key], "line col offset", int, ("line", "col")) for key in ("start", "end")}
            for row in report["results"]]}

    def iac_row(row):
        raw = row.get("Misconfigurations", [])
        require(isinstance(raw, list), "invalid IaC findings")
        reduced = select(row, "Target Class Type", str) | {"reported_findings": len(raw)}
        if "MisconfSummary" in row:
            reduced["MisconfSummary"] = select(row["MisconfSummary"], "Successes Failures Exceptions", int)
        if raw:
            reduced["findings"] = [select(item, "ID AVDID Severity Status", str) |
                                   select(item.get("CauseMetadata", {}), "StartLine EndLine", int) for item in raw]
        return reduced

    rows = report.get("Results", [])
    require(type(report["SchemaVersion"]) is int and isinstance(rows, list), "invalid IaC report")
    return {"SchemaVersion": report["SchemaVersion"], "Results": [iac_row(row) for row in rows]}


def export_lifecycle_extras(ci, output):
    lifecycle = ci / "lifecycle"
    if (lifecycle / "runtime.podman-inspect.json").is_file():
        info, = read_json(regular(lifecycle / "runtime.podman-inspect.json"))
        selection = {key: info[key] for key in ("Id", "Architecture", "Os", "RootFS", "Healthcheck", "HealthCheck") if key in info}
        selection["Config"] = {key: info["Config"][key] for key in
                               ("Env", "User", "Entrypoint", "WorkingDir", "Cmd", "Healthcheck", "HealthCheck")
                               if key in info["Config"]}
        write_json(output / "lifecycle/runtime-selection.json", selection)
    for phase in ("default", "harness"):
        state_file = lifecycle / f"{phase}.state.json"
        broker_file = lifecycle / "logs" / f"{phase}-broker.log"
        if state_file.is_file() and broker_file.is_file():
            state = read_json(regular(state_file))
            broker = regular(broker_file).read_text()
            write_json(output / "lifecycle" / f"{phase}.shutdown.json", {
                "state": {key: state[key] for key in ("Status", "ExitCode", "OOMKilled")},
                "sigterm": "received SIGTERM" in broker, "orderly": "shutdown complete" in broker,
            })


def export(ci, output, arch, stages, host_file):
    ctl = expected_controller(ci)
    require(set(stages) == STAGES, "wrong stage set")
    host = read_json(regular(host_file)) if host_file.is_file() else None
    output.mkdir()
    report_errors = []
    try:
        # Seal the security evidence even if a later build/lifecycle export fails.
        for directory, gates, filenames, keep in GROUPS:
            src, dest = ci / directory, output / directory
            copy_statuses(src, dest, gates, keep)
            if directory == "security-evidence":
                reports = {"sast.json", "compose.json", "iac.json"}
                for name in sorted(reports):
                    if (src / name).is_file():
                        try:
                            reduced = reduced_scanner_report(src / name)
                        except (ValueError, LookupError, TypeError, AttributeError, RecursionError):
                            report_errors.append(name)
                        else:
                            write_json(dest / name, reduced)
                filenames = filenames - reports
            copy_files(src, dest, filenames)
        export_lifecycle_extras(ci, output)
    finally:
        write_json(output / "archive.json", {"version": 1, "controller": ctl, "architecture": arch, "host": host,
                                            "stages": stages, "files": inventory(output)})
    require(not report_errors, f"withheld malformed scanner reports: {', '.join(report_errors)}")


def archive_envelope(path, ctl, arch):
    envelope = read_json(regular(path / "archive.json"), reject_duplicates=True)
    require(type(envelope["version"]) is int and envelope["version"] == 1 and
            same(envelope["controller"], ctl) and envelope["architecture"] == arch,
            "archive profile, campaign or architecture mismatch")
    require(path.name == artifact_name(ctl, arch), "wrong attempt-specific archive name")
    require(envelope["files"] == inventory(path), "archive file inventory or bytes changed")
    require(envelope["files"].keys() <= allowed_paths(), "non-allowlisted archive content")
    return envelope


def archive_check(path, ctl, arch):
    envelope = archive_envelope(path, ctl, arch)
    require(envelope["stages"] == dict.fromkeys(STAGES, 0) and
            all(type(code) is int for code in envelope["stages"].values()), "missing or failed architecture stage")
    require(envelope["host"] == architecture_context(arch) | {"cpu_architecture": arch, "podman_architecture": arch,
            "rootless": True, "network_backend": "netavark"}, "wrong independent native host record")
    return qualification_check(path, ctl, arch) | {"archive_sha256": digest((path / "archive.json").read_bytes())}


def role_config(info, kind, profile):
    config = info.get("Config")
    require(isinstance(config, dict), f"missing {kind} image configuration")
    entries = config.get("Env")
    require(isinstance(entries, list) and all(isinstance(row, str) and row.partition("=")[0] and "=" in row
                                             for row in entries), f"missing or invalid {kind} image environment")
    env = dict(row.split("=", 1) for row in entries)
    require(len(env) == len(entries), f"ambiguous {kind} image environment")
    commands = []
    for key in ("Entrypoint", "Cmd"):
        value = config.get(key)
        require(value is None or (isinstance(value, list) and all(isinstance(arg, str) for arg in value)),
                f"invalid {kind} image {key}")
        commands.append(value or [])
    entrypoint, cmd = commands
    user, workdir, labels = config.get("User"), config.get("WorkingDir"), config.get("Labels")
    require(user is None or isinstance(user, str), f"invalid {kind} image user")
    if kind == "builder":
        require(workdir == "/build" and user in (None, "", "0", "root") and not entrypoint,
                "wrong builder startup configuration")
        require(all(env.get(key) == value for key, value in BUILDER_ENV.items()) and
                env.get("PATH", "").split(":", 1)[0] == "/usr/local/cargo/bin", "wrong builder toolchain or schema environment")
        require(all(obj.get(key) is None for obj in (info, config) for key in ("Healthcheck", "HealthCheck")),
                "unexpected builder healthcheck")
    else:
        runtime_config(config | {"Healthcheck": healthcheck(info, profile)}, profile)
        require(isinstance(labels, dict) and all(labels.get(key) == value for key, value in RUNTIME_SCHEMA_LABELS.items()),
                "wrong runtime schema labels")
    return workdir, user or "", entrypoint, cmd, env, labels


def verify_image_roles(native, arch, profile):
    # Reuse the shared manifest/config hashes, content inventory, schema,
    # and role-specific SBOM checks without altering the historical verifier.
    images = {kind: image_descriptor(native, kind, arch, profile) for kind in KINDS}
    manifests = {kind: read_json(native / f"{kind}.manifest.json") for kind in KINDS}
    require(images["builder"]["digest"] != images["runtime"]["digest"] and
            manifests["builder"]["config"]["digest"] != manifests["runtime"]["config"]["digest"],
            "builder and runtime must have distinct manifest and config identities")
    release_hashes = {}
    for kind, manifest in manifests.items():
        config = read_json(native / f"{kind}.config.json")
        inspection = read_json(native / f"{kind}.inspect.json")
        image = read_json(native / f"{kind}.image.json")
        check_selected(inspection, manifest, config, arch)
        require(image["local_id"] == manifest["config"]["digest"] and image["mediaType"] == manifest["mediaType"],
                f"{kind} image identity differs from the inspected config or manifest")
        layers = config["rootfs"]["diff_ids"]
        require(config["rootfs"]["type"] == inspection["RootFS"]["Type"] == "layers" and
                isinstance(layers, list) and len(layers) == len(manifest["layers"]) and
                all(re.fullmatch(r"sha256:[0-9a-f]{64}", layer) for layer in layers) and
                all(type(layer["size"]) is int and layer["size"] > 0 and re.fullmatch(r"sha256:[0-9a-f]{64}", layer["digest"])
                    for layer in manifest["layers"]), f"inconsistent {kind} layer inventory")
        require(role_config({"Config": config.get("config")}, kind, profile) ==
                role_config(inspection | {"Config": inspection.get("config")}, kind, profile),
                f"{kind} configuration differs from inspection")
        release_hashes[kind] = inspection["release_sha256"]
    require(release_hashes["builder"] == release_hashes["runtime"], "runtime binary differs from builder")
    return images


def qualification_check(path, ctl, arch):
    profile = qualification_profile(ctl)
    require(profile.id == STACKED, "image-role qualification requires the stacked hosted profile")
    native, security, lifecycle = (path / folder for folder in ("evidence", "security-evidence", "lifecycle"))
    context = {"campaign": ctl, **architecture_context(arch)}
    require(read_json(native / "context.json") == read_json(security / "context.json", reject_duplicates=True) ==
            context and read_json(lifecycle / "controller.json") == ctl,
            "mixed native, security or lifecycle contexts")
    codes = result_check(native, NATIVE_GATES)
    require(read_json(native / "results.json") == codes, "inconsistent native gate result summary")
    result_check(security, SECURITY_GATES, SECURITY_RAW)
    coverage = verify_coverage(security, context, pinned_inventory(profile))
    result_check(lifecycle, LIFECYCLE_GATES)
    bases = read_json(native / "base-images.json")
    update = PROFILE.bases[-1]
    require(bases["architecture"] == arch and bases["update_index"] == f"{update.tag}@sha256:{update.index}" and
            [row["ref"] for row in bases["images"]] == [base.ref(arch) for base in PROFILE.bases], "wrong native bases")
    for row in bases["images"]:
        sha(row["id"], 64)
    images = verify_image_roles(native, arch, profile)
    require(read_json(native / "runtime-rpms.json") == rpm_report(native, arch, PROFILE), "invalid signed RPM evidence")
    scan = read_json(native / "container-scan.json")
    require(scan["Results"] and not any(result.get("Vulnerabilities") for result in scan["Results"]), "runtime scan found vulnerabilities")
    require(read_json(native / "trivy-db.json").get("VulnerabilityDB"), "missing Trivy advisory database evidence")
    advisory = (native / "logs/advisory_db.log").read_text().splitlines()
    require(len(advisory) == 4 and all(re.fullmatch(r"[0-9a-f]{40} \S+", advisory[i]) for i in (1, 3)),
            "missing Rust advisory database evidence")
    require(scan_gate(security, ctl)["accepted_exact_source_false_positives"] == [], "historical exceptions cannot carry forward")
    iac = read_json(security / "iac.json")
    require(iac["SchemaVersion"] == 2 and iac["Results"] and any(
        row["Target"] == "Containerfile" and row["Type"] == "dockerfile" and row["MisconfSummary"]["Successes"] > 0
        for row in iac["Results"]) and all(not row["reported_findings"] and not row["MisconfSummary"]["Failures"]
                                           for row in iac["Results"]), "incomplete or failing IaC report")
    association = read_json(lifecycle / "runtime.association.json")
    config_id = read_json(native / "runtime.manifest.json")["config"]["digest"]
    require(association == bind_lifecycle_runtime(native, ctl, arch, read_json(lifecycle / "runtime-selection.json"),
                                                  config_id), "wrong lifecycle runtime association")
    for phase, gate in (("default", "default_image"), ("harness", "harness_runtime_image")):
        match = re.fullmatch(r"container_image=(?:sha256:)?([0-9a-f]{64})\n", (lifecycle / f"logs/{gate}.log").read_text())
        require(match and f"sha256:{match[1]}" == config_id, f"{phase} broker ran the wrong config ID")
        require(read_json(lifecycle / f"{phase}.shutdown.json") == {
            "state": {"Status": "exited", "ExitCode": 0, "OOMKilled": False}, "sigterm": True, "orderly": True,
        }, f"{phase} broker did not shut down cleanly")
        match = re.fullmatch(r"podman_stop_exit=0 stop_ms=(\d+)\n", (lifecycle / f"logs/{phase}_shutdown.log").read_text())
        require(match and int(match[1]) < 15000, f"{phase} broker exceeded orderly shutdown budget")
    require(checksums((lifecycle / "logs/schema.log").read_text()) == SCHEMA_FILES, "wrong lifecycle schema")
    cert = harness_check(lifecycle, arch, PROFILE) | {
        "smoke": cert_junit(lifecycle / "junit-smoke.xml", PROFILE.cert_count, PROFILE.cert_inventory),
    }
    require(read_json(lifecycle / "cert.json") == cert, "wrong ARCH CERT summary")
    for name in ("THIRD_PARTY_LICENSES.html", "Sleet-LICENSE", "UCI-LICENSE"):
        require(regular(native / name).stat().st_size > 0, "missing license evidence")
    return {"images": images, "cert": cert, "source_history_coverage": coverage}


def verify(aggregate, ctl):
    require({path.name for path in aggregate.iterdir()} == {artifact_name(ctl, arch) for arch in ARCHES},
            "exactly one AMD64 and one ARM64 archive from this attempt are required")
    return {"controller": ctl, "disposition": "READY_FOR_INDEPENDENT_REVIEW", "publication": False,
            "architectures": {arch: archive_check(aggregate / artifact_name(ctl, arch), ctl, arch) for arch in ARCHES}}


def verify_zips(archive, ctl):
    names = [artifact_name(ctl, arch) for arch in ARCHES]
    verdict = artifact_name(ctl, "verdict")
    expected = {f"{name}.zip" for name in (*names, verdict)}
    require({path.name for path in archive.iterdir()} == expected,
            "expected both native artifact ZIPs and the terminal verdict ZIP for the reviewed attempt")
    with tempfile.TemporaryDirectory(prefix="sleet-native-replay-") as directory:
        directory = Path(directory)
        aggregate = directory / "aggregate"
        original = directory / "original"
        remaining = MAX_EXPANDED
        destinations = {name: aggregate / name for name in names} | {verdict: original}
        for name, dest in destinations.items():
            path = regular(archive / f"{name}.zip")
            require(path.stat().st_size <= MAX_ZIP, "oversized native artifact ZIP")
            with path.open("rb") as stream:
                remaining = extract_zip(stream, dest, remaining)
        result = verify(aggregate, ctl)
        require({path.name for path in original.iterdir()} == {"verdict.json"} and
                regular(original / "verdict.json").read_bytes() == (json.dumps(result, indent=2, sort_keys=True) + "\n").encode(),
                "terminal verdict is missing, rejected or differs from offline verification")
        return result


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    commands = cli.add_subparsers(dest="op", required=True)
    for op, args in {
        "prepare": ("requested",), "check-controller": ("controller",),
        "lifecycle-controller": ("controller", "source", "output"), "preload-refs": ("arch",),
        "native-host": ("arch", "output"), "export": ("arch", "output", "stages", "host"),
        "verdict": ("aggregate", "output"), "offline": ("aggregate", "companion", "run", "attempt"),
    }.items():
        sub = commands.add_parser(op)
        for arg in args:
            sub.add_argument(arg, **({"choices": ARCHES} if arg == "arch" else {}))
    args = cli.parse_args()
    ci = Path(__file__).resolve().parents[1]
    match args.op:
        case "prepare":
            prepare(ci, args.requested)
        case "check-controller":
            check_controller(ci, Path(args.controller))
        case "lifecycle-controller":
            ctl = check_controller(ci, Path(args.controller))
            check_qualification_checkout(Path(args.source), ctl)
            write_json(args.output, ctl)
        case "preload-refs":
            update = PROFILE.bases[-1]
            print(*(base.ref(args.arch) for base in PROFILE.bases), f"{update.tag}@sha256:{update.index}",
                  f"{PROFILE.harness()['repository']}@{PROFILE.harness()['platforms'][args.arch]}", sep="\n")
        case "native-host":
            write_json(args.output, native_host(args.arch))
        case "export":
            export(ci, Path(args.output), args.arch, json.loads(args.stages), Path(args.host))
        case "verdict":
            ctl = expected_controller(ci)
            output = Path(args.output)
            try:
                require(os.environ["NATIVE_RESULT"] == os.environ["DOWNLOAD_RESULT"] == "success",
                        "native matrix or same-attempt artifact download did not succeed")
                write_json(output / "verdict.json", verify(Path(args.aggregate), ctl))
            except (ValueError, OSError, LookupError, TypeError) as exc:
                write_json(output / "rejection.json", {"controller": ctl, "publication": False,
                                                       "disposition": "QUALIFICATION_FAILED", "reason": str(exc)})
                raise
        case "offline":
            require(git(ci, "rev-parse", "HEAD").decode().strip() == sha(args.companion) and
                    not git(ci, "status", "--porcelain=v1", "--untracked-files=no"), "use the clean reviewed companion checkout")
            campaign = {"companion_repository": COMPANION, "ci_commit": args.companion,
                        "ci_tree": git(ci, "rev-parse", "HEAD^{tree}").decode().strip(), "run_id": int(args.run),
                        "attempt": int(args.attempt)}
            print(json.dumps(verify_zips(Path(args.aggregate), hosted_controller(campaign)), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()