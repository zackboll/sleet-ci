"""Check image properties and produce architecture-scoped qualification evidence."""

import argparse
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import tomllib

from image_content import MANIFEST_MEDIA, blob_path, verify_blobs
from profiles import ARCHES, HISTORICAL, PROFILES
from provenance import (SCHEMA_FILES, SCHEMA_REF, SCHEMA_REPO, SCHEMA_VERSION, digest, qualification_profile,
                        read_json, require, sha, write_json)
from runtime_evidence import check_health, filesystem, rpm_report, runtime_config, sbom_binding

MAIN = "UCI_MessageDefinitions_v2_5_0.xsd"
XS_PATH = f"/opt/sleet/spec/{SCHEMA_VERSION}/{MAIN}"
RUNTIME_SCHEMA_LABELS = {f"org.sleet.uci.{key}": value for key, value in {
    "schema_version": SCHEMA_VERSION, "schema_filename": MAIN, "repo": SCHEMA_REPO, "ref": SCHEMA_REF,
}.items()}
FROZEN = PROFILES[HISTORICAL]
HEALTH_TEST = list(FROZEN.health_test)
VALIDATION = frozenset("builder_environment builder_tools fmt clippy doc generator build test gate audit deny advisory_db licenses "
                       "license_artifact all_features_clippy all_features_test".split())
NATIVE = VALIDATION | frozenset("native source_contract builder_build validate tracked_unchanged runtime_build "
                               "runtime_inspect health_negative builder_transport runtime_transport builder_manifest runtime_manifest "
                               "builder_sbom runtime_sbom container_scan runtime_rpms final_source".split())
PULL = frozenset("pull_builder pull_runtime builder_identity runtime_identity builder_rust health_negative "
                 "harness_image harness_inventory broker_start readiness preflight exhaustive final_source".split())
LIFECYCLE_INPUT = "runtime.lifecycle-input.json"
LIFECYCLE_BUILD_RESULTS = frozenset("base_images native source_contract builder_build tracked_unchanged runtime_build "
                                    "runtime_inspect runtime_transport runtime_manifest runtime_sbom final_source".split())


def podman(*args):
    return subprocess.check_output(["podman", *args], timeout=60)


def init_context(ev, ctl, arch):
    for name in ("results", "logs"):
        (ev / name).mkdir(parents=True, exist_ok=True)
    write_json(ev / "context.json", {"campaign": ctl, "architecture": arch,
               "host_machine": platform.machine(), "runner_os": os.environ["RUNNER_OS"],
               "runner_arch": os.environ["RUNNER_ARCH"]})


def image_info(ev, kind, image_digest, local_image, arch, registry, pulled_path, transfer, profile=FROZEN):
    manifest_file = ev / f"{kind}.manifest.json"
    config_file = ev / f"{kind}.config.json"
    manifest = read_json(manifest_file)
    config = read_json(config_file)
    local_id = podman("image", "inspect", "--format", "{{.Id}}", local_image).decode().strip()
    local_id = "sha256:" + sha(local_id.removeprefix("sha256:"), 64)
    require(image_digest == "sha256:" + digest(manifest_file.read_bytes()), "transport manifest digest mismatch")
    require(manifest["config"]["digest"] == "sha256:" + digest(config_file.read_bytes()), "transport config digest mismatch")
    require(config["architecture"] == arch and config["os"] == "linux", "wrong manifest architecture/OS")
    require(manifest["mediaType"] == MANIFEST_MEDIA, "unexpected transport serialization")
    local = read_json(ev / f"{kind}.inspect.json")
    local_layers = local["RootFS"]["Layers"]
    require(local_layers == config["rootfs"]["diff_ids"], "registry image filesystem differs from local image")
    pulled, = read_json(pulled_path)
    check_selected(pulled, manifest, config, arch)
    if kind == "runtime":
        runtime_config(config["config"], profile)
        check_health(healthcheck(pulled, profile), profile)
        for field in ("User", "Entrypoint", "WorkingDir", "Labels", "Env"):
            require(pulled["Config"][field] == local["config"][field], f"runtime {field} changed in transport")
    blobs = verify_blobs(registry, manifest)
    write_json(ev / f"{kind}.content.json", {"manifest_digest": image_digest, "platform": arch,
               "pulled_config_id": manifest["config"]["digest"], "blobs": blobs})
    if not profile.nonpublishing_hosted:
        destination = Path(transfer) / kind
        destination.mkdir(parents=True)
        for entry in blobs:
            path = destination / entry["digest"]
            if not path.exists():
                shutil.copyfile(blob_path(registry, entry["digest"]), path)
    write_json(ev / f"{kind}.image.json", {
        "digest": image_digest, "local_id": local_id, "mediaType": manifest["mediaType"],
        "size": manifest_file.stat().st_size, "platform": {"architecture": arch, "os": "linux"},
    })


def healthcheck(info, profile=FROZEN):
    # Podman image inspect exposes Docker health metadata at the top level;
    # Docker-style and raw config representations nest it under Config.
    candidates = [obj[key] for obj in (info, info["Config"]) for key in ("Healthcheck", "HealthCheck")
                  if key in obj and obj[key] is not None]
    require(candidates and all(isinstance(h, dict) and h.get("Test") == list(profile.health_test) for h in candidates),
            "runtime healthcheck absent, incorrect or conflicting")
    if profile.maintained_runtime:
        for item in candidates:
            check_health(item, profile)
    return candidates[0]


def check_selected(info, manifest, config, arch):
    # A Podman local manifest may have different compressed layer descriptors.
    # The image ID is the registry config hash, which binds all uncompressed layers.
    require(info["Id"].removeprefix("sha256:") == manifest["config"]["digest"].removeprefix("sha256:")
            and info["Architecture"] == arch and info["Os"] == "linux"
            and info["RootFS"]["Layers"] == config["rootfs"]["diff_ids"], "selected child config or filesystem mismatch")


def lifecycle_input(native, ctl, arch):
    from verdict import MACHINES, image_descriptor

    profile = qualification_profile(ctl)
    require(profile.maintained_runtime, "lifecycle binding requires a reviewed maintenance profile")
    machine, runner_arch = MACHINES[arch]
    context = read_json(native / "context.json")
    require(context == {"campaign": ctl, "architecture": arch, "host_machine": machine,
                        "runner_os": "Linux", "runner_arch": runner_arch},
            "native lifecycle input has the wrong campaign or architecture")
    # This subset covers the runtime evidence inputs, not the full native verdict.
    for name in sorted(LIFECYCLE_BUILD_RESULTS):
        require((native / "results" / name).read_text().strip() == "0"
                and (native / "logs" / f"{name}.log").is_file(), f"missing or failed native lifecycle input gate: {name}")
    descriptor = image_descriptor(native, "runtime", arch, profile)
    inspection = read_json(native / "runtime.inspect.json")
    image = read_json(native / "runtime.image.json")
    local_id = "sha256:" + sha(inspection["Id"].removeprefix("sha256:"), 64)
    require(image["local_id"] == local_id and image["mediaType"] == descriptor["mediaType"]
            and inspection["Os"] == "linux", "native runtime image/inspection mismatch")
    runtime_config(inspection["config"], profile)
    # Bind the existing native records as a set, so replacing an otherwise valid
    # record from another build cannot silently change the archived association.
    records = ("runtime.inspect.json", "runtime.image.json", "runtime.content.json", "runtime.sbom.json")
    return {"native_context": context, "runtime": descriptor,
            "runtime_config_id": read_json(native / "runtime.manifest.json")["config"]["digest"],
            "native_record_sha256": {name: digest((native / name).read_bytes()) for name in records}}


def bind_lifecycle_runtime(native, ctl, arch, info, requested_id):
    actual = lifecycle_input(native, ctl, arch)
    require(read_json(native / LIFECYCLE_INPUT) == actual, "native lifecycle input record does not match build evidence")
    expected_id = actual["runtime_config_id"].removeprefix("sha256:")
    require(sha(requested_id.removeprefix("sha256:"), 64) == expected_id,
            "requested runtime is not the verified native runtime config")
    manifest_bytes = (native / "runtime.manifest.json").read_bytes()
    config_bytes = (native / "runtime.config.json").read_bytes()
    require("sha256:" + digest(manifest_bytes) == actual["runtime"]["digest"]
            and digest(config_bytes) == expected_id, "verified native manifest or config changed during binding")
    manifest, config = json.loads(manifest_bytes), json.loads(config_bytes)
    # The local Podman manifest digest can differ. The exact registry config
    # hash and its uncompressed layer IDs identify the image exercised locally.
    check_selected(info, manifest, config, arch)
    profile = qualification_profile(ctl)
    runtime_config(config["config"], profile)
    runtime_config(info["Config"] | {"Healthcheck": healthcheck(info, profile)}, profile)
    return {"scope": "lifecycle-only", "native_input": actual}


def inspect_image(ev, kind, path, arch, ref, profile=FROZEN):
    info, = read_json(path)
    require(info["Architecture"] == arch and info["Os"] == "linux", f"wrong {kind} local image platform")
    workdir = "/build" if kind == "builder" else "/opt/sleet"
    config = info["Config"]
    require(config["WorkingDir"] == workdir, f"wrong {kind} workdir")
    binary = f"{workdir}/target/release/sleet" if kind == "builder" else "/usr/local/bin/sleet"
    paths = [binary, *(f"{workdir}/spec/{SCHEMA_VERSION}/{name}" for name in SCHEMA_FILES)]
    if kind == "runtime":
        require(config["User"] == "1000" and config["Entrypoint"] == ["sleet"], "runtime user/entrypoint mismatch")
        labels = info.get("Labels") or config["Labels"]
        for key, value in RUNTIME_SCHEMA_LABELS.items():
            require(labels.get(key) == value, f"incorrect runtime schema label {key}")
        config = config | {"Healthcheck": healthcheck(info, profile)}
        runtime_config(config, profile)
        write_json(ev / "runtime-filesystem.json", filesystem(podman, ref, arch))
        contents = podman("run", "--rm", "--network", "none", "--entrypoint", "/bin/cat", ref,
                          "/opt/sleet/config/server.toml")
        cfg = tomllib.loads(contents.decode())
        require(cfg["schema_path"] == XS_PATH and cfg["schema_version"] == SCHEMA_VERSION
                and cfg["services_dir"] == "./config/services.d" and cfg["bind_addr"] == "0.0.0.0:9000"
                and cfg["metrics_bind_addr"] == "0.0.0.0:21312", "embedded runtime configuration mismatch")
        (ev / "runtime-server.toml").write_bytes(contents)
    else:
        # The old selective COPY and the current COPY . . have different contracts.
        files = ("Makefile", "INTENT.md", "CONTRIBUTING.md")
        checks = " && ".join(f"test {'-s' if profile.maintained_runtime else '! -e'} /build/{name}" for name in files)
        if profile.maintained_runtime:
            checks += " && . /etc/os-release && test \"$ID:$VERSION_ID\" = almalinux:10.2"
        podman("run", "--rm", "--network", "none", "--entrypoint", "/bin/sh", ref, "-ec", checks)
    hashes = checksums(podman("run", "--rm", "--network", "none", "--entrypoint", "/usr/bin/sha256sum", ref,
                              *paths).decode())
    require({name: hashes[name] for name in SCHEMA_FILES} == SCHEMA_FILES, f"{kind} embedded schema mismatch")
    if kind == "runtime":
        require(hashes["sleet"] == read_json(ev / "builder.inspect.json")["release_sha256"],
                "runtime executable differs from qualified builder output")
    write_json(ev / f"{kind}.inspect.json", {key: info[key] for key in ("Id", "Architecture", "Os", "RootFS")}
               | {"config": config, "release_sha256": hashes["sleet"], "schema_files": SCHEMA_FILES})


def checksums(text):
    return {Path(path).name: sha(value, 64) for value, path in (line.split(maxsplit=1) for line in text.splitlines())}


def source_contract(source, profile=FROZEN):
    rust = tomllib.loads((source / "rust-toolchain.toml").read_text())["toolchain"]
    recipe = (source / "Containerfile").read_text()
    makefile = (source / "Makefile").read_text()
    require(rust["channel"] == profile.rust and {"rustfmt", "clippy"} <= set(rust["components"]), "source Rust pin changed")
    audit, deny, about = profile.cargo_tools
    if profile.maintained_runtime:
        require(digest(recipe.encode()) == profile.recipe_sha256 and
                digest((source / "scripts/update-runtime-rpms.sh").read_bytes()) == profile.rpm_script_sha256,
                "current runtime recipe differs from reviewed objects")
        tool_pins = (f"ARG CARGO_AUDIT_VERSION={audit}", f"ARG CARGO_DENY_VERSION={deny}", f"ARG CARGO_ABOUT_VERSION={about}")
    else:
        tool_pins = (f"cargo-audit --version {audit} --locked", f"cargo-deny --version {deny} --locked",
                     f"cargo-about --version {about} --locked --features cli")
    for pin in (*tool_pins, f"ARG UCI_REF={SCHEMA_REF}", f"ARG UCI_SCHEMA_VERSION={SCHEMA_VERSION}"):
        require(pin in recipe, f"source Containerfile pin changed: {pin}")
    require(f"UCI_REF := {SCHEMA_REF}" in makefile and f"SPEC_VERSION ?= {SCHEMA_VERSION}" in makefile,
            "source Makefile schema pins changed")
    require(f'LA_CAL_HARNESS_TAG: "{profile.harness_tag}"' in (source / ".gitlab-ci.yml").read_text(), "source harness pin changed")


def base_images(ev, profile, arch):
    require(profile.maintained_runtime, "base verification requires a reviewed maintenance profile")
    records = []
    for base in profile.bases:
        child = base.ref(arch)
        info, = json.loads(podman("image", "inspect", child))
        require(info["Architecture"] == arch and info["Os"] == "linux" and info["Digest"] == child.split("@", 1)[1],
                f"wrong native base image: {child}")
        records.append({"ref": child, "id": sha(info["Id"].removeprefix("sha256:"), 64)})
    # The current source pins the update stage to the index in its Containerfile.
    update = profile.bases[-1]
    update_index = f"{update.tag}@sha256:{update.index}"
    actual = podman("image", "inspect", "--format", "{{.Id}}", update_index).decode().strip()
    require(actual.removeprefix("sha256:") == records[-1]["id"], "update index did not select reviewed native child")
    write_json(ev / "base-images.json", {"architecture": arch, "images": records, "update_index": update_index})


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("controller", type=Path)
    cli.add_argument("evidence", type=Path)
    cli.add_argument("architecture", choices=ARCHES)
    cli.add_argument("command")
    cli.add_argument("args", nargs="*")
    args = cli.parse_args()
    ev, arch, ctl = args.evidence, args.architecture, read_json(args.controller)
    profile = qualification_profile(ctl)
    match args.command, args.args:
        case "init", []:
            init_context(ev, ctl, arch)
        case "finish" | "finish-pull", []:
            expected = NATIVE if args.command == "finish" else PULL
            if profile.maintained_runtime and args.command == "finish":
                expected = expected | {"base_images", "lifecycle_input"}
            if profile.nonpublishing_hosted and args.command == "finish":
                expected |= {"locked_dependencies", "builder_inspect"}
            results = {p.name: int(p.read_text()) for p in (ev / "results").iterdir()}
            write_json(ev / "results.json", results)
            require(expected <= results.keys(), f"missing results: {sorted(expected - results.keys())}")
            require(not any(results.values()), f"failed required results: {[(k, v) for k, v in results.items() if v]}")
        case "source", [source]:
            source_contract(Path(source), profile)
        case "inspect", [kind, path]:
            inspect_image(ev, kind, path, arch, f"localhost/sleet-ci/{kind}:qualified", profile)
        case "inspect-pull", [kind, path, ref, native]:
            native = Path(native)
            check_selected(read_json(path)[0], read_json(native / f"{kind}.manifest.json"),
                           read_json(native / f"{kind}.config.json"), arch)
            inspect_image(ev, kind, path, arch, ref, profile)
            require(read_json(ev / f"{kind}.inspect.json") == read_json(native / f"{kind}.inspect.json"),
                    f"{kind}: pulled and built inspections differ")
            if kind == "runtime":
                require((ev / "runtime-server.toml").read_bytes() == (native / "runtime-server.toml").read_bytes(),
                        "pulled embedded server configuration differs")
                require(read_json(ev / "runtime-filesystem.json") == read_json(native / "runtime-filesystem.json"),
                        "pulled Micro filesystem evidence differs")
        case "image", [kind, image_digest, local_image, registry, pulled, transfer]:
            image_info(ev, kind, image_digest, local_image, arch, registry, pulled, transfer, profile)
        case "sbom", [kind]:
            image = read_json(ev / f"{kind}.image.json")["digest"]
            write_json(ev / f"{kind}.sbom.json", sbom_binding(ev, kind, arch, image, profile))
        case "runtime-rpms", []:
            write_json(ev / "runtime-rpms.json", rpm_report(ev, arch, profile))
        case "builder-tools", []:
            print(profile.rust, *profile.cargo_tools)
        case "base-refs", []:
            require(profile.maintained_runtime, "base overrides require a reviewed maintenance profile")
            print(*(base.ref(arch) for base in profile.bases))
        case "base-images", []:
            base_images(ev, profile, arch)
        case "seal-lifecycle-input", []:
            write_json(ev / LIFECYCLE_INPUT, lifecycle_input(ev, ctl, arch))
        case "local-runtime", [native, path, requested_id]:
            info, = read_json(path)
            association = bind_lifecycle_runtime(Path(native), ctl, arch, info, requested_id)
            write_json(ev / "runtime.association.json", association)
        case "harness-digest", []:
            print(ctl["harness"]["platforms"][arch])
        case "harness", [path]:
            info, = read_json(path)
            require(info["Architecture"] == arch and info["Os"] == "linux" and info["Digest"] == profile.harness()["platforms"][arch],
                    "wrong harness image platform or digest")
            write_json(ev / "harness.image.json", {"digest": info["Digest"], "architecture": arch, "id": info["Id"]})
        case "schema", [path]:
            require(checksums(Path(path).read_text()) == SCHEMA_FILES, "harness schema mismatch")
        case "harness-config", [source, destination]:
            config = (Path(source) / "config/harness-server.toml").read_text()
            config, count = re.subn(r"^schema_path\s*=.*$", f'schema_path = "{XS_PATH}"', config, flags=re.M)
            require(count == 1, "expected exactly one temporary schema-path replacement")
            Path(destination).write_text(config)
        case "cert", []:
            from verdict import cert_junit, harness_check

            result = harness_check(ev, arch, profile)
            if profile.maintained_runtime:
                result["smoke"] = cert_junit(ev / "junit-smoke.xml", profile.cert_count, profile.cert_inventory)
            write_json(ev / "cert.json", result)
        case _:
            cli.error("unsupported operation or argument count")


if __name__ == "__main__":
    main()