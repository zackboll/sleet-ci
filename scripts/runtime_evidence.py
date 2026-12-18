"""Verify the reviewed AlmaLinux Micro transaction and bind it to a child image."""

import re

from provenance import digest, read_json, require

RPM_ARCH = {"amd64": "x86_64", "arm64": "aarch64"}
GLIBC = {"glibc", "glibc-common", "glibc-minimal-langpack"}
BEFORE = "0:2.39-147.el10_3.alma.1"
AFTER = "0:2.39-147.el10_3.2.alma.1"
MICRO_ENV = {
    "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "SLEET_METRICS_PORT=21312",
}
FILES = (
    "/usr/lib/os-release",
    "/usr/share/licenses/almalinux-release/LICENSE",
    "/usr/share/licenses/glibc/COPYING.LIB",
    "/usr/lib/sysimage/rpm/rpmdb.sqlite",
    "/var/lib/dnf/history.sqlite",
)
TOOLS = "dnf dnf-3 dnf5 microdnf rpm rpmdb rpmkeys rpmquery rpmverify yum".split()


def runtime_config(config):
    require(len(config["Env"]) == len(MICRO_ENV) and set(config["Env"]) == MICRO_ENV,
            "runtime environment differs from the reviewed Micro contract")
    require(config["User"] == "1000" and config["WorkingDir"] == "/opt/sleet"
            and config["Entrypoint"] == ["sleet"] and not config.get("Cmd"), "wrong runtime startup configuration")
    health = config["Healthcheck"]
    require((health["Interval"], health["Timeout"], health["Retries"]) == (10_000_000_000, 3_000_000_000, 3),
            "runtime health-check timing changed")


def filesystem(podman, ref, arch):
    # Run as the configured runtime UID, with neither networking nor host mounts.
    script = """
        test "$(id -u):$(id -g)" = 1000:1000
        test "$(uname -m)" = "$1"
        . /etc/os-release
        test "$ID:$VERSION_ID" = almalinux:10.3
        test -L /bin
        test -L /lib
        test -L /lib64
        test "$(getconf GNU_LIBC_VERSION)" = 'glibc 2.39'
        test -d /opt/sleet/config/services.d
        for path in /opt/sleet/config/server.toml /opt/sleet/config/services.d/*.toml; do
            test -f "$path"
            test -r "$path"
            test "$(stat -c '%u:%g:%a' "$path")" = 1000:1000:644
        done
        for tool in $2; do
            if command -v "$tool" >/dev/null 2>&1; then exit 1; fi
        done
        shift 2
        for path in "$@"; do test -s "$path"; test -r "$path"; done
        sha256sum "$@"
    """
    output = podman("run", "--rm", "--network", "none", "--entrypoint", "/bin/sh", ref,
                    "-ec", script, "micro-check", RPM_ARCH[arch], " ".join(TOOLS), *FILES)
    return {path: value for value, path in (line.split() for line in output.decode().splitlines())}


def inventory(log, marker):
    require(log.count(marker + "\n") == 1, f"missing or ambiguous {marker}")
    rows = {}
    pattern = r"([a-zA-Z0-9_.+-]+)\t([0-9]+:[^\s]+)\t([a-zA-Z0-9_()]+)"
    for line in log.split(marker + "\n", 1)[1].splitlines():
        match = re.fullmatch(pattern, line)
        if not match:
            break
        name, evr, arch = match.groups()
        require(name not in rows, f"duplicate RPM {name}")
        rows[name] = [evr, arch]
    return rows


def filesystem_check(files):
    require(set(files) == set(FILES) and all(re.fullmatch(r"[0-9a-f]{64}", v) for v in files.values()),
            "missing runtime filesystem evidence")


def rpm_report(path, arch):
    config = read_json(path / "runtime.inspect.json")["config"]
    runtime_config(config)
    files = read_json(path / "runtime-filesystem.json")
    filesystem_check(files)
    build = (path / "logs/runtime_build.log").read_text()
    before = inventory(build, "Runtime RPM inventory before update:")
    after = inventory(build, "Runtime RPM inventory after update:")
    machine = RPM_ARCH[arch]
    require(before.get("almalinux-release") == ["0:10.3-15.el10", machine] and
            before.get("gpg-pubkey") == ["0:c2a1e572-668fe8ef", "(none)"], "wrong Micro release or RPM signing key")
    require(all(before.get(pkg) == [BEFORE, machine] for pkg in GLIBC), "unexpected original glibc identities")
    require(after == before | {pkg: [AFTER, machine] for pkg in GLIBC}, "unexpected Micro RPM changes")
    scan_file = path / "container-scan.json"
    scan = read_json(scan_file)
    child = read_json(path / "runtime.image.json")["digest"]
    ref = f"127.0.0.1:5500/sleet/runtime@{child}"
    meta = scan["Metadata"]
    require(scan["ArtifactName"] == ref and ref in meta["RepoDigests"]
            and meta["ImageID"] == read_json(path / "runtime.manifest.json")["config"]["digest"],
            "runtime scan is not bound to the qualified image")
    require(meta["OS"]["Family"] == "alma" and meta["OS"]["Name"] == "10.3", "unexpected runtime scan OS")
    packages, = [row["Packages"] for row in scan["Results"] if row["Class"] == "os-pkgs" and row["Type"] == "alma"]
    actual = {}
    for row in packages:
        name = row["Name"]
        require(row["AnalyzedBy"] == "rpm" and name not in actual, "invalid scanned RPM inventory")
        actual[name] = [f"{row.get('Epoch') or 0}:{row['Version']}-{row['Release']}",
                        "(none)" if row["Arch"] == "None" else row["Arch"]]
    require(actual == after, "scanned runtime RPM inventory differs from the verified transaction")
    return {"architecture": arch, "runtime_child": child, "scan_sha256": digest(scan_file.read_bytes()),
            "release": "AlmaLinux 10.3", "before": before, "after": after, "files": files,
            "package_manager_commands_absent": TOOLS}