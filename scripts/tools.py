"""Install checksum-pinned standalone tools in a throwaway directory."""

import argparse
from pathlib import Path
import platform
import subprocess
import tarfile
import tempfile
from urllib.request import urlopen

from provenance import digest, require

PINS = {
    "actionlint": ("rhysd/actionlint", "1.7.9", {
        "amd64": ("actionlint_1.7.9_linux_amd64.tar.gz", "233b280d05e100837f4af1433c7b40a5dcb306e3aa68fb4f17f8a7f45a7df7b4"),
        "arm64": ("actionlint_1.7.9_linux_arm64.tar.gz", "6b82a3b8c808bf1bcd39a95aced22fc1a026eef08ede410f81e274af8deadbbc"),
    }),
    "gitleaks": ("gitleaks/gitleaks", "8.30.0", {
        "amd64": ("gitleaks_8.30.0_linux_x64.tar.gz", "79a3ab579b53f71efd634f3aaf7e04a0fa0cf206b7ed434638d1547a2470a66e"),
        "arm64": ("gitleaks_8.30.0_linux_arm64.tar.gz", "b4cbbb6ddf7d1b2a603088cd03a4e3f7ce48ee7fd449b51f7de6ee2906f5fa2f"),
    }),
    "trivy": ("aquasecurity/trivy", "0.69.3", {
        "amd64": ("trivy_0.69.3_Linux-64bit.tar.gz", "1816b632dfe529869c740c0913e36bd1629cb7688bd5634f4a858c1d57c88b75"),
        "arm64": ("trivy_0.69.3_Linux-ARM64.tar.gz", "7e3924a974e912e57b4a99f65ece7931f8079584dae12eb7845024f97087bdfd"),
    }),
    "syft": ("anchore/syft", "1.42.2", {
        "amd64": ("syft_1.42.2_linux_amd64.tar.gz", "1d3cc98b13ce3dfb6083ef42f64f1033e40d7dea292e8ea85ed1cf88efb2f542"),
        "arm64": ("syft_1.42.2_linux_arm64.tar.gz", "49aa164f953adcca6d80d6ce6d2a61d3226be72046a0b3ddd02d9c28c49c916d"),
    }),
    "cyclonedx": ("CycloneDX/cyclonedx-cli", "0.29.1", {
        "amd64": ("cyclonedx-linux-x64", "1daceab1a7613603072db34d406659f0865623a4f137637440764cb9aa31236c"),
        "arm64": ("cyclonedx-linux-arm64", "f5e06b0ca05895feb39fb0d66443d6c64a50a7ac545e20a01b193b09adb1be9f"),
    }),
}


def install(name, directory):
    arch = {"x86_64": "amd64", "aarch64": "arm64"}[platform.machine()]
    repo, version, platforms = PINS[name]
    filename, expected = platforms[arch]
    directory.mkdir(parents=True, exist_ok=True)
    dest = directory / name
    with tempfile.TemporaryDirectory(dir=directory) as temp:
        asset = Path(temp, filename)
        with urlopen(f"https://github.com/{repo}/releases/download/v{version}/{filename}", timeout=90) as response:
            asset.write_bytes(response.read())
        require(digest(asset.read_bytes()) == expected, f"{name} release checksum mismatch")
        if filename.endswith(".tar.gz"):
            with tarfile.open(asset) as archive:
                member = next(m for m in archive.getmembers() if m.name.removeprefix("./") == name and m.isfile())
                with archive.extractfile(member) as stream:
                    dest.write_bytes(stream.read())
        else:
            asset.replace(dest)
    dest.chmod(0o755)
    return dest


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("names", nargs="+", choices=PINS)
    cli.add_argument("--directory", type=Path)
    args = cli.parse_args()
    if args.directory:
        for name in args.names:
            install(name, args.directory)
    else:
        require(args.names == ["actionlint"], "--directory is required for installation")
        with tempfile.TemporaryDirectory() as directory:
            binary = install("actionlint", Path(directory))
            subprocess.run([binary, "-version"], check=True)
            subprocess.run([binary, "-color", "-shellcheck=", "-pyflakes="], check=True)


if __name__ == "__main__":
    main()