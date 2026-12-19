# SLEET-FORK-006-R1: versioned qualification profiles

A profile is a reviewed requirement set, not a selection made from the results
of a test. The current profile is **local only**. This branch does not authorize
it for GHCR transfer or change the hosted workflow's package names or permissions.

## Crosswalk

| Requirement | `frozen-2026.10.02-r1` | `sleet-2026.11.01-r1` |
| --- | --- | --- |
| Source / parent | `bb69f424…` / `53393423…` | `276d768a…` / canonical release `e4ccd9de…` |
| Expected tree | `937cfb36…` | `ccc3b335…` |
| Rust / audit / deny / about | `1.95.0` / `0.22.1` / `0.19.4` / `0.9.0` | `1.98.1` / `0.23.0` / `0.20.2` / `0.9.3` |
| Builder | AlmaLinux `10.1-20260129` | AlmaLinux `10.2-20261114`, reviewed native child; upstream installs checksummed tools |
| Canonical runtime before candidate patch | n/a | AlmaLinux Micro `10.2-20261114`; not an accepted candidate substitute |
| Candidate runtime base / update stage | AlmaLinux Micro / AlmaLinux `10.3-20261116` | Same vendor releases, reviewed child for each architecture |
| Exact glibc change (`glibc`, `glibc-common`, `glibc-minimal-langpack`) | `0:2.39-147.el10_3.alma.1` → `0:2.39-147.el10_3.2.alma.1` | Same start → `0:2.39-147.el10_3.3.alma.1` |
| Healthcheck | Shell; 10 s interval; 3 s timeout; 3 retries | Exec `/usr/local/bin/sleet --health-check`; 5 s interval; 3 s timeout; 10 s start period; 3 retries |
| Runtime environment | Pinned `PATH`; `SLEET_METRICS_PORT=21312` | Same plus `SLEET_BIND_ADDRESS=0.0.0.0` and `SLEET_METRICS_ADDRESS=0.0.0.0` |
| LA-CAL | `v2026.10.02`; pinned two-child index | `v2026.11.01`; independently verified index and native children |
| CERT / exhaustive | 72 CERT; 8,795 variants (260 accept, 8,535 reject) | Same totals and multiset hashes verified independently using collect-only CERT and the unexecuted variant factory with the pinned harness/config/schema |
| Transport evidence | Per-arch registry child, config, layer integrity, and SBOM hash | Same, plus SBOM subject manifest and the target RPM versions/arch in the CycloneDX inventory |
| Hosted transfer | Existing exact historical source policy | Denied before GHCR access; no current authorization |

Full pins, including Cargo.lock, source recipe, harness and base child digests,
are in `scripts/profiles.py`. The current upstream tag peels to the exact
canonical baseline; the canonical and authoritative fork main were independently
checked at that revision. The local candidate is not inferred from a branch,
tag, remote mirror, or matching tree; its exact commit and signed-update recipe
are checked against the detached checkout and its single parent. UCI 002.5.0
commit, tree and both XSD hashes remain required. `SLEET_BIND_ADDRESS` changes
the listener IP, not its TOML port. `SLEET_METRICS_ADDRESS` and
`SLEET_METRICS_PORT` control the admin listener. It is the metrics port that the
runtime health probe connects to on loopback. The default and harness modes
are tested separately.

AMD64 must be `linux/amd64` on `x86_64` with `x86_64` RPMs (the reviewed
unqualified-by-variant descriptor, not the separate `amd64/v2` descriptor);
ARM64 must be `linux/arm64` on `aarch64` with `aarch64` RPMs. `noarch` packages
and the RPM key pseudo-package are preserved. No emulation may satisfy either
gate. The package transaction must use the pinned AlmaLinux 10 key (fingerprint
`EE6DB7B98F5BF5EDD9DA0DE5DEE5C11CC2A1E572`), signed BaseOS metadata, RPM
signature/digest enforcement, rpmdb verification, and exact before/after
inventories. Do not use an unsigned mirror, silently substitute a new release,
or accept an update on the strength of a scanner's package list alone.

## Local execution and evidence boundaries

- Check out the candidate detached in a disposable directory with `umask 022`.
  Git records the executable bit, not group-write bits: the existing `0644`
  runtime config gate is retained. A checkout made with `umask 002` produced
  `0664` files in the earlier local image and is not interchangeable. Rebuild
  the builder from the corrected checkout as well as the runtime: the latter
  copies the configuration from the builder, not directly from the checkout.
- `python3 scripts/provenance.py local-controller DETACHED_SOURCE NEW_CONTROLLER`
  writes the checked local controller. The native runner expects it at
  `controller/controller.json` and the detached checkout at `source` under a
  disposable companion checkout. It also requires `RUNNER_TEMP`, a rootless
  store under it explicitly named by `SLEET_LOCAL_ISOLATED_STORE`, `QUAL_ARCH`
  (`amd64`/`arm64`), `RUNNER_OS=Linux`, and `RUNNER_ARCH=X64`/`ARM64`.
  Start with no `evidence/` directory so records cannot be reused across builds.
  Preload the pinned registry and native base references (`base-refs` in
  `native_evidence.py`); the update stage also needs its source-pinned index
  reference selecting the same verified child. The native runner uses only a
  disposable loopback registry for transport/SBOM/scanner checks; do not run
  shared publication or private-package preflight for local qualification.
- In a dedicated rootless environment, run `bash scripts/local_lifecycle.sh
  ARCH DETACHED_SOURCE NATIVE_EVIDENCE_DIR RUNTIME_CONFIG_ID NEW_EVIDENCE_DIR`.
  Use the intact native build `evidence/` directory, including
  `runtime.lifecycle-input.json`. Cache the runtime config ID from the verified
  native child manifest and the pinned harness child. Before testing, the runner
  checks the native context against the exact local controller and platform,
  rechecks the runtime manifest, config, layer verification and SBOM bindings,
  and matches the cached image to the verified config and layer IDs. It writes
  `runtime.association.json` and checks both launched brokers' image IDs. Keep
  the association with the native evidence; older evidence without the native
  input record cannot satisfy this gate. It records lifecycle evidence only,
  not a full qualification result or an exception to failed native gates.
  This stage adds neither image pulls nor external registry access. It requires
  a named bridge with DNS (no published ports), real broker preflight, smoke and
  exhaustive reports, startup/health and SIGTERM for both default and harness
  startup, `podman stop` exit 0, application exit 0, and explicit container
  and bridge removal. A fallback cleanup never converts a failed gate to pass.
- The original AMD64 failure occurs in Podman rootless bridge teardown with
  the local `pasta` backend. On a quiet isolated runner, a per-process
  `CONTAINERS_CONF_OVERRIDE` containing `[network]` and
  `default_rootless_network_cmd="slirp4netns"` keeps the same bridge/DNS and
  permits all stop/cleanup assertions. Check the effective backend with
  `podman info` before running. Do not change user/system config or reuse a
  live shared bridge namespace. No production Sleet change is needed.
- Keep strict Rustdoc, direct Cargo audit/deny, Semgrep, config policy, Gitleaks,
  image scan, artifact and SBOM gates mandatory. The historical security
  exceptions do not carry forward to this candidate. Archive raw exits and
  sanitized results. A strict Rustdoc failure also present on the baseline is
  still a failed gate, not a reason to change `RUSTDOCFLAGS`.

## Frozen replay and future hosted qualification

The schema-less historical controllers stay historical-only; a current
controller must name its profile and match all required identities. No
historical evidence or expected output is migrated. Use the archived campaign
run `50233213877`, attempt `1`, companion `f57ceb53…` and the trusted local Git
object. The replay helper extracts scripts from that commit by object ID, not
the working tree; replay with a read-only evidence bind and a separate network
namespace, comparing both raw verifier outputs. See the existing archival
guide for full commands and retention details.

### Native ARM64 runner requirements

GitHub-hosted native ARM64 Linux runners are preferred for a future, separately
authorized non-publishing qualification job. Verify native `aarch64` execution
end-to-end; neither emulation nor static package evidence satisfies the gate.

- Use working rootless Podman/Buildah, subordinate UID/GID ranges and helpers,
  a compatible OCI runtime, user cgroup delegation, and overlay storage
  (`fuse-overlayfs` if required).
- Allow adequate CPU, memory, and disk-backed scratch and container storage.
  Budget about 4 vCPUs, 16 GiB RAM, and at least 40 GiB free as a starting point;
  allow more space when retaining baseline and candidate images and SBOMs.
  These are planning estimates, not measured native run requirements.
- Verify rootless bridge DNS and teardown with Netavark/Aardvark DNS and a
  working networking backend. Allow outbound HTTPS to the public image and
  schema sources, signed AlmaLinux BaseOS repositories, Rust/Cargo dependency
  hosts, tool releases, and advisory/scan databases. Use loopback-only image
  transport; no public inbound ports or publication credentials are needed.
- Provide Git, Make, Bash, Python 3.11+, curl, GnuPG and RPM tools, the pinned
  scanners and CycloneDX validator, and an accurate clock.

Native ARM64 remains `NOT_EXECUTED`; this profile is still local-only. Runner
choice does not authorize hosted execution or publication.

Future hosted qualification is a separate change and authorization:

1. Obtain manual technical review of the companion diff and the exact Sleet
   candidate; resolve the strict Rustdoc blocker via a separately reviewed
   change. A different candidate requires a new reviewed identity/profile.
2. Finish both native local campaigns (or authorize an explicitly
   non-publishing native hosted job), including the signed RPM controls and
   strict security policy. Check bridge/DNS, per-arch manifests, SBOMs and
   cleanup on each runner. Keep the original failed attempt.
3. Only with separate authorization to stage the exact source on the required
   remotes, push the companion review branch, and publish qualification-only
   images, propose a new explicit hosted source/recipe allowlist and dispatch
   routing. Keep the independent package-access preflight, private package
   restrictions, separate native Linux runners, digest-only pulls, and final
   fail-closed verdict. Do not treat availability on fork main or GHCR as
   authorization. No production labels, tags, or OMS adoption follow from
   a qualification verdict.
4. Pin the reviewed companion and source SHAs and preflight attempt before
   dispatch; archive attempt-specific original ZIPs, logs and registry identity
   records before expiration. Replay offline and stop for manual disposition.