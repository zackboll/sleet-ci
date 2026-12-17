# Sleet CI qualification

This public companion qualifies immutable Git commits from [the Sleet GitHub mirror](https://github.com/zackboll/sleet). The [GitLab fork](https://gitlab.com/zackboll/sleet) remains authoritative (project `88732916`, push mirror `4191588`, keep divergent refs enabled). Changes to this repository neither change Sleet refs nor approve, adopt, or merge Sleet revisions. Open-Arsenal has not accepted this evidence as a replacement for its GitLab checks.

## Run and recover

Dispatch **Qualify Sleet** on `main` with `source_sha`, a full lowercase 40-character commit present on both hosts. The selected branch does not matter: enter its mirrored commit, not the branch name. The workflow independently fetches the commit object on each host, verifies its tree and lockfile, checks the pinned UCI and harness, and hands this identity to both native runners and the scanner. All source checkouts are detached and use `persist-credentials: false`.

```sh
gh workflow run qualify.yml --repo zackboll/sleet-ci --ref main \
  -f source_sha=53393423af7078000b07176a24bf4b838fbe8e48
gh run list --repo zackboll/sleet-ci --workflow qualify.yml --limit 5
gh run watch RUN_ID --repo zackboll/sleet-ci --exit-status
gh run download RUN_ID --repo zackboll/sleet-ci --dir "$HOME/sleet-github-003-evidence/RUN_ID"
```

Retry via a fresh manual dispatch, or **Re-run all jobs** for the same companion revision. Do not rerun only failed jobs: evidence is bound to the attempt. Download logs and artifacts before retrying or expiry. Re-dispatch the same verified SHA periodically (e.g. monthly) to reevaluate current RustSec and Trivy data, base image tags, and other external inputs. To replay a prior run faithfully, use its companion SHA, source SHA and recorded external identities; online feeds and distro packages may no longer be byte-identical.

## Jobs and requirement crosswalk

See [crosswalk](docs/crosswalk.md) for source requirements and [003R1](docs/qualification-r1.md) for the corrective run and review scope. `resolve` establishes source, schema and platform harness digests. Two `native` jobs run the original builder, perform strict validation and audit, build the original runtime from that local builder, validate metadata and real health checks, and run exhaustive LA-CAL on an isolated Podman network. `security` runs source/IaC/secret checks. `verdict` checks both platforms, the verified tool results, exhaustive evidence and SBOMs, and produces manifest lists with two verified child image descriptors each when those checks pass. Missing shared manifest verification still blocks qualification.

Local CI development: `make check` runs unit tests, Bash syntax validation and checksum-pinned actionlint. It needs Python 3.11+, Git, GNU Make, Bash, and HTTPS access to tool release assets. A workstation Rust toolchain is not required. No local campaign is run by `make check`.

## Tool and action pins

- `actions/checkout` v4.3.1, `upload-artifact` v4.6.2, and `download-artifact` v4.3.0 are pinned to verified full commit IDs in workflow YAML.
- The original Containerfile and `rust-toolchain.toml` supply Rust 1.95.0 (rustfmt, Clippy), Rustup 1.29.1 with source-specified checksums, cargo-audit 0.22.1, cargo-deny 0.19.4, cargo-about 0.9.0 with `cli`, and the upstream AlmaLinux base tags. Online distro packages are not independently pinned here; image identities record the actual outputs.
- The companion pins checksummed binaries for Trivy 0.69.3, Syft 1.42.2, CycloneDX CLI 0.29.1, Gitleaks 8.30.0 and actionlint 1.7.9 in `scripts/tools.py`; Semgrep 1.189.0 and Distribution Registry 3.0.0 are digest-pinned. Semgrep rules are fetched at the exact rules commit named by `scripts/security.sh`; the Compose rule is companion-owned. Git, Podman/Buildah, Docker, Python and Make are from runner inventory and measured at execution.
- The harness tag is verified against a pinned index, with a pinned platform manifest for each job. UCI `002.5.0` is fetched at the original source pin; both used XSDs are hashed independently and checked in builder, runtime and harness. A source revision that changes the reviewed Rust/schema/harness contract fails closed until the companion's expectations and crosswalk are reviewed.

## Evidence, visibility, and cost

Use `controller-ATTEMPT/controller.json`, `native-{amd64,arm64}-ATTEMPT`, `security-ATTEMPT` and `verdict-ATTEMPT` together. Controller records the two Git identities, CI SHA, run and attempt, schema and harness. Native artifacts contain measured tools, per-command real exits (`results/`), logs, license HTML, image metadata, scan evidence, preflight, broker logs, JUnit, and validation reports. `validate` or `gate` alone does not pass: direct `audit` and `deny` must both be zero, with advisory DB commits in `logs/advisory_db.log`. Runtime Trivy DB metadata is retained separately. Only a successful hosted workflow with `verdict.json` for the exact campaign has passed the companion checks. A failed source check, external failure and tool/runner failure are distinct even when Actions shows `failure` for all three.

Image artifacts include each child's raw Docker schema 2 manifest/config and its blob verification evidence, plus two metadata-only manifest lists with SHA-256 digests when aggregation succeeds. A loopback-only ephemeral registry receives one native image at a time. All referenced blobs are hashed and the native child is pulled by digest. Layer diff IDs link local and transported filesystems; Docker schema 2 retains health metadata and the pulled runtime is used for live certification. The manifest lists are not themselves pullable and do not demonstrate cross-platform selection from a shared store. No image layers, executables, schema copies or raw secret reports are uploaded. These are public artifacts, not an appropriate place for proprietary source, real operational data or secrets. License HTML is generated by the source licensing policy.

[GitHub's hosted-runner reference](https://docs.github.com/en/actions/reference/runners/github-hosted-runners) lists public standard `ubuntu-24.04` (x64) and `ubuntu-24.04-arm` (ARM64), 4 vCPU, 16 GB RAM and 14 GB SSD; standard runners in public repositories are [free](https://docs.github.com/en/billing/concepts/product-billing/github-actions). There is no self-hosted runner, QEMU setup, package-write token, or billing change. Storage is still finite; retain evidence for 14 days and download it for longer term use. Disk data is logged by stage, build layer caching is disabled, debug/test output is space-optimized, the disposable target directory is removed before runtime assembly, and registry storage is removed between images. If 14 GB proves insufficient, separate build/validation with reviewed transient image transport; do not indiscriminately delete runner software.

An OMS qualification record can cite the source commit, tree and lock digest, CI commit, run URL and attempt, both local runtime and OCI IDs, and the digest of the downloaded `verdict.json`. A running or failed campaign is not acceptance evidence and does not change any OMS broker pin or hold.

## Mirror credentials

The GitLab push mirror is the only consumer of its GitHub credential. Before expiration, the authorized owner should provision a GitHub token restricted to the Sleet mirror and the permissions required for updating the mirrored refs (including workflow writes only if actually required). Replace the existing `4191588` mirror credential through GitLab's repository mirroring UI, preserve **Keep divergent refs**, verify the expected direction and callbacks/ref results, then revoke the retired token. Do not copy it into Actions, logs, git remotes, or this repository; do not create a second mirror. Verify branches/tags with independent `git ls-remote --refs` against the two public endpoints.