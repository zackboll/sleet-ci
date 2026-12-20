# Sleet CI qualification

This public companion qualifies immutable Git commits from [the Sleet GitHub mirror](https://github.com/zackboll/sleet). The [GitLab fork](https://gitlab.com/zackboll/sleet) remains authoritative (project `88732916`, push mirror `4195212`, keep divergent refs enabled). Changes to this repository neither change Sleet refs nor approve, adopt, or merge Sleet revisions. Open-Arsenal has not accepted this evidence as a replacement for its GitLab checks.

See [versioned qualification profiles](docs/versioned-profiles.md) for the
frozen campaign, the local Sleet v2026.11.01 requirements, and authorization boundaries.
The separate [non-publishing native campaign](docs/native-hosted-qualification.md)
is scoped to the MR !2 stacked runtime candidate. It does not use the GHCR
workflow or its package preflight. Native hosted qualification is still pending.

## Integrated baseline

[Companion PR #1](https://github.com/zackboll/sleet-ci/pull/1) is merged into `main`. [Sleet MR !3](https://gitlab.com/zackboll/sleet/-/merge_requests/3) is merged into the authoritative GitLab fork's `bugfixes` and the merge commit is present on the GitHub mirror. The [frozen campaign](https://github.com/zackboll/sleet-ci/actions/runs/50233213877/attempts/1) ran before those merges:

| Repository | Frozen qualified input | Resulting merge commit | Identical tree within that repository |
| --- | --- | --- | --- |
| Companion | `f57ceb5313d4a7411953258b09c452a1f9608c87` | `a45bfae9398cf30e0aab80f99c7eb68f9dc76df7` | `3e622759a053b7561a69195826dd145ca59f5819` |
| Sleet | `bb69f424c466a1f4fb2280e1bd8d6970d7ff2436` | `2887c154a1a73af60f41618b07fa822207447463` | `937cfb3615fa6b8ecc25903c2cf32ccf43f3d684` |

Each merge retains the frozen commit as its second parent. Identical trees do not make the commits interchangeable. The frozen verdict binds the original commits, and publication policy still allows only the exact reviewed Sleet source, not the Sleet merge SHA. The [native GitLab post-merge pipeline](https://gitlab.com/zackboll/sleet/-/pipelines/3219248675) reported `ci_quota_exceeded` before any of its ten jobs started; that is neither an executed engineering test failure nor a native pass. Neither fork integration establishes upstream acceptance or changes an OMS broker pin or engineering hold.

## Archive and recover

Use `python3 scripts/archive_campaign.py collect --help` to archive an explicit full run and attempt before expiry, including its associated standalone preflight. The collector uses the existing authenticated GitHub CLI for read-only requests and publishes only after checking campaign identities and raw ZIP digests. See the [evidence archival and recovery guide](docs/evidence-archival.md) for collection, interrupted acquisition recovery, and retaining the frozen Git objects.

Use `python3 scripts/archive_campaign.py validate --help` to check archive integrity, and `python3 scripts/verify_archive.py --help` to replay a successful full attempt offline. Replay runs the exact historical verifier and compares its verdict and log byte-for-byte with the originals. Successful archival is not offline replay, a new hosted qualification, or independent acceptance.

For a **separately authorized** future hosted campaign, use a GitHub branch or tag that resolves to the exact reviewed companion commit, check the resolved SHA before dispatch and confirm `head_sha` afterward. Do not rely on a moving branch, the old PR head ref, or a same-tree merge SHA as a substitute for the reviewed identity. Reuse neither the frozen standalone preflight ID on a different companion commit nor a subset of an earlier attempt. Follow the [R4 private-package preflight contract](docs/qualification-r4.md) without repeating the completed package creation setup. Enter the exact reviewed, mirrored Sleet commit in `source_sha`. See the [R3 source and runtime contract](docs/qualification-r3.md) for the two-host identity checks, pinned UCI and harness, and detached source checkout rules.

## Jobs and requirement crosswalk

See [crosswalk](docs/crosswalk.md) and [003R2 transport and access](docs/qualification-r2.md). Standalone `verify-packages` runs the synthetic write and a separate read-only verification. Full mode instead uses an independent `package_preflight` job to validate the dispatch, the same-revision standalone run, and the pre-provisioned private destinations with a read-only Actions token. `resolve` runs only after that gate succeeds and establishes source, schema and harness pins. The `native` jobs build, validate, scan and inventory both images on each architecture. A separate job publishes exact native child bytes and manifest lists to dedicated private GHCR packages. Fresh `pull` jobs verify normal native selection and run real health checks and exhaustive LA-CAL on the pulled runtime. `security` runs source/IaC/secret checks. For a non-cancelled full run, `verdict` runs after the mandatory jobs settle, even if they failed or were skipped. It requires successful jobs and complete same-attempt evidence, including `package-preflight-ATTEMPT` bound to the dispatched standalone run ID. A rejection preserves `rejection.json` and `verification.log` rather than an accepted verdict. Cancelled campaigns do not qualify.

Local CI development: `make check` runs unit tests, Bash syntax validation and checksum-pinned actionlint. It needs Python 3.11+, Git, GNU Make, Bash, and HTTPS access to tool release assets. A workstation Rust toolchain is not required. No local campaign is run by `make check`.

## Tool and action pins

- `actions/checkout` v4.3.1, `upload-artifact` v4.6.2, and `download-artifact` v4.3.0 are pinned to verified full commit IDs in workflow YAML.
- The original Containerfile and `rust-toolchain.toml` supply Rust 1.95.0 (rustfmt, Clippy), Rustup 1.29.1 with source-specified checksums, cargo-audit 0.22.1, cargo-deny 0.19.4, cargo-about 0.9.0 with `cli`, and the upstream AlmaLinux base tags. Online distro packages are not independently pinned here; image identities record the actual outputs.
- The companion pins checksummed binaries for Trivy 0.69.3, Syft 1.42.2, CycloneDX CLI 0.29.1, Gitleaks 8.30.0 and actionlint 1.7.9 in `scripts/tools.py`; Semgrep 1.189.0 and Distribution Registry 3.0.0 are digest-pinned. Semgrep rules are fetched at the exact rules commit named by `scripts/security.sh`; the Compose rule is companion-owned. Git, Podman/Buildah, Docker, Python and Make are from runner inventory and measured at execution.
- The harness tag is verified against a pinned index, with a pinned platform manifest for each job. UCI `002.5.0` is fetched at the original source pin; both used XSDs are hashed independently and checked in builder, runtime and harness. A source revision that changes the reviewed Rust/schema/harness contract fails closed until the companion's expectations and crosswalk are reviewed.

## Evidence, visibility, and cost

Use `package-preflight-ATTEMPT`, `controller-ATTEMPT`, `native-{amd64,arm64}-ATTEMPT`, `security-ATTEMPT`, `shared-ATTEMPT`, `pulled-{amd64,arm64}-ATTEMPT` and `verdict-ATTEMPT` together. Controller records the two Git identities, CI SHA, run and attempt, schema and harness. Native artifacts contain measured tools, per-command real exits (`results/`), logs, license HTML, image metadata, RPM and scan evidence. Fresh-pull artifacts contain preflight, broker logs, JUnit, and validation reports. `validate` or `gate` alone does not pass: direct `audit` and `deny` must both be zero, with advisory DB commits in `logs/advisory_db.log`. Runtime Trivy DB metadata is retained separately. Only a successful hosted workflow with `verdict.json` for the exact campaign has passed the companion checks. A failed source check, external failure and tool/runner failure are distinct even when Actions shows `failure` for all three.

Evidence includes raw Docker schema 2 child manifests/configs and raw GHCR list bytes, all with SHA-256 bindings. The dedicated GHCR lists are pulled by digest on fresh native hosts. Layer diff IDs and the exact config ID link built and selected filesystems; Docker schema 2 retains runtime health metadata. Large content is transferred separately via bounded Actions cache entries from reviewed public inputs only. There is no production publication; do not put proprietary inputs or credentials in this workflow. See the [003R2 storage policy](docs/qualification-r2.md).

[GitHub's hosted-runner reference](https://docs.github.com/en/actions/reference/runners/github-hosted-runners) lists public standard `ubuntu-24.04` (x64) and `ubuntu-24.04-arm` (ARM64), 4 vCPU, 16 GB RAM and 14 GB SSD; standard runners in public repositories are [free](https://docs.github.com/en/billing/concepts/product-billing/github-actions). There is no self-hosted runner, QEMU setup, package-write token, or billing change. Storage is still finite; retain evidence for 14 days and download it for longer term use. Disk data is logged by stage, build layer caching is disabled, debug/test output is space-optimized, the disposable target directory is removed before runtime assembly, and registry storage is removed between images. If 14 GB proves insufficient, separate build/validation with reviewed transient image transport; do not indiscriminately delete runner software.

An OMS qualification record can cite the source commit, tree and lock digest, CI commit, run URL and attempt, both local runtime and OCI IDs, and the digest of the downloaded `verdict.json`. A running or failed campaign is not acceptance evidence and does not change any OMS broker pin or hold.

## Mirror credentials

The GitLab push mirror is the only consumer of its GitHub credential. Before expiration, the authorized owner should provision a GitHub token restricted to the Sleet mirror and the permissions required for updating the mirrored refs (including workflow writes only if actually required). Update the credential on the existing mirror (`4195212` at R3) through GitLab's repository mirroring UI, preserve **Keep divergent refs**, verify the push direction and successful update, then revoke the retired token. Do not copy it into Actions, logs, git remotes, or this repository; do not create a second mirror. Verify branches, tags and annotated-tag peeled targets with independent `git ls-remote` against the two public endpoints.