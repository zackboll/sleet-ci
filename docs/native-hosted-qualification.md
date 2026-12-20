# SLEET-FORK-007: non-publishing native qualification

**Delivery: `READY_FOR_INDEPENDENT_REVIEW`. Hosted campaign: `HOSTED_CI_PENDING`.**
Neither architecture has run in this workflow. Local source checks are not a
native qualification result. The present candidate has unresolved scanner
findings (below); the profile deliberately fails closed. Do not stage or
dispatch as part of reviewing this PR.

## Reviewed inputs

| Object | Commit or SHA-256 | Tree |
| --- | --- | --- |
| Companion main after PR #5 | `104d70ccc61d626f1c8c5e4f4136db19198381e8` | |
| Canonical Sleet main | `e4ccd9decb056d93c27fbaa8f466b9bffb199d3f` | `83ad802af4365cff3c0231658877e74c011969fc` |
| Standalone maintenance candidate (unchanged) | `276d768a9ca0cbe6e897f8ba038f73e80c1c9281` | `ccc3b335e4dc63986c10c7167986accef511c217` |
| Reviewed MR !2 head and sole stacked parent | `1922565ad89794fa7e92e3593a73ee8b5350b31e` | `24a22c24725c2d902c02520974f8ae213d990f57` |
| Local stacked source | `033732d98017e93bd29fbb0bb57883ae1f589147` | `8c20166de7f57cc349f303b42236a1993fd19554` |
| `Cargo.lock` (source and parent) | `08a0646067e01f5f96ba2cb20fe3cf89887e66586f44f8fc27f6c43e6ada4472` | |
| `Containerfile` | `38f782f422ef11c4988f7fd155c7f4690936fd5b6ec79e6e2928bd9743437b18` | |
| `scripts/update-runtime-rpms.sh` | `de8b124373bb0e505b3d762d0c609619ef3e24d5b1d36a7519c9c38489c739e0` | |

The stack is one cherry-pick of the standalone candidate: `Containerfile`,
`docs/building-images.md`, and `scripts/update-runtime-rpms.sh` only. Its stable
patch ID matches the standalone patch; the three resulting files are identical
to the standalone candidate. MR !2's generated Rustdoc and regression fixes
remain intact. No temporal, whitespace, WebSocket or lockfile change was added.

Profile `sleet-2026.11.01-runtime-stacked-r1` binds the exact identities above.
It reuses the reviewed native AlmaLinux builder, Micro and update-stage digests;
Rust `1.98.1`, Cargo audit `0.23.0`, deny `0.20.2`, about `0.9.3`; UCI `002.5.0`
(commit, tree and both XSD digests); and the LA-CAL `v2026.11.01` index and
native children. The measured runtime must have the same signed three-package
glibc transaction, RPM inventory, filesystem and exec healthcheck defined by
the local profile. The frozen and standalone profiles and their authorization
boundaries are unchanged. Neither the stacked nor the standalone profile is
eligible for the existing GHCR upload or pull path.

## Workflow and acceptance matrix

[GitHub's hosted-runner reference](https://docs.github.com/en/actions/reference/runners/github-hosted-runners)
lists standard public Linux `ubuntu-24.04` (x64) and `ubuntu-24.04-arm`
(ARM64). The [x64](https://github.com/actions/runner-images/blob/main/images/ubuntu/Ubuntu2404-Readme.md)
and [ARM64](https://github.com/actions/runner-images/blob/main/images/ubuntu/Ubuntu2404-Arm64-Readme.md)
image inventories list rootless-capable Podman/Buildah; the job checks its
actual prerequisites rather than assuming installed versions or configuration.
It confirms runner metadata, host kernel/CPU, Podman architecture and roots,
subordinate IDs, native container execution and output image architecture. No
emulator, platform override, self-hosted runner, or production host is used.
Disk headroom and bridge/DNS behavior still need verification on the first
authorized attempt; the standard runner spec lists 14 GB of SSD space.

| Mandatory on each runner | AMD64 | ARM64 |
| --- | --- | --- |
| Runner / Linux architecture / RPM architecture | `ubuntu-24.04` / `x86_64` | `ubuntu-24.04-arm` / `aarch64` |
| Exact source, authoritative history, independent mirror, pinned UCI and harness | Required | Required |
| Locked fetch/metadata, format, strict Clippy/Rustdoc, build, workspace/default/all-features tests, licenses, audit and deny | Required | Required |
| Semgrep SAST and Compose policy, Trivy IaC/runtime and Gitleaks, with scan coverage | Required | Required |
| Native image/config/layer and SBOM integrity; signed RPM inventory | Required | Required |
| PR #5 lifecycle binding, negative and healthy probes, real startup and orderly shutdown in both modes | Required | Required |
| LA-CAL preflight, 72 CERT cases per tier and all 8,795 exhaustive variants (260 accept, 8,535 reject) | Required | Required |

Only `workflow_dispatch` on `zackboll/sleet-ci` main can run the new workflow.
Both the running companion SHA and allowlisted source SHA must be explicit.
The workflow has `contents: read` only, does not retain checkout credentials,
uses no registry credentials, and has no image cache/upload or publish job.
Builder/runtime images only go through `127.0.0.1:5500`, using disposable
rootless storage and loopback-only listening. Both builds and the lifecycle
checks run on the same native job. Public inputs (Git, base/tool images, Rust
dependencies, tools and scanner databases) are fetched read-only. Normal PR
and branch-push events trigger neither qualification workflow.

## Evidence and offline review

For failed or successful attempts, use the [authenticated native archive
procedure](evidence-archival.md#nonpublishing-native-attempts) to preserve the
sanitized artifacts for independent review. Offline evidence observation is
not qualification replay.

Retain the **original** AMD64, ARM64 and verdict Actions artifact ZIPs and the
GitHub-recorded SHA-256 digests before the 14-day retention expires. Archive
the source/companion identities and Actions attempt metadata separately. Use
the exact artifact name plus `.zip`: `sleet-2026.11.01-runtime-stacked-r1-ROLE-RUN-ATTEMPT-COMPANION_SHA`,
where `ROLE` is `amd64`, `arm64` or `verdict`. Each architecture envelope binds
the profile, source, companion commit/tree, run and attempt to checksummed
gate records. The verifier rejects wrong/missing architecture, controller or
attempt, missing or failed gates, extra evidence paths, invalid image/SBOM
bindings, and wrong broker image identities. For each architecture, R1 requires
distinct builder and runtime manifest and config digests. It checks the builder's
`/build` workdir and toolchain environment and the runtime's Micro startup,
schema labels and exec healthcheck against both raw image configs and native
inspection records. Those records must agree with the manifest, verified
content inventory and role-specific SBOM. The release binary hashes must still
match. Redacted findings keep only
policy-relevant fields. The archive includes image descriptors and native
blob-verification records, not image layers, raw secret matches, registry
auth, runtime network inspection or general machine logs. Offline replay
rechecks the evidence bindings; it does not rehash unavailable image layer
bytes, rerun the tests or authenticate GitHub artifacts by itself.

From an exact, clean, trusted companion checkout, compare the saved raw ZIP
digests to the independently retained values, then run offline:

```bash
python3 scripts/hosted.py offline "$ZIP_DIRECTORY" "$COMPANION_SHA" "$RUN_ID" "$ATTEMPT"
```

Replayed verdict bytes must match the successful terminal verdict ZIP. Keep
failed or partial artifacts as diagnostics; they cannot produce a passing
replay. Rerun both architectures together, never fill a missing role from
another attempt. The historical `verify_archive.py` CLI and frozen archives
remain separate and unchanged.

### Mandatory Git history coverage (stacked profile only)

The former Gitleaks `HEAD` patch stream walked the full ancestry but omitted
merge patches, including a validator edit introduced by a merge. Each native
job now scans the explicit source commit with separate diffs against every
merge parent, root changes included and rename detection disabled. The
scanner release, rules, thresholds and finding policy are unchanged.

`scripts/source_history.py` independently enumerates commit IDs, trees and
parent edges with Git and computes each expected patch via `git diff-tree`.
It compares this inventory to `policy/stacked-source-history.json`, the
reviewed offline expectation for the exact stacked commit and tree. A Git
adapter measures the patch bytes actually written to Gitleaks; the evidence
records commit/parent keys, canonical patch digests, file and addition
counts, scanner completion and raw exit, and a digest of the sanitized
report. Empty edges are recorded in the expectation and need no scanner
patch. The job and terminal/offline verifiers reject missing, duplicate,
wrong-attempt, incomplete or inconsistent coverage. The scanner's reported
added-byte total corroborates completion; its commit count is diagnostic,
not evidence that every patch was scanned. Partial scans and scanner errors
fail even when the reported exit matches the ordinary finding exit.

No patch text, secret snippets or raw scanner diagnostics enter the evidence
bundle. A complete result means all reachable **Git text additions** were
accounted for under pinned Gitleaks semantics. This is not a raw object or
commit metadata scan, or an assertion that the detector inspects binary
payloads or archive members. The three binary patch records for this source
identify repeated references to the same non-archive `docs/sleet-icon.png`
blob; its bytes are not inspected by Gitleaks. Archive traversal remains
at its pinned default (disabled). No other non-text payload was identified
in the preserved candidate inventory. Any policy requirement to inspect the
PNG payload needs separate evidence. The companion pin is Git-patch-format
sensitive: different patch output fails closed and must be investigated, not
learned from the scanner's observation. Offline verification checks the two
sanitized receipts against that pin, not the unavailable raw patches, and
does not attest to the authenticity of a GitHub artifact by itself.

Coverage is separate from security acceptance. The two Gitleaks findings
and the Semgrep CLI finding remain unresolved under the stacked policy;
complete coverage cannot approve them. The legacy qualification route and
its archives do not consume the new evidence.

The [FORK-013 formal disposition record](security-dispositions/fork-013.md)
documents the owner's exact-source decision and accepted supplemental scope.
It does not change this gate. The [governance proposal](security-disposition-process.md)
describes what would require separate independent review and policy approval.

## Local validation and outstanding review

- Rust `1.98.1` formatting, locked fetch/frozen metadata, strict Clippy
  (including all features), strict Rustdoc including private items, locked
  build, `make gate`, and workspace tests passed. With the pinned UCI XSDs,
  both default and all-features runs passed 320 tests; generator self-test
  passed 17. An initial test run without the schema failed the launch test;
  no feature or test was disabled for the corrected runs. Strict Rustdoc
  used `RUSTDOCFLAGS='-D warnings'` without suppression.
- Pinned direct Cargo audit and deny passed under existing source policy;
  both reported the yanked Serde family. Cargo deny `0.20.2` requires the
  global `--config` option before `check`; the new route uses that syntax.
- Pinned Gitleaks returned `1` on the full candidate history. It flagged
  `scripts/update-runtime-rpms.sh:19` (the public signing-key checksum) and
  `sleet/src/server.rs:1258` in `e38f61d8…` (historical test fixture). Pinned
  Semgrep SAST returned `1` for `rules.args` at `sleet/src/main.rs:440`; its
  Compose check returned `0`. None of those findings is allowlisted for this
  profile. They require a separate independent disposition and prevent
  acceptance as configured. A new source or policy disposition requires
  independent review, not a rerun that ignores the gate.
- R1 companion regression coverage uses distinct builder and runtime evidence
  on AMD64 and ARM64. It exercises duplicate identities, swapped roles, missing
  or conflicting configurations, inconsistent associations, mismatched binary
  hashes, and historical and local profile boundaries. These are fixture tests,
  not hosted jobs. Hosted qualification remains `NOT_EXECUTED`.
- Frozen run `50233213877`, attempt `1`: original nine ZIPs verified and
  `verdict.json` and `verification.log` replayed byte-identically in a
  network-disabled sandbox with the archive read-only. SHA-256 values:
  `9dad52c28bf107367ddb467a6323bd6f669807a99e28ac5574847476a999fab8` and
  `7db9c012961faaae713fdcc4cf23e65a58c182df914a567e5fbbc510d49aedf5`.

Future execution requires **separate authorization** to stage the exact
stacked commit on the authoritative GitLab fork and its GitHub mirror, with
its full reachable history on GitLab. Confirm both public endpoints serve
that exact commit and the pinned schema and harness remain readable. GitHub
dispatch also requires the workflow on the repository's default branch;
manually review the exact integrated companion commit before any separately
authorized dispatch. Do not modify MR !2, substitute a same-tree commit,
publish to an external registry, request automated review, or treat a
successful attempt as upstream approval or OMS adoption.