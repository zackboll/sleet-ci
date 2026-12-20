# SLEET-FORK-013 — Formal stacked source-security disposition

**Owner decision: accepted for the three exact findings and the FORK-011
inspection scope below. Executable source-security gate: blocked under
current policy. Native AMD64 and ARM64 qualification: `NOT_EXECUTED`.** This
record awaits independent manual technical review. It is not a clean scan, an
approval of the companion PR, or authorization to stage source, dispatch
workflows, accept upstream, or publish images.

## Reviewed identities

| Input | Commit | Tree |
| --- | --- | --- |
| `zackboll/sleet-ci` main, merged [PR #7](https://github.com/zackboll/sleet-ci/pull/7) | `7a3143fade605e4ed3b62fa3759719b7088edd09` | `2686d6bd947a0d94c0af4868a45e3367f41750fe` |
| Sleet candidate, profile `sleet-2026.11.01-runtime-stacked-r1` | `033732d98017e93bd29fbb0bb57883ae1f589147` | `8c20166de7f57cc349f303b42236a1993fd19554` |

GitHub main and the companion commit API agreed with a clean local clone.
The clean, non-shallow local source checkout matched the exact source commit
and tree. Its sole parent, the preserved canonical MR !2 head, was
`1922565ad89794fa7e92e3593a73ee8b5350b31e`. This check does not assert
that the stacked source has been staged or is served by either remote.

## Raw results (retained, unchanged)

| Observation | Exit | Evidence |
| --- | --- | --- |
| Gitleaks `8.30.0` merge-inclusive history scan, FORK-009-R1 | `1` | Two retained `generic-api-key` findings: [sanitized metadata](fork-013-evidence/gitleaks-finding-metadata.json). The earlier `HEAD`-only patch stream omitted merge patches; its exit is not used as proof of coverage. |
| Merge-inclusive coverage check, FORK-009-R1; independently recomputed/rechecked in FORK-010 | `0` | 15 commits, 20 root or parent-edge comparisons, 17 nonempty patches, 3,136,681 added text bytes, three binary patch records. Canonical inventory SHA-256 `3dcf22c9f014fd74595762b7463b6caa01df96279d58440ec4d07c496858523d`; [recheck receipt](fork-013-evidence/history-coverage-recheck.log). This is coverage, not finding acceptance. |
| Semgrep `1.189.0` Rust SAST with `--error`, FORK-008 | `1` | One `rules.args` finding, INFO, 10 rules, 20 tracked Rust targets, zero reported errors: [metadata and exits](fork-013-evidence/semgrep-finding-metadata.json). |
| Semgrep `1.189.0` Compose, FORK-008 | `0` | Five targets, zero findings or reported errors: [metadata and exits](fork-013-evidence/semgrep-finding-metadata.json). |
| Unchanged source-security adjudicator, FORK-008 and FORK-009-R1 | `1` in FORK-008; rejected in FORK-009-R1 | Combined assessment rejected at SAST; a diagnostic isolation of the Gitleaks evidence also rejected the two findings. See the [FORK-009-R1 receipt](fork-013-evidence/finding-status.log). |

These are prior exact-source observations, not new scanner runs or
same-attempt hosted evidence. The pinned Semgrep image and rules are defined
by the [reviewed security job](https://github.com/zackboll/sleet-ci/blob/7a3143fade605e4ed3b62fa3759719b7088edd09/scripts/security.sh).

## Technical conclusions and owner decisions

FORK-008 established the technical rationale below. FORK-009 recorded the
requester's report that independent manual ChatGPT review agreed with all
three benign classifications, and FORK-010 carried forward that attribution.
No primary transcript, review identifier or named reviewer was supplied.
That attribution is not a new or independently authenticated sign-off.

**Decision authority:** Zack Boll, repository owner, as explicitly directed
in the SLEET-FORK-013 owner decision. The decision accepts the three findings
individually as benign for these exact identities and accepts the FORK-011
scope below. It does not approve any executable policy change. The supporting
receipts and this record are submitted for independent manual review.

| Finding and observed location | Technical classification and supporting evidence | Owner disposition |
| --- | --- | --- |
| **SF009-GL-01** — Gitleaks `generic-api-key`, `033732d98017e93bd29fbb0bb57883ae1f589147:scripts/update-runtime-rpms.sh:19`, cols 2–76 | Public AlmaLinux 10 RPM signing-key integrity checksum, not a credential or private key. FORK-008 matched the [vendor public key](https://repo.almalinux.org/almalinux/RPM-GPG-KEY-AlmaLinux-10) by exact SHA-256 and documented primary fingerprint ([receipt](fork-013-evidence/public-key-verification-prior.log)). The script checks the key before DNF and keeps TLS, repository metadata and package-signature checks enabled. This is not RPM transaction evidence. | **Accepted as benign.** Retain the observation, integrity pin and signature checks. |
| **SF009-GL-02** — Gitleaks `generic-api-key`, reachable root `e38f61d8ce0d75c8508434a52f2ed77c69cf6a3b:sleet/src/server.rs:1258`, cols 2–46; same fixture at the stacked tip | Public [RFC 6455 §1.3](https://www.rfc-editor.org/rfc/rfc6455.html#section-1.3) opening handshake vector, not authentication material. Exact equality and strict 16-byte decode were verified ([receipt](fork-013-evidence/rfc-fixture-verification-prior.log)); the test-only loopback handshake with omitted subprotocol expects HTTP 400 and passed ([one test](fork-013-evidence/focused-qualification.log), exit `0`, excluding the earlier zero-test invocation). | **Accepted as benign.** Retain the observation, fixture and history; do not reuse a historical exception. |
| **SF009-SG-01** — Semgrep `rules.args`, `033732d98017e93bd29fbb0bb57883ae1f589147:sleet/src/main.rs:440`, cols 43–59 | Benign argument parsing for the [pinned rule's](https://github.com/semgrep/semgrep-rules/blob/bcee624f7732fd29d7fea9a3256a4aa9d3a9bbe3/rust/lang/security/args.yml) concern about trusting `argv[0]`: the parser discards it as unused `_program`. Other arguments select informational actions, a typed loopback probe or a configuration path, not a shell command. [Nine parser and two CLI health tests](fork-013-evidence/focused-qualification.log) passed, exits `0`. This is not a blanket CLI or configuration review. | **Accepted as benign.** Retain the observation and do not alter the call to suppress detection. |

## Accepted supplemental inspection scope

FORK-011 independently inventoried the tracked entries of all 15 reachable
commits, including merge ancestors, and reconciled the object walk: 83 unique
trees, 168 unique blobs and 1,396 blob-path occurrences. There were no symlinks
or submodules. All three binary patch records resolve to the same
74,962-byte `docs/sleet-icon.png` blob
`1e0adcd950e8f01f744cc67101b75e4ddbf81cdb`. The
[inventory](fork-013-evidence/NON-TEXT-INVENTORY.json) and
[inspection receipt](fork-013-evidence/SUPPLEMENTAL-INSPECTION.json) record
the tested scope: PNG framing and CRCs, bounded full decode with independent
decoder agreement, metadata/ancillary channels, trailing bytes, and the stated
archive-indicator probes. No reachable archive candidate was identified by
the applied MIME, signature, ZIP footer and historical-suffix probes. Archive
member inspection was not applicable; Gitleaks archive depth remains `0`.

The owner accepts that supplemental scope and its limits for these exact
inputs. It does not claim OCR, steganography or arbitrary hidden-payload
detection, inspection of Git metadata or unreachable/untracked files, or
analysis of external inputs or future staged/built artifacts. A new archive
candidate or broader inspection requirement needs new evidence, not a waiver.

## Evidence preservation

The following local archive manifests verified in place. The linked review
receipts are byte-identical copies of selected, sanitized manifest entries;
the source packets and raw evidence stay with their custodian.

| Packet | Verified entries | Manifest SHA-256 |
| --- | ---: | --- |
| FORK-008 | 19 | `7c765e64a54157b95ae2139e8b652865da4bcaefb8ff7bd62c977e50c8c0bc54` |
| FORK-009 | 44 | `1e2f1aa91f9d7a4e6f7160ec656f2950624aea6428c3cc8105ee11729606f763` |
| FORK-009-R1 | 29 | `93097d5f3641d302dae55194ab5be57174624286e990c9254495c95eb07dc301` |
| FORK-010 | 29 | `18eaadaff57a3e8cb309e9ebb79a44e8f549c812dc391b5c894842a0dac68330` |
| FORK-011 | 12 | `d1bf92990dd5dd317ab91c12927445481f23d546369b09a468c4f5212fe186bb` |
| FORK-012 | Not verified | No separate packet or immutable reference was supplied or located. No preservation or independent sign-off is inferred for it. |

The [receipt index](fork-013-evidence/README.md) identifies each copied entry
and its checksum. The frozen historical replay is a separate historical
check, not evidence that the stacked source passed or that either native job
ran.

## Qualification decision

The three findings have **owner-approved manual dispositions**. They remain
**unresolved in the executable stacked gate**. This record and the
[companion governance proposal](../security-disposition-process.md) add no
disposition intake, exclusions, or policy override. Independent review and
integration of this PR alone would not make the candidate eligible for native
qualification. First resolve the blocking gate through a separately approved
and verified policy decision and close any required evidence-provenance gaps.
Only then consider separate authorizations to stage the exact source and
dispatch native qualification against the independently reviewed, exact
integrated companion. Leave the PR open for manual technical review in
ChatGPT.