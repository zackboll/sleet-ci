# SLEET-FORK-014 — Offline security adjudication proposal

**Pending independent manual technical review in ChatGPT and explicit
maintainer approval. Not effective qualification policy.** Neither publication
nor native qualification is authorized; AMD64 and ARM64 remain `NOT_EXECUTED`.

[`scripts/adjudicate.py`](../scripts/adjudicate.py) implements the record checks
from the [governance process](security-disposition-process.md) without changing
either workflow, the source-security gate, scanner pins/rules/thresholds, or
historical qualification. It is not invoked by qualification. The three
[FORK-013 observations](security-dispositions/fork-013.md) have not been
imported, approved for executable use, or re-scanned here. The prior owner
decision and attributed review are not executable authorization.

## Offline intake

Use a trusted, clean companion checkout containing the proposal and the exact
scanner companion Git object. Provide a clean detached checkout of the pinned
stacked source. For genuine native evidence, use the
[authenticated native archive procedure](evidence-archival.md#nonpublishing-native-attempts).
It checks both architectures and the hosted terminal record before producing
separate observations. It does not perform qualification or change a failed run.

The original single-directory interface is also available for an independently
authenticated, read-only copy of a single architecture's `security-evidence/`.
That interface does not authenticate the enclosing attempt or the other
architecture. Given local paths and the externally identified attempt:

```bash
python3 scripts/adjudicate.py "$SECURITY_EVIDENCE" "$SOURCE_CHECKOUT" \
  --companion "$SCANNER_COMPANION_COMMIT" --arch "$ARCH" \
  --run "$RUN_ID" --attempt "$ATTEMPT"
```

This produces `OBSERVED_ONLY` on coherent evidence. The observation names the
exact campaign, source, scanner companion, architecture and attempt. It keeps
scanner exits, legacy gate exits, finding metadata, file hashes, and coverage
distinct. Exit `1` and `BLOCKED` indicate missing or inconsistent inputs or
failed checks; exit `2` is command-line usage error. For record validation,
repeat the command with `--records "$REVIEW_DIRECTORY"`. Its only non-blocked
result is `RECORDS_VALIDATED`, and **all** output still states
`qualification: NOT_EVALUATED` and `effective_policy: false`. No command
writes into evidence, alters a scanner report, or issues a qualification verdict.

The checker independently derives the Rust and Compose target lists from the
source tree and recomputes the pinned reachable Git patch inventory (including
root and per-parent merge patches). It checks Gitleaks completion and raw
exit/report agreement, checks Semgrep targets, report and exit, and requires
the existing Compose, IaC, history and source checks. Only SAST and Gitleaks
finding records are in scope. Non-finding failures, duplicate or unmatched
findings, and coverage discrepancies cannot be adjudicated as benign. IaC and
Compose findings remain blocking. A finding exit of `1` remains `1` even if
the proposal validates the record chain, and the legacy gate exit is retained.

## Record format and authorization

The five input JSON files below are separate from scanner evidence and the
qualification archive. Exact field sets and unique JSON keys are required.
Record hashes and finding identifiers are SHA-256 over Python JSON with sorted
keys, ASCII escapes, no insignificant whitespace, and no non-finite numbers
(`record_hash` in the checker). File and receipt hashes bind the exact bytes.
Use the emitted `observation_sha256` and finding IDs; do not copy an observation
from a different run or architecture. The checker reconstructs it from input.

| File | Required contents |
| --- | --- |
| `policy-authorization.json` | `subject` (`policy`, emitted `executable_sha256`, `scanner_companion` with `companion_repository`, `ci_commit`, `ci_tree`); `technical_review` and `maintainer_approval` each with `actor`, `reference`, `rationale`, `outcome`. Outcomes: `recommend-approval` and `approve-exact-policy`, respectively. |
| `inspection-receipt.json` | `observation_sha256`, `binary_patch_records`, `archive_candidates`, `procedure`, `results`. Describe the actual supplemental inspection performed. |
| `inspection.json` | The same observation hash and counts, plus `receipt_sha256`, `scope`, `limitations`, `outcome: complete-no-new-indicators`. The binary patch count must match verified coverage; this version blocks on any archive candidate. |
| `technical-review.json` | `actor`, `reference`, `rationale`, `observation_sha256`, `inspection_sha256`, `inspection_outcome: scope-verified`, and `findings`, keyed by exact finding ID, each with `outcome: verified-benign` and a specific `rationale`. |
| `maintainer-decision.json` | `actor`, `reference`, `rationale`, `technical_review_sha256`, `policy_authorization_sha256`, `inspection_outcome: accept-reviewed-scope`, and the exact `findings` set, each with `outcome: accept-verified-benign` and a specific `rationale`. |

An independent reviewer and maintainer must be distinct authenticated
principals with distinct review references at each level. An actor field or a
well-formed reference does not prove identity, independence, authority, or that
a review took place. Before trusting any record digest, manually authenticate
the references and authority, verify the exact proposal and prospective
integration, and obtain explicit approval of that implementation. Verify
finding and scope decisions against the actual same-attempt evidence. Defects
require separate remediation; uncertain findings or provenance stay blocking.

[`policy/adjudication-trust.json`](../policy/adjudication-trust.json) has no
approved policy or decision hashes. Only the trusted companion checkout
supplies this registry; neither the evidence, an environment variable, nor a
command-line option can supply approval. Any future registry entries require
separate reviewed changes with authenticated approval records and pinned
digests. The executable digest covers the tracked scripts, policy inputs and
workflows, excluding the trust registry to avoid self-reference. Policy
authorization also names the precise scanner companion commit **and** tree,
and individual decisions bind the precise observation. Updating any of those
inputs requires review again. Even a populated registry would not wire this
checker into qualification. Any adoption must be separately reviewed on the
exact integrated companion and keep every mandatory gate intact.

## Trust and limits

- This is a validator, not a collector, scanner, or identity service. It
  assumes authenticated manifest pins or scanner artifacts, authenticated
  references, and a trusted local checkout/runtime. Hashes detect changes to
  bound bytes; they do not prove who produced them. Archive intake verifies the
  pinned manifest and ZIPs offline; it does not contact or independently attest
  to GitHub, re-execute scanners, or evaluate native, lifecycle, or publication gates.
- Review and receipts must carry scope limits and must not include raw
  secret matches, source snippets or scanner diagnostics. This checker only
  reconciles the supplemental receipt and coverage counts with the bound
  observation. The independent reviewer must verify the actual binary
  inventory, inspection procedure, and findings. It does not search archives
  or binary contents; it cannot make claims about OCR, steganography, or
  unreachable or untracked objects. Supplemental inspection never replaces
  scanner coverage.
- This proposal does not produce a qualifying verdict for the stacked source.
  Staging the source and dispatching native qualification require separate
  authorization after the blocking security and evidence issues are resolved.