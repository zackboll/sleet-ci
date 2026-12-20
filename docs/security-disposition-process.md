# Companion security disposition process

**Status: governance proposal for independent approval.** This document
describes how a formal disposition should be recorded and reviewed. It does
not change executable policy or authorize the stacked profile to consume
dispositions. The [FORK-013 record](security-dispositions/fork-013.md) records
the owner's decision separately from the qualification verdict.

The [FORK-014 executable proposal](security-adjudication-proposal.md) checks
the separate records offline. It is not linked to any qualification gate.

## Current enforcement

The source-security job in [`scripts/security.sh`](../scripts/security.sh)
runs the pinned scanners and records their results. The adjudicator in
[`scripts/security_evidence.py`](../scripts/security_evidence.py) recognizes
only the existing exact historical findings on its reviewed historical source
cases. The [stacked hosted verifier](../scripts/hosted.py) checks mandatory
gates and coverage and does not carry those historical dispositions forward.
The [native workflow](../.github/workflows/qualify-native.yml) has no
disposition input. Markdown records, PR approvals, and scanner dashboard
dismissals are not inputs to any qualification gate.

## Proposed review and decision record

1. **Keep the observation.** Preserve the scanner and rule/config pins,
   execution and raw exit codes, retained findings, errors and target/coverage
   receipts. Bind the record to the exact source and companion commits and
   trees, profile, and the evidence hashes. Identify each finding by tool,
   rule, source location and historical commit where applicable. Preserve the
   existing redaction boundary: publish reviewable metadata, not raw secret
   matches. Never turn a finding exit into a clean scan.
2. **Review the classification independently.** Check the precise occurrence,
   source context, evidence, and coverage limits. Record the reviewer or
   review reference, conclusion and rationale per finding. Distinguish an
   attributed prior review from a directly verifiable review; carry forward
   provenance gaps explicitly. Record the exact supplemental inspection scope
   and its limitations separately. Remediate a confirmed defect through a
   separately reviewed change rather than disposing of it as benign.
3. **Record the owner's decision separately.** Record what was accepted or
   rejected, by whom and on what authority, for each finding and for the
   supplemental scope. Put the exact-source record in a companion PR for
   independent manual technical review. Neither the owner's decision nor
   merging a documentation record passes source security. A change to the
   source, findings, reviewed tooling or evidence scope must be reviewed
   again; an older or same-tree identity is not an automatic substitute.
4. **Get separate policy approval before any executable adoption.** If the
   project wants the stacked policy to recognize a formally reviewed decision,
   propose that policy separately. Require an auditable independent review
   reference and explicit maintainer approval of the exact policy change.
   Review, test and identify the actual integrated policy and demonstrate
   that it meets the mandatory qualification requirements. Until that
   happens, the current gate remains blocking. Do not use a disposition
   document, a workflow input or a manual verdict as a bypass.

## Requirements that remain mandatory

- Execute the pinned scanners with their existing rules, severity and
  coverage. Require the full reachable Git text-patch history under the
  reviewed profile, including root and separate per-parent merge patches.
  Supplemental binary/archive inspection does not substitute for scanner
  coverage or extend what the scanner actually inspected.
- Retain the raw exits, policy-relevant finding metadata and integrity
  evidence separately from the review, the owner's decision and the final
  verdict. Verify the same-attempt source, companion, architecture and
  evidence bindings. Preserve historical profiles and exact replay.
- Unknown, duplicate, mismatched or unresolved findings, scanner errors,
  incomplete or inconsistent coverage, missing or invalid evidence, and
  identity discrepancies must remain blocking. All other mandatory gates
  still have to pass. No scanner exclusions, severity reductions, broad
  exceptions, or overrides of a failed qualification gate.
- Native qualification is a separate decision. Once security is resolved and
  the exact integrated companion is independently reviewed, staging and
  hosted dispatch still require separate authorization. Upstream acceptance,
  OMS adoption and image publication are not granted by any finding decision.