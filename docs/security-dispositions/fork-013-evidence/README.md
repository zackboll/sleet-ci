# FORK-013 supporting receipts

These are selected byte-for-byte, metadata-only or sanitized receipts from
the preserved packets listed in the [formal record](../fork-013.md). They are
for independent review, not inputs to scanners, adjudication or qualification.
The originals, complete manifests and raw evidence remain with the archive
custodian. These copies exclude raw scanner matches, patch text, source
archives, PNG pixels and credentials.

| Receipt | Original in preserved packet |
| --- | --- |
| [focused-qualification.log](focused-qualification.log) | FORK-008 `logs/focused-qualification.log` |
| [finding-status.log](finding-status.log) | FORK-009-R1 `logs/finding-status.log` |
| [gitleaks-finding-metadata.json](gitleaks-finding-metadata.json) | FORK-010 `evidence/gitleaks-finding-metadata.json` |
| [semgrep-finding-metadata.json](semgrep-finding-metadata.json) | FORK-010 `evidence/semgrep-finding-metadata.json` |
| [history-coverage-recheck.log](history-coverage-recheck.log) | FORK-010 `evidence/history-coverage-recheck.log` |
| [public-key-verification-prior.log](public-key-verification-prior.log) | FORK-010 `evidence/public-key-verification-prior.log` (from FORK-008) |
| [rfc-fixture-verification-prior.log](rfc-fixture-verification-prior.log) | FORK-010 `evidence/rfc-fixture-verification-prior.log` (from FORK-008) |
| [NON-TEXT-INVENTORY.json](NON-TEXT-INVENTORY.json) | FORK-011 `NON-TEXT-INVENTORY.json` |
| [SUPPLEMENTAL-INSPECTION.json](SUPPLEMENTAL-INSPECTION.json) | FORK-011 `SUPPLEMENTAL-INSPECTION.json` |

From this directory, run `sha256sum --strict -c SHA256SUMS`. The checksums
were taken from the verified original manifests. A matching checksum verifies
the copy, not the identity of a reviewer or the authenticity of a hosted run.

For prior independent review attribution, see the preserved FORK-009
`findings/POLICY-AND-AUTHORIZATION.md` and FORK-010 `SECURITY-ACCEPTANCE.md`.
They report the requester's account, not an independently verifiable review
identifier or transcript. Request a durable independent review reference as
part of the current review rather than treating these receipts as approvals.