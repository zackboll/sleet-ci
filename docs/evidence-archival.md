# Qualification evidence archival and recovery

An offline replay answers: **does this saved full attempt reproduce the historical verifier's verdict and log?** It does not run tests, rebuild images, rescan against current data, or contact GitHub, GitLab or GHCR. It is not a new hosted qualification.

## Nonpublishing native attempts

After a separately authorized attempt completes, use the exact run, attempt,
companion commit **and tree** from the independent review/dispatch record and
collect before the 14-day retention expires or another attempt is started.
Set `EVIDENCE_DIR` to a new absolute path outside the checkouts, under a trusted
parent. The collector uses the already authenticated `gh` session and GitHub
REST `GET` only:

```bash
python3 scripts/archive_campaign.py collect-native --run "$RUN_ID" --attempt "$ATTEMPT" \
  --companion "$SCANNER_COMPANION_COMMIT" --companion-tree "$SCANNER_COMPANION_TREE" \
  --source 033732d98017e93bd29fbb0bb57883ae1f589147 \
  --tree 8c20166de7f57cc349f303b42236a1993fd19554 --output "$EVIDENCE_DIR"
```

This mode retains API attempt, job and artifact metadata and the original
sanitized ZIPs by artifact ID and GitHub-recorded SHA-256. It verifies the
architecture envelopes and their file inventories, and preserves the hosted
conclusion, per-job conclusions and terminal verdict or rejection. It does not
download raw Actions logs. A completed archival can be partial (see
`missing_roles`); a failed gate's valid reports and exit records are retained,
while malformed scanner reports are withheld. Neither partial evidence nor an
unsuccessful acquisition can substitute for the complete pair.

An authorized collector should independently confirm the identities and
record the returned `manifest_sha256` via an authenticated review record
along with the run, attempt, companion/source identities, artifact IDs, and
ZIP digests. Make that record available to the reviewer **separately** from
the archive. Store the archive read-only or in immutably versioned storage.
A digest supplied solely by the archive, editable metadata, or a repackaged
ZIP is not evidence of origin. This chain relies on authenticated GitHub
acquisition and authenticated transfer of the pin; GitHub's API responses
and the local manifest are not signed attestations.

Use a clean trusted companion checkout and a clean detached checkout of the
preserved source with its full history. With the independently authenticated
digest in `NATIVE_MANIFEST_SHA256`, run:

```bash
python3 scripts/adjudicate.py "$EVIDENCE_DIR" "$SOURCE_CHECKOUT" \
  --companion "$SCANNER_COMPANION_COMMIT" --run "$RUN_ID" --attempt "$ATTEMPT" \
  --manifest-sha256 "$NATIVE_MANIFEST_SHA256"
```

The command checks both original architecture ZIPs and the terminal ZIP before
observing each architecture against the pinned source and its full text-patch
inventory. A consistent failed finding gate can yield `OBSERVED_ONLY`; the
archived `QUALIFICATION_FAILED` and hosted failure remain unchanged. Missing
or inconsistent evidence returns `BLOCKED`. The proposal always reports
`qualification: NOT_EVALUATED` and `effective_policy: false`. Do not pass
`--records` for evidence intake. Any later records review is separate; in
archive mode it requires `--records` and `--arch` for the selected record
while still checking both architecture observations.

The historical collection and replay procedure below is unchanged. Do not
point the historical verifier at a nonpublishing native archive.

## Collect before expiration

The workflow retains Actions artifacts for 14 days. Collect every attempt you need before expiration and **before** starting a rerun. Use the run ID, attempt number and exact commits from the independent review record, not the latest run on a branch or a same-tree merge commit.

From a trusted `sleet-ci` checkout, use Python 3.11+ on Linux, a filesystem supporting atomic no-replace directory rename (`renameat2` with `RENAME_NOREPLACE`), and an already authenticated `gh` with `api --paginate --slurp` support. Collection uses only GitHub REST `GET` requests for this repository. It does not dispatch a workflow, query or modify GHCR, or change authentication. Set `EVIDENCE_DIR` to a new absolute output directory under an existing, trusted parent; don't put it in a source checkout or inside another archive. The frozen campaign is the example below:

```bash
python3 scripts/archive_campaign.py collect --run 50233213877 --attempt 1 \
  --companion f57ceb5313d4a7411953258b09c452a1f9608c87 \
  --source bb69f424c466a1f4fb2280e1bd8d6970d7ff2436 \
  --tree 937cfb3615fa6b8ecc25903c2cf32ccf43f3d684 \
  --preflight-run 50232981744 --output "$EVIDENCE_DIR"
```

The collector fetches the original attempt response and all pages of job and run-scoped artifact metadata. It creates the verifier's filtered `artifacts.json` and downloads the **original ZIP bytes by artifact ID**. It checks attempt, job and artifact metadata, SHA-256 against GitHub's recorded digests, source and campaign provenance inside the ZIPs, and the standalone run referenced by the full attempt's preflight report. The hosted policy fixes the associated preflight at **attempt 1**. `--tree` and `--preflight-run` let you cross-check independently recorded values; otherwise they come from artifact evidence. Neither is inferred from the latest run. The preflight archive is saved under `standalone-preflight/` with its own metadata, ZIPs and logs. The offline verifier uses the full attempt's preflight ZIP, not that subdirectory or the logs.

On exit **0** with `status: "archived"`, the directory has been published and contains `summary.json`, `CAMPAIGN.txt` and a sorted `SHA256SUMS` covering every saved file except itself. The summary records original hosted conclusions, raw artifact digests and log availability; HTTP 404/410 for a log is recorded as unavailable. Failed and cancelled full attempts can also be archived: the collector preserves their available evidence (including a terminal rejection ZIP if uploaded) and does not require artifacts that were never produced. When no source report was produced, the summary records the expected source without claiming to have confirmed it. When an operator supplies a preflight ID but no full preflight report exists, the standalone archive is explicitly marked as operator-supplied, not linked by evidence. There is no successful replay command for failed or cancelled attempts.

### Validate or recover an acquisition

```bash
python3 scripts/archive_campaign.py validate "$EVIDENCE_DIR"
python3 scripts/archive_campaign.py recover "$INCOMPLETE_DIR" --output "$EVIDENCE_DIR"
```

`validate` is offline and read-only. It checks the exact regular-file content inventory against `SHA256SUMS`; it does not run the verifier or authenticate the manifest. Keep local replay output outside the archive. On exit **1** from collection, read the JSON response and the `failure.json` in the named `.<output>.incomplete-*` sibling, if staging began. That directory can include `.part` files, unvalidated downloads and upstream metadata. It is not a completed archive. Ctrl-C is reported; a hard kill, power loss, or full disk can leave staging without a written failure report. In that case look for the reserved staging name and its `request.json`. If a post-rename directory sync fails, the collector reports `publication_unconfirmed`: validate the published directory rather than retrying over it.

Use `recover` with a staging directory you trust and only after its original collector has stopped. Recovery rereads the saved explicit request; check it against the review record first. It starts in fresh staging, re-fetches inventories and logs, and reuses only matching ZIPs whose bytes agree with the freshly fetched GitHub digest. Partial or corrupt bytes are never resumed in place. Recovery does not modify the old staging or replace an existing destination. If no usable `request.json` remains, collect afresh with the reviewed inputs.

If GitHub says an artifact expired, returns no digest, or no longer lists an expected artifact, keep any incomplete acquisition and record the limitation. A ZIP retained in staging can be reused when a fresh inventory still supplies its matching digest, even if that row is now marked expired. Otherwise, use a separately preserved archive and its trusted hashes for offline replay when available. Do not repackage extracted files, substitute a ZIP from another attempt, or rerun hosted qualification merely to regenerate historical evidence. Losing evidence is not an engineering test failure.

### Retain the frozen Git objects

Keep a trusted full companion Git repository or create a local Git bundle from a trusted clone containing the **exact frozen commit**. For example, in that clone:

```bash
FROZEN=f57ceb5313d4a7411953258b09c452a1f9608c87
git branch archive/frozen-50233213877 "$FROZEN"
git bundle create "$BUNDLE" refs/heads/archive/frozen-50233213877
git bundle verify "$BUNDLE"
# In a separate location, including offline:
git clone --branch archive/frozen-50233213877 "$BUNDLE" "$COMPANION_GIT"
git -C "$COMPANION_GIT" rev-parse HEAD HEAD^{tree}
```

Set `BUNDLE` and `COMPANION_GIT` to absolute paths outside the evidence directory, and compare the reconstructed commit and tree with the review record. This branch is local; no push is required. A source tarball or a shallow clone at a newer `main` does not necessarily retain the historical Git objects. Store the bundle and archive in immutable or access-controlled storage; record the bundle hash, archive manifest hash, run, attempt, companion commit, source commit/tree, standalone run ID and artifact hashes in a separately trusted record, for example a signed archival manifest.

## Replay offline

The supported archive layout is `attempt.json`, `jobs.json`, `artifacts.json` and `archives/{artifact-name}.zip`. Full attempts from the integrated R5 workflow have nine ZIPs: `package-preflight`, `controller`, `native-amd64`, `native-arm64`, `security`, `shared`, `pulled-amd64`, `pulled-arm64` and `verdict`, each suffixed with `-ATTEMPT`. Optional files at the top level (including previous local extractions) are not replay inputs. The archived originals are `verdict.json` and `verification.log` inside the verdict ZIP, not the output of a prior replay.

Use a trusted checkout containing this tool. Offline prerequisites are Python 3.11+, Git, Bash, standard `mv`/`mkdir`/`tee`, and local disk space for extraction. This example replays the frozen successful campaign; set `EVIDENCE_DIR` to its preserved attempt directory and `COMPANION_GIT` to the trusted local Git repository containing the frozen commit. Redirect stdout to a file **outside** the evidence, or capture it directly:

```bash
python3 scripts/verify_archive.py "$EVIDENCE_DIR" --companion-repo "$COMPANION_GIT" \
  --run 50233213877 --attempt 1 \
  --companion f57ceb5313d4a7411953258b09c452a1f9608c87 \
  --source bb69f424c466a1f4fb2280e1bd8d6970d7ff2436 \
  --tree 937cfb3615fa6b8ecc25903c2cf32ccf43f3d684 \
  --preflight-run 50232981744
```

The optional `--scratch-dir` names an existing directory outside the evidence (default `/tmp`). The verifier checks the attempt, job and artifact identities, hashes each ZIP before extracting it into private scratch space, and rejects unexpected, duplicate or unsafe ZIP paths and non-regular files. Limits are 128 MiB per compressed ZIP, 10,000 entries per ZIP and 1 GiB total expanded data. It loads the exact companion commit's verifier scripts from local Git objects, not the current working tree or the evidence archive. The command does not write to the original evidence; all replay output files are temporary. Mount the evidence read-only if you also need to prevent filesystem access-time updates.

Stdout is one JSON summary for a well-formed invocation. Exit **0** means `status: "verified"`, the frozen verifier succeeded and both output files matched byte-for-byte. The summary includes archive hashes and the archived and replayed hashes for both outputs. Exit **1** means `status: "failed"`; see `stage` and `error`, and `verifier_exit` or comparison results when present. Exit **2** indicates CLI usage error. A nonzero exit can indicate missing evidence, corrupt bytes, an identity mismatch, a verifier rejection, or a byte mismatch; it is not by itself a report that hosted engineering tests failed.

### Frozen campaign replay record

On 2026-12-18, the archived run `50233213877`, attempt `1`, replayed with networking disabled, a cleared environment, and the evidence mounted read-only. All nine ZIP digests matched. Both the CLI and the frozen verifier exited `0`; the pre-existing 329-entry checksum manifest passed before and after, and the before/after inventory and content hashes of all 330 original files matched. Both archived and replayed outputs had these SHA-256 digests:

| Output | SHA-256 |
| --- | --- |
| `verdict.json` | `9dad52c28bf107367ddb467a6323bd6f669807a99e28ac5574847476a999fab8` |
| `verification.log` | `7db9c012961faaae713fdcc4cf23e65a58c182df914a567e5fbbc510d49aedf5` |

The automated collector also retrieved all 11 original ZIPs (nine full and two standalone) from GitHub for these same attempts, matching the previously preserved ZIPs byte-for-byte. Both workflow log ZIPs and all 11 non-skipped job logs were collected; the nine skipped jobs had no individual logs (HTTP 404). The collected archive passed manifest validation before and after network-disabled, read-only replay and reproduced both hashes above.

### Trust and scope

The collector uses the existing `gh` authentication; don't put tokens in inputs, scripts, or archives, and don't enable HTTP debugging when collecting evidence. It does not save `gh` diagnostics or HTTP headers. The unmodified Actions logs and artifacts can still contain sensitive output if a hosted job logged it. Treat archives and staging as sensitive and review access before sharing.

The collector obtains evidence and digests from GitHub, but the ZIPs, API responses and local manifest are not signed attestations. The offline verifier only sees locally supplied inputs; someone who can replace both metadata and evidence can recompute hashes. Authenticate the independent review record and archived hashes separately. Only point replay at a trusted local Git repository and reviewed companion commit: replay executes the frozen scripts as local code. It uses a minimal subprocess environment and works without network, but is not an OS sandbox. Run disconnected or in a network-disabled environment if network isolation is required.

The frozen attempt returned `READY_FOR_INDEPENDENT_REVIEW`, not upstream acceptance. Its inputs are `bb69f424…` (Sleet) and `f57ceb53…` (companion), not their same-tree merge commits. Replay does not confirm current GHCR access or association, supersede native GitLab checks, authorize hosted publication of a different source SHA, adopt a different OMS broker revision, or lift an OMS engineering hold.

For the merged Sleet `bugfixes` pipeline [3219248675](https://gitlab.com/zackboll/sleet/-/pipelines/3219248675), verify the job `failure_reason` and start times: all ten report `ci_quota_exceeded` with no `started_at`. Record this as a native CI quota block, not a passed native run or test regression. A started job with a failing command, a hosted terminal `rejection.json`, and an expired or missing archive are distinct outcomes. Open-Arsenal upstream acceptance and OMS adoption remain separate decisions; the fork integrations do not close [upstream Sleet MR !2](https://gitlab.com/open-arsenal/ams-gra/hello-world-sk/infra/sleet/-/merge_requests/2) or [OMS PR #198](https://github.com/zackboll/ams-gra-codegen-oms/pull/198) and [#208](https://github.com/zackboll/ams-gra-codegen-oms/pull/208).