# Qualification evidence archival and recovery

An offline replay answers: **does this saved full attempt reproduce the historical verifier's verdict and log?** It does not run tests, rebuild images, rescan against current data, or contact GitHub, GitLab or GHCR. It is not a new hosted qualification.

## Collect before expiration

Actions artifacts are retained for 14 days. Archive every attempt you need before expiration and **before** starting a rerun. Use the run ID and attempt number from the review record, not the latest run on a branch. Keep failed, cancelled and standalone attempts for diagnosis, but the replay command expects a successful full qualification and does not turn any other result into a pass.

Use a new directory per attempt. Preserve the GitHub API responses for the attempt and its jobs, the artifact inventory with the server-reported SHA-256 digests, and the **raw ZIP bytes by artifact ID**. `gh run download` extracts files; it does not retain the original ZIP bytes needed for digest verification. The artifact inventory is run-scoped; select artifact names for the chosen attempt, and never mix ZIPs or job results from different attempts.

The following read-only collection example requires an already authorized `gh` session, `jq` and Bash. Set `RUN`, `ATTEMPT` and `DEST` from the intended attempt and a new absolute destination directory before running it. If an API call fails or a digest is missing, keep the incomplete archive for diagnosis; do not repackage ZIPs or invent missing metadata.

```bash
set -euo pipefail
umask 077
repo=zackboll/sleet-ci
base="repos/$repo/actions/runs/${RUN:?Set the run ID}"
mkdir "${DEST:?Set a new archive directory}"
cd "$DEST"
mkdir archives

gh api "$base/attempts/${ATTEMPT:?Set the attempt}" > attempt.json
gh api --paginate "$base/attempts/$ATTEMPT/jobs?per_page=100" |
  jq -s '{total_count: .[0].total_count, jobs: [.[].jobs[]]}' > jobs.json
gh api --paginate "$base/artifacts?per_page=100" > artifacts-pages.jsonl
jq -s --arg suffix "-$ATTEMPT" '
  [.[].artifacts[] | select(.name | endswith($suffix))] |
  {total_count: length, artifacts: .}' artifacts-pages.jsonl > artifacts.json

jq -er '.artifacts[] |
  if (.expired == false and (.id | tostring | test("^[1-9][0-9]*$")) and
      (.name | test("^[a-z0-9-]+$")) and
      (.digest | test("^sha256:[a-f0-9]{64}$")))
  then [.id, .name] | @tsv else error("invalid artifact metadata") end' artifacts.json > artifact-downloads.tsv
while IFS=$'\t' read -r id name; do
  (set -o noclobber; gh api "repos/$repo/actions/artifacts/$id/zip" > "archives/$name.zip")
done < artifact-downloads.tsv

gh api "$base/attempts/$ATTEMPT/logs" > workflow-logs.zip
```

Review the inventory for missing or expired artifacts. Run the offline check below while the originals are still available. Also preserve the standalone preflight's attempt metadata, jobs, raw ZIPs and workflow logs separately, along with the reviewed dispatch inputs and run URL. The replay uses the full attempt's own preflight artifact; it does not re-verify the standalone archive or workflow logs. For failed runs, save the terminal `rejection.json`, `verification.log` and job logs if available. Missing or expired evidence is not a new engineering test failure and cannot be recovered by rerunning the workflow.

Keep the metadata, ZIPs and review record in immutable or access-controlled storage. Record the expected run, attempt, companion commit, source commit, source tree, standalone preflight run ID and artifact hashes in a **separately trusted** record (for example, a signed archival manifest). To retain the verifier for offline use, preserve a trusted Git repository or bundle containing the frozen companion commit and its objects; a source tarball or a shallow clone of a newer `main` is not sufficient. Do not archive credentials.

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

### Trust and scope

The archived GitHub API metadata is locally supplied, not signed or independently fetched by this tool. Hash matching proves integrity relative to that inventory, not authenticity: someone who can replace both metadata and evidence can recompute hashes. Supply the identities from the independent review record and authenticate it and the archived hashes separately. Only point the command at a trusted local Git repository and a reviewed companion commit: the replay executes the frozen scripts as local code. The tool uses a minimal subprocess environment and does not require network access, but is not an OS sandbox. Run disconnected or in a network-disabled environment if network isolation is required.

The frozen attempt returned `READY_FOR_INDEPENDENT_REVIEW`, not upstream acceptance. Its inputs are `bb69f424…` (Sleet) and `f57ceb53…` (companion), not their same-tree merge commits. Replay does not confirm current GHCR access or association, supersede native GitLab checks, authorize hosted publication of a different source SHA, adopt a different OMS broker revision, or lift an OMS engineering hold.

For the merged Sleet `bugfixes` pipeline [3219248675](https://gitlab.com/zackboll/sleet/-/pipelines/3219248675), verify the job `failure_reason` and start times: all ten report `ci_quota_exceeded` with no `started_at`. Record this as a native CI quota block, not a passed native run or test regression. A started job with a failing command, a hosted terminal `rejection.json`, and an expired or missing archive are distinct outcomes. Open-Arsenal upstream acceptance and OMS adoption remain separate decisions; the fork integrations do not close [upstream Sleet MR !2](https://gitlab.com/open-arsenal/ams-gra/hello-world-sk/infra/sleet/-/merge_requests/2) or [OMS PR #198](https://github.com/zackboll/ams-gra-codegen-oms/pull/198) and [#208](https://github.com/zackboll/ams-gra-codegen-oms/pull/208).