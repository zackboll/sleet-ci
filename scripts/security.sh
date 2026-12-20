#!/usr/bin/env bash
set -Eeuo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
ci=$PWD
ev=$ci/security-evidence
tmp=$(mktemp -d "${RUNNER_TEMP:?}/sleet-security.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
mkdir -p "$ev/logs" "$ev/results"
python3 scripts/provenance.py check controller/controller.json source
python3 scripts/tools.py --directory "$tmp/bin" trivy gitleaks
export PATH="$tmp/bin:$PATH"
semgrep=docker.io/semgrep/semgrep@sha256:2408c330d17e5454690bb878ecbe48161ca20dca131c763128f0dc4b01e27d40
engine=docker
if [[ ${1:-} == nonpublishing ]]; then
    python3 scripts/hosted.py check-controller controller/controller.json
    python3 scripts/native_evidence.py controller/controller.json "$ev" "${QUAL_ARCH:?}" init
    engine=podman
    podman pull "$semgrep"
    [[ $(podman image inspect --format '{{.Os}}/{{.Architecture}}' "$semgrep") == "linux/${QUAL_ARCH:?}" ]]
else
    cp controller/controller.json "$ev/context.json"
fi
rules=bcee624f7732fd29d7fea9a3256a4aa9d3a9bbe3
git init -q "$tmp/rules"
git -C "$tmp/rules" fetch -q --depth=1 https://github.com/semgrep/semgrep-rules.git "$rules"
git -C "$tmp/rules" checkout -q --detach FETCH_HEAD
test "$(git -C "$tmp/rules" rev-parse HEAD)" = "$rules"
# Docker cannot create a nested bind target inside a read-only bind. Stage
# tracked source separately; leave the checkout and Gitleaks history untouched.
mkdir "$tmp/scan"
git -C source archive HEAD | tar -x -C "$tmp/scan"
: > "$tmp/scan/.semgrepignore"
semgrep_run() {
    "$engine" run --rm --network none -e SEMGREP_SEND_METRICS=off \
        -v "$tmp/scan:/src:ro" -v "$tmp/rules/rust/lang/security:/rules:ro" -v "$ci/policy:/policy:ro" \
        -w /src "$semgrep" semgrep "$@"
}
{ git --version; "$engine" version; trivy --version; gitleaks version; printf '%s\n' "$semgrep" "$rules";
  semgrep_run --version; } > "$ev/tools.log" 2>&1
bad=0
record() {
    local name=$1 code=0
    shift
    "$@" > "$ev/logs/$name.log" 2>&1 || code=$?
    printf '%s\n' "$code" > "$ev/results/$name"
    printf '%s: exit %s\n' "$name" "$code"
    if ((code != 0)) && [[ $name != *_raw ]]; then bad=1; fi
}
sast() {
    semgrep_run scan --metrics=off --disable-version-check --strict --error --no-git-ignore --max-target-bytes 0 --config /rules --json . > "$ev/sast.json"
}
compose() {
    semgrep_run scan --metrics=off --disable-version-check --strict --error --no-git-ignore --config /policy/compose.yml --json . > "$ev/compose.json"
}
iac() {
    trivy --cache-dir "$tmp/trivy" config --skip-check-update --file-patterns 'dockerfile:.*Containerfile$' \
        --severity HIGH,CRITICAL --exit-code 1 --format json -o "$ev/iac.json" "$ci/source"
}
secrets() {
    local code=0
    # Raw findings (including match text) never leave the temporary directory.
    gitleaks git --no-banner --redact=100 --log-opts='HEAD' --report-format json \
        --report-path "$tmp/gitleaks.json" "$ci/source" > "$tmp/gitleaks.log" 2>&1 || code=$?
    if [[ -s $tmp/gitleaks.json ]]; then
        python3 - "$tmp/gitleaks.json" "$ev/secrets.json" <<'PY' || return 2
import json
from pathlib import Path
import sys
findings = json.loads(Path(sys.argv[1]).read_text())
assert isinstance(findings, list)
Path(sys.argv[2]).write_text(json.dumps({"findings": [
    {key: item.get(key) for key in ("RuleID", "File", "StartLine", "EndLine", "Commit")} for item in findings
]}, indent=2) + "\n")
PY
    else
        printf 'Gitleaks did not produce a parseable report (exit %s); raw output withheld by design.\n' "$code"
        return 2
    fi
    printf 'Gitleaks exit: %s; report omits secret and match text.\n' "$code"
    return "$code"
}
record sast_raw sast
record iac iac
record compose compose
if [[ ${1:-} == nonpublishing ]]; then
    record secrets_raw python3 scripts/source_history.py scan "$ci/source" "$ev" "$tmp/bin/gitleaks"
    record history_coverage python3 scripts/source_history.py check "$ci/source" "$ev"
else
    record secrets_raw secrets
fi
record scan_gate python3 scripts/security_evidence.py "$ev" "$ci/source"
record tracked_unchanged python3 scripts/provenance.py check controller/controller.json source
exit "$bad"