#!/usr/bin/env bash
# Run native maintenance lifecycle/CERT gates. No image pulls or publication.
set -Eeuo pipefail
[[ $# == 5 || $# == 6 ]] || { echo 'usage: local_lifecycle.sh ARCH DETACHED_SOURCE NATIVE_EVIDENCE_DIR RUNTIME_CONFIG_ID NEW_EVIDENCE_DIR [HOSTED_CONTROLLER]' >&2; exit 2; }
arch=$1 runtime=$4
source_dir=$(realpath -e -- "$2")
native=$(realpath -e -- "$3")
ev=$(realpath -m -- "$5")
ci=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
[[ -d $native && $runtime =~ ^(sha256:)?[0-9a-f]{64}$ && $(id -u) != 0 ]]
runtime=${runtime#sha256:}
case "$arch:$(uname -m):$(podman info --format '{{.Host.Arch}}:{{.Host.Security.Rootless}}')" in
    amd64:x86_64:amd64:true|arm64:aarch64:arm64:true) ;;
    *) echo 'Native rootless runner mismatch' >&2; exit 1 ;;
esac
[[ $ev != "$source_dir" && $ev != "$source_dir/"* && $ev != "$native" && $ev != "$native/"* ]]
umask 077
mkdir -- "$ev"
mkdir "$ev/logs" "$ev/results"

record() {
    local name=$1 rc=0
    shift
    "$@" > "$ev/logs/$name.log" 2>&1 || rc=$?
    printf '%s\n' "$rc" > "$ev/results/$name"
    printf '%s exit=%s\n' "$name" "$rc"
    return "$rc"
}

ctl=$ev/controller.json
if [[ $# == 6 ]]; then
    python3 "$ci/scripts/hosted.py" lifecycle-controller "$6" "$source_dir" "$ctl"
else
    python3 "$ci/scripts/provenance.py" local-controller "$source_dir" "$ctl"
fi
py=(python3 "$ci/scripts/native_evidence.py" "$ctl" "$ev" "$arch")
"${py[@]}" source "$source_dir"
podman image inspect "$runtime" > "$ev/runtime.podman-inspect.json"
record runtime_binding "${py[@]}" local-runtime "$native" "$ev/runtime.podman-inspect.json" "$runtime"
podman info --format '{{.Host.Arch}} {{.Host.OCIRuntime.Name}} {{.Host.NetworkBackend}}' > "$ev/container-tools.txt"
podman version >> "$ev/container-tools.txt"
harness="registry.gitlab.com/open-arsenal/ams-gra/hello-world-sk/test/la-cal-harness@$("${py[@]}" harness-digest)"
podman image inspect "$harness" > "$ev/harness.podman-inspect.json"
record harness_image "${py[@]}" harness "$ev/harness.podman-inspect.json"
work=$(mktemp -d "${RUNNER_TEMP:-/tmp}/sleet-lifecycle.XXXXXXXX")
net=sleet-local-${work##*.}
broker=$net-broker
network_created=0 broker_created=0
cleanup() {
    local rc=$?
    trap - EXIT
    set +e
    if ((broker_created)); then
        podman logs "$broker" > "$ev/logs/fallback-broker.log" 2>&1
        podman rm -f "$broker"
    fi
    if ((network_created)); then podman network rm "$net"; fi
    podman unshare rm -rf -- "$work"
    exit "$rc"
}
trap cleanup EXIT

container_image() {
    local actual
    actual=$(podman inspect --format '{{.Image}}' "$broker") || return
    printf 'container_image=%s\n' "$actual"
    [[ ${actual#sha256:} == "$runtime" ]]
}

ready() {
    local i
    for ((i=0;i<60;i++)); do
        [[ $(podman inspect --format '{{.State.Status}}' "$broker") == running ]] || return 1
        if podman healthcheck run "$broker"; then return 0; fi
        sleep 1
    done
    return 1
}

shutdown() {
    local start end stop_rc=0
    start=$(date +%s%N)
    podman stop -t 20 "$broker" || stop_rc=$?
    end=$(date +%s%N)
    printf 'podman_stop_exit=%s stop_ms=%s\n' "$stop_rc" "$(( (end-start)/1000000 ))"
    podman inspect --format '{{json .State}}' "$broker" > "$ev/$phase.state.json" || return
    podman logs "$broker" > "$ev/logs/$phase-broker.log" 2>&1 || return
    ((stop_rc == 0 && (end-start)/1000000 < 15000)) &&
        [[ $(podman inspect --format '{{.State.Status}}:{{.State.ExitCode}}:{{.State.OOMKilled}}' "$broker") == exited:0:false ]] &&
        grep -q 'received SIGTERM' "$ev/logs/$phase-broker.log" && grep -q 'shutdown complete' "$ev/logs/$phase-broker.log"
}

remove_broker() {
    local rc=0
    podman rm "$broker" || return
    podman container exists "$broker" || rc=$?
    [[ $rc == 1 ]] || return 1
    broker_created=0
}

harness_run() {
    local network=$1
    shift
    podman run -i --rm --pull=never --network "$network" --userns=host \
        -v "$source_dir/config/harness.yaml:/harness/config/sleet.yaml:ro" \
        -v "$work/harness-output:/evidence:rw" -e LACAL_TARGET_URL=ws://sleet:9000 \
        -e LACAL_CONFIG=/harness/config/sleet.yaml "$harness" "$@"
}

negative_health() {
    local rc=0
    podman run --rm --pull=never --network none "$runtime" --health-check || rc=$?
    [[ $rc == 1 ]]
}

record health_negative negative_health
podman network create "$net" > "$ev/network-id.txt"
network_created=1
podman network inspect "$net" > "$ev/network.json"
phase=default
record default_start podman run -d --pull=never --name "$broker" --network "$net" "$runtime"
broker_created=1
record default_image container_image
record default_ready ready
record default_shutdown shutdown
record default_remove remove_broker

phase=harness
"${py[@]}" harness-config "$source_dir" "$work/harness-server.toml"
# The read-only mount is consumed by container UID 1000, not host UID 1000.
chmod 644 "$work/harness-server.toml"
mkdir "$work/harness-output"
podman unshare chown 1000:1000 "$work/harness-output"
record schema harness_run none sha256sum /opt/harness/spec/002.5.0/{UCI_MessageDefinitions_v2_5_0,UCI_SecurityMarkings_v2_5_0}.xsd
"${py[@]}" schema "$ev/logs/schema.log"
record harness_inventory harness_run none python - < "$ci/scripts/harness_inventory.py"
cp "$ev/logs/harness_inventory.log" "$ev/harness.inventory.json"
record harness_start podman run -d --pull=never --name "$broker" --network "$net" --network-alias sleet \
    --userns=host -v "$work/harness-server.toml:/opt/sleet/config/harness-server.toml:ro" \
    -v "$source_dir/config/harness-services.d:/opt/sleet/config/harness-services.d:ro" \
    "$runtime" /opt/sleet/config/harness-server.toml
broker_created=1
record harness_runtime_image container_image
record harness_ready ready
bad=0
record preflight harness_run "$net" python -m la_cal_harness.preflight --config /harness/config/sleet.yaml --url ws://sleet:9000 || bad=1
record smoke harness_run "$net" pytest /harness/tests/cert/ -c /harness/pyproject.toml -q -rs \
    --validation-tier smoke --junitxml=/evidence/junit-smoke.xml || bad=1
record exhaustive harness_run "$net" pytest /harness/tests/cert/ -c /harness/pyproject.toml -q -rs \
    --validation-tier exhaustive --junitxml=/evidence/junit.xml --validation-report=/evidence/validation.json \
    --validation-failures=/evidence/validation-failures.json || bad=1
podman unshare chown -R 0:0 "$work/harness-output"
for report in junit-smoke.xml junit.xml validation.json validation-failures.json; do
    source_report=$work/harness-output/$report
    if [[ -f $source_report && ! -L $source_report ]]; then
        cp -- "$source_report" "$ev/$report"
    else
        bad=1
    fi
done
record harness_shutdown shutdown || bad=1
record harness_remove remove_broker || bad=1
remove_network() {
    local rc=0
    podman network rm "$net" || return
    podman network exists "$net" || rc=$?
    [[ $rc == 1 ]] || return 1
    network_created=0
}
record network_remove remove_network || bad=1
record final_source python3 "$ci/scripts/provenance.py" check "$ctl" "$source_dir" || bad=1
record cert_verify "${py[@]}" cert || bad=1
exit "$bad"