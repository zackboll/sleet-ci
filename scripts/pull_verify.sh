#!/usr/bin/env bash
# Runs only after digest pulls finish and the temporary pull credentials are gone.
set -Eeuo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
ci=$PWD
source_dir=$ci/source
ev=$ci/pulled
ctl=$ci/controller/controller.json
native=$ci/native-build
tmp=$(mktemp -d "${RUNNER_TEMP:?}/sleet-pull.XXXXXXXX")
py=(python3 "$ci/scripts/native_evidence.py" "$ctl" "$ev" "${QUAL_ARCH:?}")

cleanup() {
    local status=$?
    set +e
    podman logs sleet-broker > "$ev/logs/broker.log" 2>&1
    podman rm -f sleet-broker >/dev/null 2>&1
    podman network rm sleet-qualification >/dev/null 2>&1
    if [[ -d $tmp/harness-output ]]; then podman unshare chown -R 0:0 "$tmp/harness-output"; fi
    rm -rf -- "$tmp"
    exit "$status"
}
trap cleanup EXIT

record() {
    local name=$1 code=0
    shift
    "$@" > "$ev/logs/$name.log" 2>&1 || code=$?
    printf '%s\n' "$code" > "$ev/results/$name"
    printf '%s: exit=%s\n' "$name" "$code"
    return "$code"
}

image_id() {
    python3 -c 'from pathlib import Path; import json,sys; print(json.loads(Path(sys.argv[1]).read_text())[0]["Id"])' \
        "$ev/$1.pulled.json"
}

builder_rust() {
    local banner pins rust
    pins=$("${py[@]}" builder-tools) || return
    read -r rust _ <<< "$pins"
    banner=$(podman run --rm --pull=never --network none --entrypoint /usr/local/cargo/bin/rustc "$builder" -Vv) || return
    printf '%s\n' "$banner"
    grep -Fxq "release: $rust" <<< "$banner" && grep -Fxq "host: $(uname -m)-unknown-linux-gnu" <<< "$banner"
}

broker_ready() {
    local i state
    for ((i=0; i<60; i++)); do
        state=$(podman inspect --format '{{.State.Status}}' sleet-broker) || return
        printf '%s\n' "$state"
        if [[ $state != running ]]; then return 1; fi
        if podman healthcheck run sleet-broker; then return; fi
        sleep 2
    done
    return 1
}

harness_setup() {
    local expected
    expected=$("${py[@]}" harness-digest) &&
    harness_image="registry.gitlab.com/open-arsenal/ams-gra/hello-world-sk/test/la-cal-harness@$expected" &&
    podman pull "$harness_image" &&
    podman image inspect "$harness_image" > "$tmp/harness-inspect.json" &&
    "${py[@]}" harness "$tmp/harness-inspect.json" &&
    podman run --rm --network none "$harness_image" sha256sum \
        /opt/harness/spec/002.5.0/UCI_MessageDefinitions_v2_5_0.xsd \
        /opt/harness/spec/002.5.0/UCI_SecurityMarkings_v2_5_0.xsd > "$ev/harness-schema.sha256" &&
    "${py[@]}" schema "$ev/harness-schema.sha256"
}

harness_on() {
    local network=$1
    shift
    podman run -i --rm --network "$network" --userns=host \
        -v "$source_dir/config/harness.yaml:/harness/config/sleet.yaml:ro" \
        -v "$tmp/harness-output:/evidence:rw" -e LACAL_TARGET_URL=ws://sleet:9000 \
        -e LACAL_CONFIG=/harness/config/sleet.yaml "$harness_image" "$@"
}

[[ $(podman info --format '{{.Host.Security.Rootless}}:{{.Host.Arch}}') == "true:$QUAL_ARCH" && $(id -u) != 0 ]]
case "$QUAL_ARCH:$(uname -m):$RUNNER_ARCH:$RUNNER_OS" in
    amd64:x86_64:X64:Linux|arm64:aarch64:ARM64:Linux) ;;
    *) echo 'Native runner mismatch'; exit 1 ;;
esac
python3 "$ci/scripts/provenance.py" check "$ctl" "$source_dir"
builder=$(image_id builder)
runtime=$(image_id runtime)
record builder_identity "${py[@]}" inspect-pull builder "$ev/builder.pulled.json" "$builder" "$native"
record runtime_identity "${py[@]}" inspect-pull runtime "$ev/runtime.pulled.json" "$runtime" "$native"
record builder_rust builder_rust
negative=0
podman run --rm --pull=never --network none "$runtime" --health-check > "$ev/logs/health-negative.log" 2>&1 || negative=$?
record health_negative test "$negative" -eq 1
record harness_image harness_setup
"${py[@]}" harness-config "$source_dir" "$tmp/harness-server.toml"
mkdir "$tmp/harness-output"
podman unshare chown 1000:1000 "$tmp/harness-output"
record harness_inventory harness_on none python - < "$ci/scripts/harness_inventory.py"
cp "$ev/logs/harness_inventory.log" "$ev/harness.inventory.json"
# Rootless Netavark DNS provides the broker alias. No ports are published.
podman network create sleet-qualification
record broker_start podman run -d --pull=never --name sleet-broker --network sleet-qualification --network-alias sleet \
    --userns=host \
    -v "$tmp/harness-server.toml:/opt/sleet/config/harness-server.toml:ro" \
    -v "$source_dir/config/harness-services.d:/opt/sleet/config/harness-services.d:ro" \
    "$runtime" /opt/sleet/config/harness-server.toml
record readiness broker_ready
record preflight harness_on sleet-qualification python -m la_cal_harness.preflight --config /harness/config/sleet.yaml --url ws://sleet:9000 || :
record exhaustive harness_on sleet-qualification pytest /harness/tests/cert/ -c /harness/pyproject.toml -v -rs \
    --validation-tier exhaustive --junitxml=/evidence/junit.xml \
    --validation-report=/evidence/validation.json --validation-failures=/evidence/validation-failures.json || :
podman unshare chown -R 0:0 "$tmp/harness-output"
cp -a "$tmp/harness-output/." "$ev/"
record final_source python3 "$ci/scripts/provenance.py" check "$ctl" "$source_dir"
"${py[@]}" finish-pull