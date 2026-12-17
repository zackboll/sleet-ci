#!/usr/bin/env bash
# Run on a disposable GitHub-hosted runner, never on a development workstation.
set -Eeuo pipefail

: "${QUAL_ARCH:?}" "${RUNNER_TEMP:?}" "${RUNNER_OS:?}" "${RUNNER_ARCH:?}"
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
ci=$PWD
source_dir=$ci/source
ev=$ci/evidence
ctl=$ci/controller/controller.json
tmp=$(mktemp -d "$RUNNER_TEMP/sleet.XXXXXXXX")
mkdir -p "$ev/results" "$ev/logs"
registry_image=docker.io/library/registry@sha256:6c5666b861f3505b116bb9aa9b25175e71210414bd010d92035ff64018f9457e
registry=127.0.0.1:5500
builder=localhost/sleet-ci/builder:qualified
runtime=localhost/sleet-ci/runtime:qualified
schema_path=/opt/sleet/spec/002.5.0/UCI_MessageDefinitions_v2_5_0.xsd
py=(python3 "$ci/scripts/native_evidence.py" "$ctl" "$ev" "$QUAL_ARCH")

cleanup() {
    local status=$?
    set +e
    podman logs sleet-broker > "$ev/logs/broker.log" 2>&1 || :
    podman rm -f sleet-broker sleet-registry-qualification >/dev/null 2>&1 || :
    podman network rm sleet-qualification >/dev/null 2>&1 || :
    if [[ -d $tmp/harness-output ]]; then podman unshare chown -R 0:0 "$tmp/harness-output"; fi
    rm -rf -- "$tmp"
    disk after-cleanup
    exit "$status"
}

disk() {
    { printf '\n%s\n' "$1"; df -h "$RUNNER_TEMP" "$HOME"; podman system df; } >> "$ev/logs/disk.log" 2>&1
}

record() {
    local name=$1 code=0
    shift
    printf '::group::%s\n' "$name"
    "$@" > "$ev/logs/$name.log" 2>&1 || code=$?
    printf '%s\n' "$code" > "$ev/results/$name"
    printf 'exit=%s; see artifact logs/%s.log\n::endgroup::\n' "$code" "$name"
    return "$code"
}

wait_http() {
    local i
    for ((i=0; i<45; i++)); do
        if curl -fsS --max-time 2 "http://$registry/v2/"; then return; fi
        sleep 2
    done
    return 1
}

registry_up() {
    podman run --detach --rm --name sleet-registry-qualification \
        -e REGISTRY_STORAGE_FILESYSTEM_ROOTDIRECTORY=/var/lib/registry \
        -v "$tmp/registry:/var/lib/registry" \
        -p "$registry:5000" "$registry_image" && wait_http
}

registry_blob() {
    local kind=$1 image=$2 url="http://$registry/v2/sleet/$1"
    podman push --digestfile "$tmp/$kind.digest" --tls-verify=false --format v2s2 \
        "$image" "docker://$registry/sleet/$kind:qualification" &&
    curl -fsS --max-time 60 -H 'Accept: application/vnd.docker.distribution.manifest.v2+json' \
        "$url/manifests/$(cat "$tmp/$kind.digest")" > "$ev/$kind.manifest.json" &&
    curl -fsS --max-time 60 "$url/blobs/$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["config"]["digest"])' "$ev/$kind.manifest.json")" \
        > "$ev/$kind.config.json" &&
    podman pull --tls-verify=false "$registry/sleet/$kind@$(cat "$tmp/$kind.digest")" &&
    podman image inspect "$registry/sleet/$kind@$(cat "$tmp/$kind.digest")" > "$tmp/$kind.pulled.json" &&
    "${py[@]}" image "$kind" "$(cat "$tmp/$kind.digest")" "$image" "$tmp/registry" "$tmp/$kind.pulled.json"
}

sbom() {
    local kind=$1 ref="$registry/sleet/$1@$(cat "$tmp/$1.digest")"
    SYFT_CHECK_FOR_APP_UPDATE=false SYFT_REGISTRY_INSECURE_USE_HTTP=true \
        syft "registry:$ref" -o cyclonedx-json@1.6 > "$ev/$kind.cdx.json" &&
    cyclonedx validate --input-file "$ev/$kind.cdx.json" --input-format json \
        --input-version v1_6 --fail-on-errors && "${py[@]}" sbom "$kind"
}

runtime_scan() {
    local code=0
    trivy --cache-dir "$tmp/trivy" image --image-src remote --insecure --scanners vuln \
        --severity HIGH,CRITICAL --exit-code 1 --timeout 12m --format json \
        --output "$ev/container-scan.json" "$registry/sleet/runtime@$(cat "$tmp/runtime.digest")" || code=$?
    trivy --cache-dir "$tmp/trivy" version --format json > "$ev/trivy-db.json" || return
    return "$code"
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
    podman run --rm --network none "$harness_image" python -m la_cal_harness.preflight --help &&
    podman run --rm --network none "$harness_image" sha256sum \
        /opt/harness/spec/002.5.0/UCI_MessageDefinitions_v2_5_0.xsd \
        /opt/harness/spec/002.5.0/UCI_SecurityMarkings_v2_5_0.xsd > "$tmp/harness-schema.sha256" &&
    "${py[@]}" schema "$tmp/harness-schema.sha256"
}

harness_on() {
    local network=$1
    shift
    podman run -i --rm --network "$network" --userns=host \
        -v "$source_dir/config/harness.yaml:/harness/config/sleet.yaml:ro" \
        -v "$tmp/harness-output:/evidence:rw" -e LACAL_TARGET_URL=ws://sleet:9000 \
        -e LACAL_CONFIG=/harness/config/sleet.yaml "$harness_image" "$@"
}

tools() {
    local machine flags name
    machine=$(uname -m)
    case "$QUAL_ARCH:$machine:$RUNNER_ARCH:$RUNNER_OS:$(podman info --format '{{.Host.Arch}}')" in
        amd64:x86_64:X64:Linux:amd64|arm64:aarch64:ARM64:Linux:arm64) ;;
        *) printf 'Native architecture mismatch\n'; return 1 ;;
    esac
    hostnamectl || :
    uname -a
    cat /etc/os-release
    git --version && python3 --version && make --version && podman version && buildah --version && curl --version || return
    podman info --format 'rootless={{.Host.Security.Rootless}} runtime={{.Host.OCIRuntime.Name}}' &&
        podman unshare cat /proc/self/uid_map /proc/self/gid_map || return
    id
    for name in trivy syft cyclonedx; do "$name" --version || return; done
    printf 'runner_arch=%s\nmachine=%s\n' "$RUNNER_ARCH" "$machine"
    flags=$(podman run --rm --network none --entrypoint /bin/sh "$registry_image" -c 'uname -m') || return
    [[ $flags == "$machine" ]]
}

trap cleanup EXIT
disk initial
python3 "$ci/scripts/provenance.py" check "$ctl" "$source_dir"
"${py[@]}" init
python3 "$ci/scripts/tools.py" --directory "$tmp/bin" syft trivy cyclonedx
export PATH="$tmp/bin:$PATH"
record native tools
record source_contract "${py[@]}" source "$source_dir"
record builder_build podman build --layers=false --format docker --target builder -t "$builder" \
    -f "$source_dir/Containerfile" "$source_dir"
disk builder-built
podman image inspect "$builder" > "$tmp/builder-inspect.json"
"${py[@]}" inspect builder "$tmp/builder-inspect.json"

validation=(podman run -i --rm --userns=host --user 0:0 --entrypoint /bin/bash
    -v "$source_dir:/workspace:rw" -v "$ev:/evidence:rw"
    -w /workspace -e 'RUSTDOCFLAGS=-D warnings' -e CARGO_INCREMENTAL=0
    -e CARGO_PROFILE_DEV_DEBUG=0 -e CARGO_PROFILE_TEST_DEBUG=0 -e CARGO_BUILD_JOBS=3
    "$builder")
# A single container retains Cargo caches and its real audit DB worktrees.
[[ $(podman info --format '{{.Host.Security.Rootless}}') == true && $(id -u) != 0 ]]
record validate "${validation[@]}" -s < "$ci/scripts/validate.sh" || :
record tracked_unchanged python3 "$ci/scripts/provenance.py" check "$ctl" "$source_dir"
disk after-validation
# Free only disposable output created by validation; never remove runner software.
rm -rf -- "$source_dir/target"

# Build for diagnostics even when strict source checks fail; the final verdict never treats it as qualified.
record runtime_build podman build --layers=false --format docker --target runtime \
    --build-arg BUILDER_PREFIX=localhost/sleet-ci/ --build-arg BUILDER_TAG=:qualified \
    -t "$runtime" -f "$source_dir/Containerfile" "$source_dir"
podman image inspect "$runtime" > "$ev/runtime.podman-inspect.json"
record runtime_inspect "${py[@]}" inspect runtime "$ev/runtime.podman-inspect.json"
podman run --rm --network none "$runtime" --health-check > "$ev/logs/health-negative.log" 2>&1 && negative=0 || negative=$?
record health_negative test "$negative" -eq 1

for kind in builder runtime; do
    mkdir "$tmp/registry"
    record "${kind}_transport" registry_up
    image=$builder; if [[ $kind == runtime ]]; then image=$runtime; fi
    record "${kind}_manifest" registry_blob "$kind" "$image"
    record "${kind}_sbom" sbom "$kind" || :
    if [[ $kind == runtime ]]; then record container_scan runtime_scan || :; fi
    podman rm -f sleet-registry-qualification
    rm -rf -- "$tmp/registry"
    disk "after-$kind-catalog"
done
runtime="$registry/sleet/runtime@$(cat "$tmp/runtime.digest")"

record harness_image harness_setup
"${py[@]}" harness-config "$source_dir" "$tmp/harness-server.toml"
mkdir "$tmp/harness-output"
podman unshare chown 1000:1000 "$tmp/harness-output"
record harness_inventory harness_on none python - < "$ci/scripts/harness_inventory.py"
cp "$ev/logs/harness_inventory.log" "$ev/harness.inventory.json"
# The source config names ./config/harness-services.d relative to /opt/sleet.
podman network create --internal sleet-qualification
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
"${py[@]}" finish