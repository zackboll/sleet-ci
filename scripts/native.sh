#!/usr/bin/env bash
# Run on a disposable native runner or in an explicitly isolated local Podman store.
set -Eeuo pipefail

: "${QUAL_ARCH:?}" "${RUNNER_TEMP:?}" "${RUNNER_OS:?}" "${RUNNER_ARCH:?}"
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
ci=$PWD
source_dir=$ci/source
ev=$ci/evidence
ctl=$ci/controller/controller.json
registry_image=docker.io/library/registry@sha256:6c5666b861f3505b116bb9aa9b25175e71210414bd010d92035ff64018f9457e
registry=127.0.0.1:5500
builder=localhost/sleet-ci/builder:qualified
runtime=localhost/sleet-ci/runtime:qualified
py=(python3 "$ci/scripts/native_evidence.py" "$ctl" "$ev" "$QUAL_ARCH")
builder_args=()
runtime_args=()
registry_owned=0

cleanup() {
    local status=$?
    set +e
    if ((registry_owned)); then podman rm -f sleet-registry-qualification >/dev/null 2>&1 || :; fi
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
        -p "$registry:5000" "$registry_image" || return
    registry_owned=1
    wait_http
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
    "${py[@]}" image "$kind" "$(cat "$tmp/$kind.digest")" "$image" "$tmp/registry" "$tmp/$kind.pulled.json" "$ci/transfer-$QUAL_ARCH"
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

tools() {
    local machine flags name
    machine=$(uname -m)
    case "$QUAL_ARCH:$machine:$RUNNER_ARCH:$RUNNER_OS:$(podman info --format '{{.Host.Arch}}')" in
        amd64:x86_64:X64:Linux:amd64|arm64:aarch64:ARM64:Linux:arm64) ;;
        *) printf 'Native architecture mismatch\n'; return 1 ;;
    esac
    if [[ $scope != hosted-nonpublishing ]]; then hostnamectl || :; uname -a; id; fi
    cat /etc/os-release
    git --version && python3 --version && make --version && podman version && buildah --version && curl --version || return
    podman info --format 'rootless={{.Host.Security.Rootless}} runtime={{.Host.OCIRuntime.Name}}' &&
        podman unshare cat /proc/self/uid_map /proc/self/gid_map || return
    for name in trivy syft cyclonedx; do "$name" --version || return; done
    printf 'runner_arch=%s\nmachine=%s\n' "$RUNNER_ARCH" "$machine"
    flags=$(podman run --rm --network none --entrypoint /bin/sh "$registry_image" -c 'uname -m') || return
    [[ $flags == "$machine" ]]
}

python3 "$ci/scripts/provenance.py" check "$ctl" "$source_dir"
scope=$(python3 - "$ctl" <<'PY'
import sys
sys.path.insert(0, "scripts")
from provenance import qualification_profile, read_json
ctl = read_json(sys.argv[1])
qualification_profile(ctl)
print(ctl.get("scope", "hosted"))
PY
)
if [[ $scope == local || $scope == hosted-nonpublishing ]]; then
    # Never mix archived records or a seal from another maintenance campaign.
    mkdir -- "$ev"
fi
mkdir -p "$ev/results" "$ev/logs"
tmp=$(mktemp -d "$RUNNER_TEMP/sleet.XXXXXXXX")
trap cleanup EXIT
disk initial
if [[ $scope == local || $scope == hosted-nonpublishing ]]; then
    # Names/port below are fixed. Do not use the development user's ordinary store.
    : "${SLEET_LOCAL_ISOLATED_STORE:?local native build requires a disposable Podman store}"
    [[ $(podman info --format '{{.Store.GraphRoot}}:{{.Host.Security.Rootless}}') == "$SLEET_LOCAL_ISOLATED_STORE:true" && $(id -u) != 0 ]]
    [[ $SLEET_LOCAL_ISOLATED_STORE == "$RUNNER_TEMP/"* ]]
    # Git does not record group-write bits; Containerfile COPY preserves them.
    for path in "$source_dir/config/container/server.toml" "$source_dir"/config/services.d/*.toml; do
        [[ $(stat -c '%a' "$path") == 644 ]] || { echo "Expected mode 0644 in detached source: $path" >&2; exit 1; }
    done
    [[ ! -e $ev/base-images.json ]]
    record base_images "${py[@]}" base-images
    base_refs=$("${py[@]}" base-refs)
    read -r builder_base micro_base _ <<< "$base_refs"
    builder_args=(--pull=never --build-arg "BUILD_IMAGE=$builder_base")
    runtime_args=(--pull=never --build-arg "RUNTIME_IMAGE=$micro_base")
fi
"${py[@]}" init
python3 "$ci/scripts/tools.py" --directory "$tmp/bin" syft trivy cyclonedx
export PATH="$tmp/bin:$PATH"
record native tools
record source_contract "${py[@]}" source "$source_dir"
cp "$source_dir/LICENSE" "$ev/Sleet-LICENSE"
cp "$source_dir/LICENSES/uci-schema/LICENSE" "$ev/UCI-LICENSE"
label=(--label org.opencontainers.image.source=https://github.com/zackboll/sleet-ci)
record builder_build podman build --layers=false --format docker "${label[@]}" "${builder_args[@]}" --target builder -t "$builder" \
    -f "$source_dir/Containerfile" "$source_dir"
disk builder-built
podman image inspect "$builder" > "$tmp/builder-inspect.json"
if [[ $scope == hosted-nonpublishing ]]; then
    record builder_inspect "${py[@]}" inspect builder "$tmp/builder-inspect.json"
else
    "${py[@]}" inspect builder "$tmp/builder-inspect.json"
fi

validation=(podman run -i --rm --userns=host --user 0:0 --entrypoint /bin/bash
    -v "$source_dir:/workspace:rw" -v "$ev:/evidence:rw"
    -w /workspace -e 'RUSTDOCFLAGS=-D warnings' -e CARGO_INCREMENTAL=0
    -e CARGO_PROFILE_DEV_DEBUG=0 -e CARGO_PROFILE_TEST_DEBUG=0 -e CARGO_BUILD_JOBS=3
    "$builder")
# A single container retains Cargo caches and its real audit DB worktrees.
[[ $(podman info --format '{{.Host.Security.Rootless}}') == true && $(id -u) != 0 ]]
pins=$("${py[@]}" builder-tools)
read -r -a versions <<< "$pins"
if [[ $scope == hosted-nonpublishing ]]; then versions+=(nonpublishing); fi
record validate "${validation[@]}" -s -- "${versions[@]}" < "$ci/scripts/validate.sh" || :
record tracked_unchanged python3 "$ci/scripts/provenance.py" check "$ctl" "$source_dir"
disk after-validation
# Free only disposable output created by validation; never remove runner software.
rm -rf -- "$source_dir/target"

# Build for diagnostics even when strict source checks fail; the final verdict never treats it as qualified.
record runtime_build podman build --layers=false --format docker "${label[@]}" "${runtime_args[@]}" --target runtime \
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
    if [[ $kind == runtime ]]; then
        record container_scan runtime_scan || :
        record runtime_rpms "${py[@]}" runtime-rpms || :
    fi
    podman rm -f sleet-registry-qualification
    registry_owned=0
    rm -rf -- "$tmp/registry"
    disk "after-$kind-catalog"
done
record final_source python3 "$ci/scripts/provenance.py" check "$ctl" "$source_dir"
if [[ $scope == local || $scope == hosted-nonpublishing ]]; then
    # Keep diagnostic evidence even when the full native result is a failure.
    record lifecycle_input "${py[@]}" seal-lifecycle-input || :
fi
"${py[@]}" finish