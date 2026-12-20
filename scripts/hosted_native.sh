#!/usr/bin/env bash
# Only the manual workflow calls this driver. The target runner is disposable.
set -Eeuo pipefail
umask 022
: "${QUAL_ARCH:?}" "${REQUESTED_SHA:?}" "${RUNNER_TEMP:?}" "${EVIDENCE_EXPORT:?}"
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
tmp=$(mktemp -d "$RUNNER_TEMP/sleet-hosted.XXXXXXXX")
export SLEET_LOCAL_ISOLATED_STORE=$tmp/graph
export SLEET_ISOLATED_RUNROOT=$tmp/run
export CONTAINERS_CONF_OVERRIDE=$tmp/containers.conf
export REGISTRY_AUTH_FILE=$tmp/auth.json
export DOCKER_CONFIG=$tmp/docker
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 GIT_TERMINAL_PROMPT=0
export NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost
export TMPDIR=$tmp/scratch
unset CONTAINER_HOST CONTAINER_CONNECTION DOCKER_HOST CONTAINERS_REGISTRIES_CONF BUILDAH_ISOLATION
mkdir "$DOCKER_CONFIG" "$TMPDIR" "$tmp/bin"
mkdir "$tmp/networks"
printf '{"auths":{}}\n' > "$REGISTRY_AUTH_FILE"
cat > "$CONTAINERS_CONF_OVERRIDE" <<EOF
[network]
network_backend = "netavark"
network_config_dir = "$tmp/networks"
default_rootless_network_cmd = "slirp4netns"
EOF

prepare=125 native=125 security=125 lifecycle=125
finish() {
    local rc=$? stages cleanup=125
    set +e
    # Do not reset or operate on any other store, even if store preflight failed.
    if [[ -e $tmp/host.json ]]; then
        podman system reset --force > /dev/null 2>&1
        cleanup=$?
    fi
    stages=$(printf '{"prepare":%s,"native":%s,"security":%s,"lifecycle":%s,"cleanup":%s}' "$prepare" "$native" "$security" "$lifecycle" "$cleanup")
    python3 scripts/hosted.py export "$QUAL_ARCH" "$EVIDENCE_EXPORT" "$stages" "$tmp/host.json" || rc=1
    if [[ $prepare:$native:$security:$lifecycle:$cleanup != 0:0:0:0:0 ]]; then rc=1; fi
    rm -rf -- "$tmp" || rc=1
    exit "$rc"
}
trap finish EXIT

for cmd in podman buildah slirp4netns newuidmap newgidmap netavark aardvark-dns; do
    if ! command -v "$cmd" >/dev/null && [[ ! -x /usr/lib/podman/$cmd && ! -x /usr/libexec/podman/$cmd ]]; then
        echo "Missing rootless container prerequisite: $cmd" >&2
        exit 1
    fi
done
export SLEET_REAL_PODMAN=$(command -v podman)
# Rootless Podman may override roots from storage.conf. Pass both explicitly.
cat > "$tmp/bin/podman" <<'EOF'
#!/usr/bin/env bash
exec "$SLEET_REAL_PODMAN" --storage-driver overlay --root "$SLEET_LOCAL_ISOLATED_STORE" --runroot "$SLEET_ISOLATED_RUNROOT" "$@"
EOF
chmod 755 "$tmp/bin/podman"
export PATH="$tmp/bin:$PATH"
python3 scripts/hosted.py native-host "$QUAL_ARCH" "$tmp/preflight.json"
# Init/net operations never target the host's default engine. This also
# verifies subordinate ID mapping before any fetched code can execute.
podman unshare true
mv "$tmp/preflight.json" "$tmp/host.json"
python3 scripts/hosted.py prepare "$REQUESTED_SHA"
prepare=0

python3 scripts/hosted.py preload-refs "$QUAL_ARCH" > "$tmp/refs"
while IFS= read -r ref; do podman pull "$ref"; done < "$tmp/refs"
native=0
bash scripts/native.sh || native=$?
security=0
bash scripts/security.sh nonpublishing || security=$?

# Run lifecycle diagnostics if the runtime seal exists; the full native result
# (including Rustdoc, audit, RPM and image scans) is still mandatory for acceptance.
if [[ -s evidence/runtime.lifecycle-input.json ]]; then
    config=$(python3 -c 'import json; print(json.load(open("evidence/runtime.lifecycle-input.json"))["runtime_config_id"])')
    lifecycle=0
    bash scripts/local_lifecycle.sh "$QUAL_ARCH" source evidence "$config" lifecycle controller/controller.json || lifecycle=$?
fi