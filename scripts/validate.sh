#!/usr/bin/env bash
set -uo pipefail
output=/evidence
bad=0
[[ $# == 4 || ( $# == 5 && $5 == nonpublishing ) ]] || exit 2
rust=$1 audit_version=$2 deny_version=$3 about_version=$4
run() {
    local name=$1 code=0 status
    shift
    printf '\n::group::%s (inside builder)\n' "$name"
    "$@" 2>&1 | tee "$output/logs/$name.log"
    status=("${PIPESTATUS[@]}")
    code=${status[0]}
    if ((status[1] != 0 && code == 0)); then code=${status[1]}; fi
    printf '%s\n' "$code" > "$output/results/$name" || exit 1
    printf 'exit=%s\n::endgroup::\n' "$code"
    if ((code != 0)); then bad=1; fi
}
builder_environment() {
    id && cat /proc/self/uid_map /proc/self/gid_map &&
        test "$PWD" = /workspace && test -w /workspace && test -w /evidence &&
        test "$(id -u)" = 0 && test -x /build/target/release/sleet &&
        test -s "$SLEET_SCHEMA_PATH" && git rev-parse HEAD
}
versions() {
    git --version && make --version && python3 --version && rustc -Vv && cargo -V && \
        cargo fmt --version && cargo clippy --version && cargo audit --version && cargo deny --version && cargo about --version && \
        [[ $(rustc -V) == "rustc $rust "* && $(cargo audit --version) == "cargo-audit-audit $audit_version" && \
           $(cargo deny --version) == "cargo-deny $deny_version" && $(cargo about --version) == "cargo-about $about_version" ]]
}
audit_databases() {
    local p found_audit=0 found_deny=0
    for p in "$CARGO_HOME/advisory-db" "$CARGO_HOME"/advisory-dbs/*; do
        if [[ -d $p/.git ]]; then
            printf '%s ' "$p"
            git -C "$p" remote get-url origin && git -C "$p" log -1 --format='%H %cI' || return 1
            if [[ $p == "$CARGO_HOME/advisory-db" ]]; then found_audit=1; else found_deny=1; fi
        fi
    done
    [[ $found_audit == 1 && $found_deny == 1 ]]
}
run builder_environment builder_environment
if ((bad != 0)); then exit "$bad"; fi
run builder_tools versions
if [[ ${5:-} == nonpublishing ]]; then
    run locked_dependencies bash -c 'cargo fetch --locked && cargo metadata --frozen --format-version 1 >/dev/null'
fi
run fmt cargo fmt --all -- --check
run clippy cargo clippy --locked --workspace --all-targets -- -D warnings
run doc cargo doc --locked --workspace --no-deps --document-private-items
run generator python3 scripts/generate_uci_types.py --schema "$SLEET_SCHEMA_PATH" --self-test
run build cargo build --locked --workspace
run test cargo test --locked --workspace
run gate make gate CONTAINER=0
# Direct exits are authoritative, irrespective of Makefile's || true.
run audit cargo audit
if [[ ${5:-} == nonpublishing ]]; then
    # With cargo-deny 0.20.2 --config is a top-level option.
    run deny cargo deny --config .cargo/deny.toml check
else
    run deny cargo deny check --config .cargo/deny.toml
fi
run advisory_db audit_databases
run licenses make licenses CONTAINER=0
run license_artifact bash -c 'test -s THIRD_PARTY_LICENSES.html && cp THIRD_PARTY_LICENSES.html /evidence/'
run all_features_clippy cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
run all_features_test cargo test --locked --workspace --all-features
exit "$bad"