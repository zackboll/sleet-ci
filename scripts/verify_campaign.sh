#!/usr/bin/env bash
set -euo pipefail
mkdir -p verdict
{
    for name in package-preflight controller native-amd64 native-arm64 security shared pulled-amd64 pulled-arm64; do
        if [[ -d "aggregate/$name-${ATTEMPT:?}" ]]; then
            mv -- "aggregate/$name-$ATTEMPT" "aggregate/$name"
        fi
    done
    statuses=("${PACKAGE_RESULT:-missing}" "${RESOLVE_RESULT:-missing}" "${NATIVE_RESULT:-missing}"
              "${SECURITY_RESULT:-missing}" "${PUBLISH_RESULT:-missing}" "${PULL_RESULT:-missing}")
    printf 'Mandatory jobs: package=%s resolve=%s native=%s security=%s publish=%s pull=%s\n' "${statuses[@]}"
    python3 scripts/verdict.py aggregate verdict "${statuses[@]}" \
        --standalone-run="${PACKAGE_PREFLIGHT_RUN:-}" --download-result="${DOWNLOAD_RESULT:-missing}"
} 2>&1 | tee verdict/verification.log