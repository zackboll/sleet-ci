#!/usr/bin/env bash
set -euo pipefail
mkdir -p verdict
{
    for name in controller native-amd64 native-arm64 security shared pulled-amd64 pulled-arm64; do
        if [[ -d "aggregate/$name-${ATTEMPT:?}" ]]; then
            mv -- "aggregate/$name-$ATTEMPT" "aggregate/$name"
        fi
    done
    printf 'Mandatory jobs: resolve=%s native=%s security=%s publish=%s pull=%s\n' \
        "${RESOLVE_RESULT:?}" "${NATIVE_RESULT:?}" "${SECURITY_RESULT:?}" "${PUBLISH_RESULT:?}" "${PULL_RESULT:?}"
    python3 scripts/verdict.py aggregate verdict "$RESOLVE_RESULT" "$NATIVE_RESULT" "$SECURITY_RESULT" "$PUBLISH_RESULT" "$PULL_RESULT"
} 2>&1 | tee verdict/verification.log