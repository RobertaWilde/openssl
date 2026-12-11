#!/usr/bin/env bash
set -euo pipefail

root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
build_dir="${BUILD_DIR:-$root_dir/build-uid82184}"

if [[ ! -f "$build_dir/Makefile" ]]; then
    echo "Configured build directory not found: $build_dir" >&2
    echo "Run Configure and make first, or set BUILD_DIR." >&2
    exit 1
fi

cd "$build_dir"
make test TESTS='test_evp_skey test_evp_skey_failover'
make doc-nits

for iteration in $(seq 1 100); do
    OPENSSL_MODULES="$build_dir/providers" \
        ./test/evp_skey_failover_test >/dev/null
done

echo "SKEY failover checks passed, including 100 stress iterations."
