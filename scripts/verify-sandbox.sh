#!/usr/bin/env bash
# Reproducible headless verification for the Linux agent sandbox.
#
# Usage:
#   scripts/verify-sandbox.sh [--proxy] [--fetch] [--smoke]
#
# --proxy   Accept the sandbox TLS-intercepting CA for fetch/OCI tests.
#           Artifact SHA-256 and OCI digest checks remain mandatory.
# --fetch   Download pinned kernel/rootfs artifacts before running tests.
# --smoke   Boot the cached guest and run `uname -a` after the test gates.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

export PATH="$HOME/.cargo/bin:$PATH"
export UV_LINK_MODE="${UV_LINK_MODE:-copy}"
export TEST_THREADS="${TEST_THREADS:-2}"

proxy=0
fetch=0
smoke=0

for arg in "$@"; do
  case "$arg" in
    --proxy) proxy=1 ;;
    --fetch) fetch=1 ;;
    --smoke) smoke=1 ;;
    -h|--help)
      sed -n '2,12p' "$0"
      exit 0
      ;;
    *)
      echo "unknown argument: $arg" >&2
      exit 2
      ;;
  esac
done

if (( proxy )); then
  export NONKERNEL_RS_TLS_INSECURE=1
fi

if (( fetch )); then
  cargo run --release --locked -- fetch
fi

cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --release --locked -- --test-threads="$TEST_THREADS"

(
  cd bindings/python
  uv run --frozen pytest -q
)

if (( smoke )); then
  cargo run --release --locked -- exec --offline -- uname -a
fi
