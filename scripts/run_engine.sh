#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# Start the FlowForge engine natively.
#
#   ./scripts/run_engine.sh            # release build (default)
#   ./scripts/run_engine.sh --debug    # unoptimised, for fast recompile loops
#
# WHY RELEASE BY DEFAULT: an unoptimised build of the engine is roughly 3-10x
# slower on the hot path (SQLx row decoding, serde, AES-GCM, HMAC). In practice
# a `cargo run` debug binary pushes the reference flow to 250-450ms and makes
# the 250ms acceptance criterion flap, while the release binary reliably sits at
# ~35ms. If you want to iterate on code, use --debug, but do not read the latency
# numbers from it.
#
# Requires rustup + a linker (MinGW on Windows / MSVC or gcc elsewhere).
# On Windows, MinGW lives at C:/tools/mingw64 in this workspace's local setup.
# ---------------------------------------------------------------------------
set -euo pipefail

PROFILE="release"
CARGO_FLAGS=("--release")
for arg in "$@"; do
  case "$arg" in
    --debug) PROFILE="debug"; CARGO_FLAGS=() ;;
    *) echo "unknown argument: $arg" >&2; exit 2 ;;
  esac
done

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

export PATH="$HOME/.cargo/bin:$PATH"
# Portable MinGW-w64 installed during setup (Windows only).
[[ -d /c/tools/mingw64/bin ]] && export PATH="/c/tools/mingw64/bin:$PATH"

cd "$ROOT/backend/api-engine"

if [[ ! -f "$ROOT/.env" ]]; then
  echo "missing .env — run ./scripts/init_local.sh first" >&2
  exit 1
fi

# Export .env so cargo run inherits it (dotenvy also reads it, but this keeps
# the shell consistent for one-off commands).
set -a
# shellcheck disable=SC1091
source "$ROOT/.env"
set +a

echo "==> cargo run ${CARGO_FLAGS[*]:-} --bin flowforge-api  [$PROFILE] (Ctrl+C to stop)"
exec cargo run "${CARGO_FLAGS[@]:-}" --bin flowforge-api
