#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# FlowForge local bootstrap (LOC-01).
#
#   ./scripts/init_local.sh
#
# Idempotent: safe to run repeatedly. Brings up containers, waits for health,
# applies the schema and seeds, and prints the credentials you need.
# ---------------------------------------------------------------------------
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
COMPOSE="$ROOT/infra/docker-compose.yml"
PG="flowforge-postgres"

say() { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }
ok()  { printf '  \033[0;32m✓\033[0m %s\n' "$*"; }

say "1/4 configuring .env"
if [[ ! -f "$ROOT/.env" ]]; then
  cp "$ROOT/.env.example" "$ROOT/.env"
  ok "created .env from .env.example"
else
  ok ".env already present"
fi

say "2/4 starting containers"
docker compose -f "$COMPOSE" up -d
ok "compose up issued"

say "3/4 waiting for healthy state"
for i in $(seq 1 60); do
  unhealthy=$(docker compose -f "$COMPOSE" ps --format '{{.Service}} {{.Health}}' \
    | awk '$2 != "" && $2 != "healthy" {print $1}')
  if [[ -z "$unhealthy" ]]; then
    ok "all healthy"
    break
  fi
  printf '\r  waiting on: %s   ' "$(echo "$unhealthy" | tr '\n' ' ')"
  sleep 2
  if [[ "$i" == "60" ]]; then
    echo
    echo "  timed out waiting for: $unhealthy" >&2
    docker compose -f "$COMPOSE" ps
    exit 1
  fi
done

say "4/4 applying schema + seed"
# Schema first; errors on re-run are expected for CREATE ... without IF NOT EXISTS.
if docker exec -i "$PG" psql -U flowforge -d flowforge -tAc \
    "SELECT to_regclass('public.tenants')" | grep -q tenants; then
  ok "schema already applied (skipping 0001_init.sql)"
else
  docker exec -i "$PG" psql -U flowforge -d flowforge -v ON_ERROR_STOP=1 \
    < "$ROOT/shared/migrations/0001_init.sql" >/dev/null
  ok "schema applied"
fi

python "$ROOT/scripts/gen_seed.py" > "$ROOT/infra/seed.sql" 2>/dev/null
docker exec -i "$PG" psql -U flowforge -d flowforge -v ON_ERROR_STOP=1 \
  < "$ROOT/infra/seed.sql" >/dev/null
ok "seed applied"

cat <<'EOF'

  ┌───────────────────── FlowForge local endpoints ─────────────────────┐
  │ API engine        http://127.0.0.1:8080/healthz                     │
  │ Web studio        http://127.0.0.1:5173                             │
  │ Mailpit (email)   http://127.0.0.1:8025                             │
  │ MinIO console     http://127.0.0.1:9001  (minioadmin/minioadmin)    │
  │ NATS monitoring   http://127.0.0.1:8222                             │
  │ Mock sink         http://127.0.0.1:8090                             │
  └─────────────────────────────────────────────────────────────────────┘

  Next:
    ./scripts/run_engine.sh          # start the Rust engine (release build)
    python scripts/smoke_test.py     # run LOC-01 .. LOC-06

  Tenant A API key : ff_local_tenant_a_5f3c9d1e7b2a4806
  Tenant B API key : ff_local_tenant_b_9a1b4c6d8e0f2735
  Webhook secret   : whsec_local_main_a_2c4e6f8a1b3d5f70
  Webhook          : POST http://127.0.0.1:8080/hooks/tenant-a/hook-main-a
EOF
