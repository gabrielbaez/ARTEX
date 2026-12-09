#!/usr/bin/env bash
# Atomically rotate ARTEX's jwt.key and secret.key, re-encrypting database
# secrets at rest and invalidating all active web/API sessions.
#
# Usage:
#   scripts/rotate-secrets.sh [--key-dir DIR] [--dsn DSN] [--artex-bin PATH] [--files-only]
#
# Environment:
#   ARTEX_JWT_KEY_DIR  Key directory containing jwt.key and secret.key (default: ./keys)
#   ARTEX_PG_DSN       PostgreSQL DSN for atomic DB secret re-encryption & session invalidation
#   ARTEX_PG_HOST/PORT/USER/PASSWORD/DBNAME/SSLMODE
#                      The same, as parts (what docker-compose.yml sets in the artex
#                      container); with neither, the config file's database section.
#   ARTEX_BIN          Path to the artex binary (default: auto-detected or `go run ./cmd/artex`)
#
# Guarantees:
#   1. Tightens KEY_DIR to 0700 and creates staged keys with umask 077 (0600).
#   2. Unless --files-only is given, decrypts all encrypted DB columns with the
#      old secret.key, re-encrypts them with the new secret.key, and increments
#      auth.password_version in ONE atomic PostgreSQL transaction BEFORE moving
#      the new secret.key into place. The database is found the way artex finds
#      it; when none is configured, or the transaction fails, the script stops
#      and neither key file is replaced. It never rotates the key files without
#      the database unless --files-only says so (a database sealed with the old
#      key would not open again). It also refuses when ARTEX_SECRET_KEY is set:
#      artex then ignores secret.key, so rotate that value instead.
#   3. Replaces jwt.key and secret.key via POSIX atomic rename (mv within KEY_DIR).
#   4. Invalidates every existing JWT session (new signing key + bumped auth.password_version).
#      Restart the artex server process/container after rotation so it reloads jwt.key & secret.key.
set -euo pipefail
umask 077

KEY_DIR="${ARTEX_JWT_KEY_DIR:-./keys}"
DSN="${ARTEX_PG_DSN:-}"
ARTEX_BIN="${ARTEX_BIN:-}"
FILES_ONLY=0

usage() {
  sed -n '2,28p' "$0" | sed 's/^# \{0,1\}//'
}

while [ $# -gt 0 ]; do
  case "$1" in
    --key-dir)    KEY_DIR="$2"; shift 2 ;;
    --dsn)        DSN="$2"; shift 2 ;;
    --artex-bin)  ARTEX_BIN="$2"; shift 2 ;;
    --files-only) FILES_ONLY=1; shift ;;
    -h|--help)    usage; exit 0 ;;
    *) echo "rotate-secrets.sh: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

mkdir -p "$KEY_DIR"
chmod 0700 "$KEY_DIR"

JWT_PATH="$KEY_DIR/jwt.key"
SECRET_PATH="$KEY_DIR/secret.key"
TMP_JWT="$KEY_DIR/.jwt.key.new.$$"
TMP_SECRET="$KEY_DIR/.secret.key.new.$$"

cleanup() {
  rm -f "$TMP_JWT" "$TMP_SECRET"
}
trap cleanup EXIT

gen_jwt_key() {
  # 32 bytes hex = 64 alphanumeric chars (satisfies loadOrCreateJWTKey >= 32 bytes)
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 32
  else
    python3 -c 'import secrets; print(secrets.token_hex(32))'
  fi
}

gen_secret_key() {
  # 32 random bytes base64-encoded (matches db.ParseSecretKey / loadSecretKey)
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -base64 32
  else
    python3 -c 'import base64, os; print(base64.b64encode(os.urandom(32)).decode("ascii"))'
  fi
}

# Stage new keys in the same directory as targets so rename(2) is atomic.
gen_jwt_key > "$TMP_JWT"
chmod 0600 "$TMP_JWT"

gen_secret_key > "$TMP_SECRET"
chmod 0600 "$TMP_SECRET"

# Re-encrypt DB secrets and invalidate active sessions BEFORE replacing secret.key on disk.
# Any failure here (no database configured, unreachable, wrong key) stops the
# script through set -e, with both key files untouched.
if [ "$FILES_ONLY" -eq 0 ]; then
  if [ -n "${ARTEX_SECRET_KEY:-}" ]; then
    echo "rotate-secrets.sh: ARTEX_SECRET_KEY is set, so artex ignores $SECRET_PATH and rotating it would leave the database sealed with a key nobody uses. Change ARTEX_SECRET_KEY instead, or pass --files-only to rotate jwt.key alone." >&2
    exit 1
  fi
  if [ -f "$SECRET_PATH" ]; then
    OLD_SECRET_FOR_DB="$SECRET_PATH"
  else
    # First-time DB with no prior secret.key file: pass staged key as both old/new
    # so backfill/session invalidation still runs atomically.
    OLD_SECRET_FOR_DB="$TMP_SECRET"
  fi
  if [ -n "$DSN" ]; then
    export ARTEX_PG_DSN="$DSN"
  fi
  if [ -n "$ARTEX_BIN" ]; then
    "$ARTEX_BIN" -rotate-secrets -rotate-old-secret-file "$OLD_SECRET_FOR_DB" -rotate-new-secret-file "$TMP_SECRET"
  elif command -v artex >/dev/null 2>&1; then
    artex -rotate-secrets -rotate-old-secret-file "$OLD_SECRET_FOR_DB" -rotate-new-secret-file "$TMP_SECRET"
  else
    REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
    (cd "$REPO_ROOT" && go run ./cmd/artex -rotate-secrets -rotate-old-secret-file "$OLD_SECRET_FOR_DB" -rotate-new-secret-file "$TMP_SECRET")
  fi
else
  echo "[rotate-secrets] WARN: --files-only: the database is not touched. If PostgreSQL holds enc:v1:* rows sealed with the old secret.key, artex will not start with the new one." >&2
fi

# Atomic POSIX rename into place; sync directory metadata if python3 is available.
mv -f "$TMP_SECRET" "$SECRET_PATH"
mv -f "$TMP_JWT" "$JWT_PATH"
chmod 0600 "$SECRET_PATH" "$JWT_PATH"
chmod 0700 "$KEY_DIR"

if command -v python3 >/dev/null 2>&1; then
  python3 - "$KEY_DIR" <<'PY'
import os, sys
fd = os.open(sys.argv[1], os.O_RDONLY)
try:
    os.fsync(fd)
finally:
    os.close(fd)
PY
fi

echo "[rotate-secrets] rotated $JWT_PATH and $SECRET_PATH (mode 0600 in 0700 dir)."
echo "[rotate-secrets] all existing JWT sessions are invalidated; restart ARTEX to load the new keys."
