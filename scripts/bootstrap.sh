#!/usr/bin/env sh
# Atreyu v2.0.0 — macOS & Linux First-Time Bootstrap
set -eu

SCRIPT_PATH="$0"
SCRIPT_DIR=$(dirname -- "$SCRIPT_PATH")
cd "$SCRIPT_DIR/.."

echo "=== ATREYU v2.0.0 // MAC & LINUX BOOTSTRAP ==="

gen_hex_24() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 24
  else
    od -An -N24 -tx1 /dev/urandom | tr -d " \n"
  fi
}

gen_hex_32() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 32
  else
    od -An -N32 -tx1 /dev/urandom | tr -d " \n"
  fi
}

if [ ! -f ".env" ]; then
  PG_PASS=$(gen_hex_24)
  MASTER_KEY=$(gen_hex_32)
  BS_RAND=$(gen_hex_24)
  cat > .env <<EOF
POSTGRES_USER=atreyu
POSTGRES_PASSWORD=${PG_PASS}
POSTGRES_DB=atreyu
ATREYU_MASTER_KEY=${MASTER_KEY}
ATREYU_BOOTSTRAP_TOKEN=atreyu-init-${BS_RAND}
ATREYU_LISTEN_ADDR=:8787
EOF
  chmod 600 .env
  echo "[OK] Generated 256-bit CSPRNG secrets in .env (chmod 600)"
else
  echo "[OK] Existing .env preserved"
fi

mkdir -p certs
BUNDLE="certs/host-roots.bundle"
echo "# Atreyu Host Root CA Bundle" > "$BUNDLE"

OS_NAME=$(uname -s)
if [ "$OS_NAME" = "Darwin" ] && command -v security >/dev/null 2>&1; then
  security find-certificate -a -p /System/Library/Keychains/SystemRootCertificates.keychain >> "$BUNDLE" 2>/dev/null || true
  security find-certificate -a -p /Library/Keychains/System.keychain >> "$BUNDLE" 2>/dev/null || true
  echo "[OK] Exported macOS Keychain Root CAs -> $BUNDLE"
elif [ -f "/etc/ssl/certs/ca-certificates.crt" ]; then
  cat /etc/ssl/certs/ca-certificates.crt >> "$BUNDLE"
  echo "[OK] Exported Linux Root CAs (/etc/ssl/certs/ca-certificates.crt) -> $BUNDLE"
elif [ -f "/etc/pki/tls/certs/ca-bundle.crt" ]; then
  cat /etc/pki/tls/certs/ca-bundle.crt >> "$BUNDLE"
  echo "[OK] Exported RHEL/Fedora Root CAs (/etc/pki/tls/certs/ca-bundle.crt) -> $BUNDLE"
else
  echo "[OK] Initialized clean CA bundle -> $BUNDLE"
fi

echo ""
echo "[READY] Next steps:"
echo "  1. docker compose up -d --build"
echo "  2. grep ^ATREYU_BOOTSTRAP_TOKEN= .env"
echo "  3. Open http://127.0.0.1:8787 and initialize commander"
