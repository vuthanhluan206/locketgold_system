#!/usr/bin/env bash
set -euo pipefail

# Generates a scoped Research Lab Root CA and Leaf TLS certificate using OpenSSL.
# Strictly refuses invalid hostnames and third-party production domains.

LAB_DOMAIN="${1:-${LAB_DOMAIN:-mock.lab.vuthanhluan.bond}}"
CLEAN_DOMAIN="$(printf '%s' "$LAB_DOMAIN" | tr '[:upper:]' '[:lower:]' | sed 's/\.$//')"

if ! printf '%s' "$CLEAN_DOMAIN" | grep -Eq '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$'; then
  echo "ERROR: Invalid hostname: $CLEAN_DOMAIN" >&2
  exit 1
fi

case "$CLEAN_DOMAIN" in
  *revenuecat.com|*locketcamera.com|*locket.camera|*locket.cam|*googleapis.com|*adsbynimbus.com|*nodns.vn|*apple.com)
    echo "ERROR: Refusing to issue Lab CA/Leaf for blocked third-party domain: $CLEAN_DOMAIN" >&2
    exit 1
    ;;
esac

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MVP_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
PUB_DIR="$MVP_DIR/certs/public"
PRIV_DIR="$MVP_DIR/certs/private"

mkdir -p "$PUB_DIR" "$PRIV_DIR"
chmod 0755 "$PUB_DIR"
chmod 0700 "$PRIV_DIR"

TMP_CNF="$(mktemp)"
trap 'rm -f "$TMP_CNF"' EXIT

cat > "$TMP_CNF" <<EOF
[req]
distinguished_name = dn
prompt = no

[dn]
C = VN
O = Security Research Lab
CN = Locket Research Lab Root CA (${CLEAN_DOMAIN})

[v3_ca]
basicConstraints = critical,CA:TRUE,pathlen:0
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
nameConstraints = critical,permitted;DNS:${CLEAN_DOMAIN}

[v3_leaf]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:${CLEAN_DOMAIN}
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
EOF

# 1. Generate Lab Root CA (ECDSA P-256, 365 days, strictly domain-constrained)
openssl ecparam -name prime256v1 -genkey -noout -out "$PRIV_DIR/lab-root-ca.key"
chmod 0600 "$PRIV_DIR/lab-root-ca.key"

openssl req -new -x509 -sha256 -days 365 \
  -key "$PRIV_DIR/lab-root-ca.key" \
  -config "$TMP_CNF" -extensions v3_ca \
  -out "$PUB_DIR/lab-root-ca.pem"

openssl x509 -in "$PUB_DIR/lab-root-ca.pem" -outform DER -out "$PUB_DIR/lab-root-ca.cer"
chmod 0644 "$PUB_DIR/lab-root-ca.pem" "$PUB_DIR/lab-root-ca.cer"

# 2. Generate Server Leaf TLS Certificate (180 days <= Root CA 365 days & Apple HT210176 398-day limit)
openssl ecparam -name prime256v1 -genkey -noout -out "$PRIV_DIR/lab-leaf.key"
chmod 0600 "$PRIV_DIR/lab-leaf.key"

openssl req -new -sha256 \
  -key "$PRIV_DIR/lab-leaf.key" \
  -config "$TMP_CNF" -subj "/C=VN/O=Security Research Lab/CN=${CLEAN_DOMAIN}" \
  -out "$PRIV_DIR/lab-leaf.csr"

openssl x509 -req -sha256 -days 180 \
  -in "$PRIV_DIR/lab-leaf.csr" \
  -CA "$PUB_DIR/lab-root-ca.pem" \
  -CAkey "$PRIV_DIR/lab-root-ca.key" \
  -CAcreateserial -CAserial "$PRIV_DIR/lab-root-ca.srl" \
  -extfile "$TMP_CNF" -extensions v3_leaf \
  -out "$PRIV_DIR/lab-leaf.pem"

rm -f "$PRIV_DIR/lab-leaf.csr"
chmod 0600 "$PRIV_DIR/lab-root-ca.srl"
chmod 0644 "$PRIV_DIR/lab-leaf.pem"

echo "Generated Lab Root CA and Leaf TLS certificate for domain: $CLEAN_DOMAIN"
openssl verify -CAfile "$PUB_DIR/lab-root-ca.pem" "$PRIV_DIR/lab-leaf.pem"
ROOT_CERT_PUB="$(openssl x509 -in "$PUB_DIR/lab-root-ca.pem" -pubkey -noout | sha256sum | awk '{print $1}')"
ROOT_KEY_PUB="$(openssl pkey -in "$PRIV_DIR/lab-root-ca.key" -pubout | sha256sum | awk '{print $1}')"
LEAF_CERT_PUB="$(openssl x509 -in "$PRIV_DIR/lab-leaf.pem" -pubkey -noout | sha256sum | awk '{print $1}')"
LEAF_KEY_PUB="$(openssl pkey -in "$PRIV_DIR/lab-leaf.key" -pubout | sha256sum | awk '{print $1}')"
if [ "$ROOT_CERT_PUB" != "$ROOT_KEY_PUB" ] || [ "$LEAF_CERT_PUB" != "$LEAF_KEY_PUB" ]; then
  echo "ERROR: Certificate and private key public-key mismatch detected!" >&2
  exit 1
fi
echo "Keypair verification PASS (Root CA + Leaf cert match private keys)"
openssl x509 -in "$PUB_DIR/lab-root-ca.cer" -inform DER -noout -subject -issuer -serial -dates -fingerprint -sha256 -ext keyUsage,nameConstraints
