#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 Noschvie
#
# Creates the internal PKI for the admin listener 8884 (design 5.1, 5.2):
# server CA, admin CA, broker server certificate, pmss-admin and
# pmss-breakglass-admin. Derived from test/integration/broker/make-certs.sh,
# but for real use: long validity, CA keys kept (for offline storage),
# no test-only certificates, private keys 0600, no DynSec state.
#
#   make-pki.sh OUTDIR
#
# Environment (defaults in brackets):
#   CA_DAYS     validity of both CAs              [3650]
#   LEAF_DAYS   validity of server/admin certs    [825]
#   SERVER_SAN  SAN of the broker certificate     [DNS:mosquitto]
#   ORG         O= of the CA subjects             [pmss]
#
# OUTDIR layout:
#   ca-offline/   server-ca.key/.crt, admin-ca.key/.crt  -> move offline, never mount
#   mosquitto/    server.crt, server.key, admin-ca.crt   -> broker (read-only)
#   pmss/         server-ca.crt, pmss-admin.crt/.key      -> Security Service (read-only)
#   breakglass/   server-ca.crt, pmss-breakglass-admin.crt/.key -> offline, mosquitto_ctrl
set -eu

[ $# -eq 1 ] || { echo "usage: $0 OUTDIR" >&2; exit 2; }
OUT=$1
[ -e "$OUT" ] && { echo "$OUT exists, refusing to overwrite" >&2; exit 1; }

CA_DAYS=${CA_DAYS:-3650}
LEAF_DAYS=${LEAF_DAYS:-825}
SERVER_SAN=${SERVER_SAN:-DNS:mosquitto}
ORG=${ORG:-pmss}

umask 077
mkdir -p "$OUT/ca-offline" "$OUT/mosquitto" "$OUT/pmss" "$OUT/breakglass"
OUT=$(cd "$OUT" && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

ca() { # name subject
	openssl req -x509 -newkey rsa:2048 -nodes -days "$CA_DAYS" -subj "$2" \
		-keyout "$OUT/ca-offline/$1.key" -out "$OUT/ca-offline/$1.crt" \
		-addext basicConstraints=critical,CA:true \
		-addext keyUsage=critical,keyCertSign,cRLSign 2>/dev/null
}

leaf() { # name ca subject extensions
	openssl req -newkey rsa:2048 -nodes -subj "$3" \
		-keyout "$WORK/$1.key" -out "$WORK/$1.csr" 2>/dev/null
	printf '%s\n' "$4" > "$WORK/$1.ext"
	openssl x509 -req -in "$WORK/$1.csr" \
		-CA "$OUT/ca-offline/$2.crt" -CAkey "$OUT/ca-offline/$2.key" \
		-set_serial "0x$(openssl rand -hex 16)" \
		-days "$LEAF_DAYS" -extfile "$WORK/$1.ext" -out "$WORK/$1.crt" 2>/dev/null
}

client_ext='basicConstraints=CA:false
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=clientAuth'

ca server-ca "/O=$ORG/CN=$ORG server CA"
ca admin-ca "/O=$ORG/CN=$ORG admin CA"

leaf server server-ca "/O=$ORG/CN=mosquitto" "basicConstraints=CA:false
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=$SERVER_SAN"
# Admin subjects carry only the CN: use_identity_as_username takes the CN.
leaf pmss-admin admin-ca "/CN=pmss-admin" "$client_ext"
leaf pmss-breakglass-admin admin-ca "/CN=pmss-breakglass-admin" "$client_ext"

# Verify before distributing.
openssl verify -CAfile "$OUT/ca-offline/server-ca.crt" "$WORK/server.crt" >/dev/null
openssl verify -CAfile "$OUT/ca-offline/admin-ca.crt" "$WORK/pmss-admin.crt" >/dev/null
openssl verify -CAfile "$OUT/ca-offline/admin-ca.crt" "$WORK/pmss-breakglass-admin.crt" >/dev/null

cp "$WORK/server.crt" "$WORK/server.key" "$OUT/mosquitto/"
cp "$OUT/ca-offline/admin-ca.crt" "$OUT/mosquitto/"
cp "$OUT/ca-offline/server-ca.crt" "$WORK/pmss-admin.crt" "$WORK/pmss-admin.key" "$OUT/pmss/"
cp "$OUT/ca-offline/server-ca.crt" "$WORK/pmss-breakglass-admin.crt" \
	"$WORK/pmss-breakglass-admin.key" "$OUT/breakglass/"
chmod 0644 "$OUT"/*/*.crt
chmod 0600 "$OUT"/*/*.key
# OUTDIR and the deployment directories must be traversable, otherwise
# mosquitto/ and pmss/ are unreachable for other users despite 0755.
# ca-offline/ and breakglass/ stay 0700 (keys for offline storage only).
chmod 0755 "$OUT" "$OUT/mosquitto" "$OUT/pmss"

cat <<EOF
PKI created in $OUT
  server cert SAN: $SERVER_SAN, valid $LEAF_DAYS days; CAs valid $CA_DAYS days
Next steps:
  - move $OUT/ca-offline and $OUT/breakglass offline
  - server.key must be readable by the broker user, e.g.
      sudo chown 1883:1883 <target>/server.key
  - pmss-admin.key must be readable by the Security Service user
EOF
