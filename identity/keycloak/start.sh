#!/bin/bash
# Starts Keycloak over TLS only.
#
# Its certificate and key (base64 PEM in AEGIS_TLS_CERT and AEGIS_TLS_KEY) and
# the lab authority (AEGIS_CA_CERT) are written to /tmp/tls: Keycloak reads them
# from files only. The authority is its only trust for outgoing calls (back-channel
# logout to the control plane) and for its database.
set -euo pipefail
umask 077
mkdir -p /tmp/tls
base64 -d <<<"$AEGIS_TLS_CERT" > /tmp/tls/cert.pem
base64 -d <<<"$AEGIS_TLS_KEY" > /tmp/tls/key.pem
base64 -d <<<"$AEGIS_CA_CERT" > /tmp/tls/ca.pem
unset AEGIS_TLS_CERT AEGIS_TLS_KEY
exec /opt/keycloak/bin/kc.sh "$@"
