#!/bin/sh
# Starts a PostgreSQL server that takes network connections over TLS only.
#
# Writes the server's certificate and key (base64 PEM in AEGIS_TLS_CERT and
# AEGIS_TLS_KEY) and an access file that refuses every network connection
# without TLS, then runs the rest of the command line.
set -eu
# Private files, without passing the tight umask on to the server's own setup.
old=$(umask)
umask 077
mkdir -p /run/tls
printf %s "$AEGIS_TLS_CERT" | base64 -d > /run/tls/server.crt
printf %s "$AEGIS_TLS_KEY" | base64 -d > /run/tls/server.key
cat > /run/tls/pg_hba.conf <<'EOF'
# Inside the container, through the socket: setup, backups and the drills.
local all all trust
local replication all trust
# From the network: TLS and a password, or nothing.
hostssl all all all scram-sha-256
hostnossl all all all reject
EOF
chown -R postgres:postgres /run/tls
umask "$old"
unset AEGIS_TLS_CERT AEGIS_TLS_KEY
exec "$@"
