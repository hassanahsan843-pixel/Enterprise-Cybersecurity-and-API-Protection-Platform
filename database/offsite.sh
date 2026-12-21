#!/bin/sh
# Copies the backup volume to the off-site store every minute (ship), or brings
# the newest copy back (restore). restic encrypts everything with
# RESTIC_PASSWORD before it leaves: the store only ever holds ciphertext, and it
# accepts additions but refuses changes and deletions (append-only).
set -eu
umask 077
printf %s "$AEGIS_CA_CERT" | base64 -d > /tmp/ca.pem
export RESTIC_CACERT=/tmp/ca.pem RESTIC_CACHE_DIR=/tmp/cache
case "${1:-}" in
ship)
    restic cat config > /dev/null 2>&1 || restic init
    while :; do
        if restic backup --quiet --host aegis --exclude '*.tmp' /backup; then
            date +%s > /tmp/shipped
        else
            echo "offsite: copy failed, trying again in a minute" >&2
        fi
        sleep 60
    done
    ;;
restore)
    # Every pack read back, decrypted and checked before anything is restored.
    restic check --read-data
    restic restore latest --host aegis --target / --verify
    ;;
*)
    echo "usage: offsite.sh ship|restore" >&2
    exit 2
    ;;
esac
