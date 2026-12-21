#!/bin/sh
# Writes this node's certificates and the users' password hashes from the
# environment, removes the secrets from it, and starts OpenSearch.
set -eu
umask 077
config=/usr/share/opensearch/config
mkdir -p "$config/aegis"
printf %s "$AEGIS_CA_CERT" | base64 -d > "$config/aegis/ca.pem"
printf %s "$AEGIS_OPENSEARCH_CERT" | base64 -d > "$config/aegis/node.pem"
printf %s "$AEGIS_OPENSEARCH_KEY" | base64 -d > "$config/aegis/node-key.pem"

hash() { /usr/share/opensearch/plugins/opensearch-security/tools/hash.sh -env "$1" 2>/dev/null | tail -n 1; }
{
    echo '_meta: { type: internalusers, config_version: 2 }'
    echo "indexer: { hash: \"$(hash AEGIS_OPENSEARCH_INDEXER_PASSWORD)\", description: \"copies events in\" }"
    echo "reader: { hash: \"$(hash AEGIS_OPENSEARCH_READER_PASSWORD)\", description: \"the control plane\" }"
    echo "tester: { hash: \"$(hash AEGIS_OPENSEARCH_TEST_PASSWORD)\", description: \"integration tests, test-* only\" }"
} > "$config/opensearch-security/internal_users.yml"

unset AEGIS_OPENSEARCH_KEY AEGIS_OPENSEARCH_INDEXER_PASSWORD AEGIS_OPENSEARCH_READER_PASSWORD AEGIS_OPENSEARCH_TEST_PASSWORD
exec /usr/share/opensearch/opensearch-docker-entrypoint.sh "$@"
