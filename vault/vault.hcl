# OpenBao for the platform's secrets (ADR 0025). Started by scripts/vault.py.
ui           = false
api_addr     = "https://127.0.0.1:8200"
cluster_addr = "https://127.0.0.1:8201"

listener "tcp" {
  address         = "0.0.0.0:8200" # published on this machine's loopback only
  tls_cert_file   = "/run/vault/cert.pem"
  tls_key_file    = "/run/vault/key.pem"
  tls_min_version = "tls13"
}

storage "raft" {
  path    = "/openbao/file"
  node_id = "lab"
}

# Encrypts the storage. The key is kept outside the vault's volume; in production
# this is a key management service or a hardware module instead.
seal "static" {
  current_key_id = "1"
  current_key    = "file:///run/vault/unseal.key"
}

# Every request and answer, with secret values replaced by keyed hashes. When it
# cannot be written, the vault refuses requests.
audit "file" "file" {
  options {
    file_path = "/openbao/logs/audit.log"
  }
}
