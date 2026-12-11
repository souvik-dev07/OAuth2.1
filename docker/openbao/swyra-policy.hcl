# Least-privilege OpenBao ACL policy for SWYRA Auth V2 AccountKeyProvider.
# Grants only per-account Transit key lifecycle + encrypt/decrypt + KV v2 CAS state.
# Denies sys/*, raw plaintext export, and cross-mount access.

path "transit/keys/swyra-acct-*" {
  capabilities = ["create", "read", "update", "delete"]
}

path "transit/keys/swyra-acct-*/config" {
  capabilities = ["update"]
}

path "transit/keys/swyra-acct-*/rotate" {
  capabilities = ["update"]
}

path "transit/encrypt/swyra-acct-*" {
  capabilities = ["update"]
}

path "transit/decrypt/swyra-acct-*" {
  capabilities = ["update"]
}

path "secret/data/swyra-key-state/swyra-acct-*" {
  capabilities = ["create", "read", "update"]
}
