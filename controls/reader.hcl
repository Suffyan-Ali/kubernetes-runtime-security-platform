path "secret/data/ledger" {
  capabilities = ["read"]
}

# ESO validates the active credential and revokes it after use.
path "auth/token/lookup-self" {
  capabilities = ["read"]
}
path "auth/token/revoke-self" {
  capabilities = ["update"]
}
