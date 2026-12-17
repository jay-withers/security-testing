# Both secrets are set by hand (`make secrets`); Terraform manages neither. No `prevent_destroy`:
# they are re-set in a minute, and the lock below stops an accidental delete.
# tflint-ignore: azurerm_resources_missing_prevent_destroy
resource "azurerm_key_vault" "this" {
  # checkov:skip=CKV_AZURE_42: purge protection deliberately off — see below.
  # checkov:skip=CKV_AZURE_110: same.
  # checkov:skip=CKV_AZURE_109: no network ACLs — see CKV_AZURE_189.
  # checkov:skip=CKV_AZURE_189: public access stays enabled. Restricting it needs a
  #   private endpoint (a standing monthly cost, and the shared environment has
  #   no VNet) or a static egress IP a Consumption job does not have.
  # checkov:skip=CKV2_AZURE_32: no private endpoint, as above.
  # Vault names are global across every tenant, hence the random part.
  name                = local.names.key_vault
  resource_group_name = data.azurerm_resource_group.this.name
  location            = data.azurerm_resource_group.this.location
  tenant_id           = data.azurerm_client_config.current.tenant_id
  sku_name            = "standard"

  rbac_authorization_enabled = true

  # Off so a destroy frees the globally unique name rather than leaving a soft-deleted vault.
  purge_protection_enabled   = false
  soft_delete_retention_days = 7

  # Stated because the skip above claims it.
  public_network_access_enabled = true

  tags = local.tags
}

# Stops a portal or CLI delete. It also blocks removing the role assignments below.
resource "azurerm_management_lock" "key_vault" {
  name       = "lock-${azurerm_key_vault.this.name}"
  scope      = azurerm_key_vault.this.id
  lock_level = "CanNotDelete"
  notes      = "The digest's secrets, set by hand. Remove with github-repos' manual-remove-lock."
}

resource "azurerm_role_assignment" "identity_secrets_user" {
  scope                = azurerm_key_vault.this.id
  role_definition_name = "Key Vault Secrets User"
  principal_id         = azurerm_user_assigned_identity.this.principal_id
  # Without it the provider looks the principal up, which fails on an identity created moments ago.
  principal_type = "ServicePrincipal"
}

# A secret value belongs in neither source nor state. Not "whoever applies": that would move
# the grant to the pipeline identity on every run.
resource "azurerm_role_assignment" "deployer_secrets_officer" {
  scope                = azurerm_key_vault.this.id
  role_definition_name = "Key Vault Secrets Officer"
  principal_id         = var.administrator_object_id
}
