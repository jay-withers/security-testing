# Per project: its grants reach every target subscription and the reports.
resource "azurerm_user_assigned_identity" "this" {
  name                = local.names.user_assigned_identity
  resource_group_name = data.azurerm_resource_group.this.name
  location            = data.azurerm_resource_group.this.location
  tags                = local.tags
}

# Needs Owner or User Access Administrator on every target subscription, which cd-terraform
# lacks: apply a new target subscription locally with `make apply`.
resource "azurerm_role_assignment" "identity_reader" {
  for_each = toset(local.target_subscription_ids)

  scope                = "/subscriptions/${each.value}"
  role_definition_name = "Reader"
  principal_id         = azurerm_user_assigned_identity.this.principal_id
  # Without it the provider looks the principal up, which fails on an identity created moments ago.
  principal_type = "ServicePrincipal"
}
