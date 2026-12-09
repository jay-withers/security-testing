# Its own resource group and identity, so the reports (where every app is weak) are readable by nothing else.
# Fixed in state: a new value would rename, and so replace, the vault and storage account.
resource "random_string" "name_unique" {
  length  = 60
  special = false
  upper   = false
  numeric = true
}

resource "random_string" "name_unique_first_letter" {
  length  = 1
  special = false
  upper   = false
  numeric = false
}

moved {
  from = module.naming.random_string.main
  to   = random_string.name_unique
}

moved {
  from = module.naming.random_string.first_letter
  to   = random_string.name_unique_first_letter
}

# The resource group is github-repos'; dropped from this state without touching Azure.
removed {
  from = azurerm_resource_group.this

  lifecycle {
    destroy = false
  }
}
