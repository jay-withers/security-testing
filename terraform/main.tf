# This project's own infrastructure: a scheduled DAST scanner (OWASP ZAP) that
# discovers every container app with external ingress and scans it from the
# internet. The Container Apps environment it runs on, and the Log Analytics
# workspace its output lands in, are **not** here — they are shared, live in
# jay-withers/azure-container-apps, and are resolved by name in data.tf.
#
# Everything this project owns is in its own resource group with its own
# identity and storage, so the reports — which describe exactly where every
# app is weak — are readable by nothing else on the platform. Names are in
# locals.naming.tf.

# The random part of the Key Vault and storage account names
# (locals.naming.tf), with the arguments the archived Azure/naming module gave
# them. Generated on the first apply and fixed in state: a new value would
# rename, and so replace, both.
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

# The resource group is github-repos' (`create_resource_groups`), which
# imported the one this config's first apply made, and grants the pipeline
# Contributor and conditioned RBAC Administrator on it. Dropped from this state
# without touching Azure; data.tf looks it up by the same name.
removed {
  from = azurerm_resource_group.this

  lifecycle {
    destroy = false
  }
}
