locals {
  # Built by hand: the container's `id` is the data-plane URL, which a role assignment rejects.
  reports_container_scope = "${azurerm_storage_account.reports.id}/blobServices/default/containers/${azurerm_storage_container.reports.name}"

  # A placeholder that exits 0: run `make deploy` after any apply that creates or replaces
  # the job, or runs "succeed" and nothing scans.
  placeholder_image = "ghcr.io/jay-withers/dev-containers/placeholder:latest"

  container_cpu    = 1
  container_memory = "2Gi"

  target_subscription_ids = length(var.target_subscription_ids) > 0 ? var.target_subscription_ids : [data.azurerm_subscription.current.subscription_id]

  # Filtered on by the findings alert, so another tenant's logs can never match it.
  log_source = "sectest"

  # Passive is weekly: findings change on deploy, and every run wakes each app. Active sends
  # real attacks, so it runs only on demand.
  scan_profiles = {
    passive = {
      job_name       = local.names.container_app_job_zap
      cron           = var.passive_scan_cron_expression
      timeout        = var.passive_scan_timeout_seconds
      target_timeout = 1800
    }
    active = {
      job_name       = local.names.container_app_job_zapfull
      cron           = null
      timeout        = var.active_scan_timeout_seconds
      target_timeout = 3600
    }
  }

  scanner_env = {
    AZURE_CLIENT_ID         = azurerm_user_assigned_identity.this.client_id
    TARGET_SUBSCRIPTION_IDS = join(",", local.target_subscription_ids)
    STATIC_TARGETS          = join(",", [for name, host in var.static_targets : "${name}=${host}"])
    REPORT_CONTAINER_URL    = "${azurerm_storage_account.reports.primary_blob_endpoint}${azurerm_storage_container.reports.name}"
    SCAN_FAIL_ON            = var.scan_fail_on
    ENVIRONMENT             = var.environment
    LOG_SOURCE              = local.log_source
    KEY_VAULT_URI           = azurerm_key_vault.this.vault_uri
    DIGEST_EMAIL_FROM       = var.digest_email_from
  }
}
