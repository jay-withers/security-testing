# Cron is in UTC. The trigger type is ForceNew: switching a job between scheduled and manual
# replaces it, back on the placeholder image until the next `make deploy`.
resource "azurerm_container_app_job" "scanner" {
  for_each = local.scan_profiles

  name                         = each.value.job_name
  container_app_environment_id = data.azurerm_container_app_environment.platform.id
  resource_group_name          = data.azurerm_resource_group.this.name
  # Stated so a plan doesn't propose clearing the "Consumption" profile Azure reports back.
  workload_profile_name = "Consumption"
  # Unlike a container app, a job requires location.
  location = data.azurerm_resource_group.this.location

  # scan.ts also bounds each target, so one hung scan cannot eat the others' time.
  replica_timeout_in_seconds = each.value.timeout
  # A retry would scan every target again, for a failure that is almost always the same.
  replica_retry_limit = 0

  identity {
    type         = "UserAssigned"
    identity_ids = [azurerm_user_assigned_identity.this.id]
  }

  dynamic "schedule_trigger_config" {
    for_each = each.value.cron != null ? [each.value.cron] : []
    content {
      cron_expression          = schedule_trigger_config.value
      parallelism              = 1
      replica_completion_count = 1
    }
  }

  dynamic "manual_trigger_config" {
    for_each = each.value.cron == null ? [true] : []
    content {
      parallelism              = 1
      replica_completion_count = 1
    }
  }

  template {
    container {
      name  = "scanner"
      image = local.placeholder_image
      # The smallest combination ZAP's JVM runs comfortably in; a job only bills while it runs.
      cpu    = local.container_cpu
      memory = local.container_memory

      # No `command` or `args`: the image's ENTRYPOINT is the single source of truth.

      dynamic "env" {
        for_each = merge(local.scanner_env, {
          SCAN_PROFILE        = each.key
          SCAN_TARGET_TIMEOUT = tostring(each.value.target_timeout)
        })
        content {
          name  = env.key
          value = env.value
        }
      }
    }
  }

  tags = local.tags

  # `make deploy` owns the image. Only the image is ignored: nothing in scanner_env changes per deploy.
  lifecycle {
    ignore_changes = [
      template[0].container[0].image,
    ]
  }

  # Every grant must exist before the first scheduled run, or it fails with a 403.
  depends_on = [
    azurerm_role_assignment.identity_reader,
    azurerm_role_assignment.identity_reports_contributor,
    azurerm_role_assignment.identity_secrets_user,
  ]
}

# Re-addresses the original job as the passive one rather than recreating it.
moved {
  from = azurerm_container_app_job.scanner
  to   = azurerm_container_app_job.scanner["passive"]
}
