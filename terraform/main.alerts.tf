# Passive runs only: an active run's findings arrive by email. The job exits 0 on findings, since
# a failed execution means "the workload is broken"; findings are caught here instead.
# Split on the target app, so one app's firing alert doesn't mask another's.
resource "azurerm_monitor_scheduled_query_rules_alert_v2" "findings" {
  name                = "alert-${var.project_name}-${var.environment}-findings"
  resource_group_name = data.azurerm_resource_group.this.name
  location            = data.azurerm_resource_group.this.location
  description         = "The weekly passive DAST scan found alerts at or above ${var.scan_fail_on} risk on a container app. The report path is in the alert payload."
  severity            = 2

  # Without this every evaluation re-notifies while the rows are still in the window.
  auto_mitigation_enabled = true

  scopes                = [data.azurerm_log_analytics_workspace.platform.id]
  evaluation_frequency  = "PT15M"
  window_duration       = "PT30M"
  target_resource_types = ["Microsoft.OperationalInsights/workspaces"]

  criteria {
    # Fuzzy union: the console-log table is created lazily, and a plain reference fails rule creation.
    # `source` is filtered on so another tenant's logs can't trip this.
    query = <<-KQL
      union isfuzzy=true
        ContainerAppConsoleLogs_CL,
        (datatable(TimeGenerated: datetime, Log_s: string) [])
      | where Log_s has "scan_finished" and Log_s has "${local.log_source}"
      | extend e = parse_json(Log_s)
      | where tostring(e.source) == "${local.log_source}" and tostring(e.event) == "scan_finished" and tobool(e.over_threshold)
      | where tostring(e.profile) != "active"
      | project TimeGenerated, Target = tostring(e.target), Profile = tostring(e.profile), Url = tostring(e.url), Risks = tostring(e.risks), Report = tostring(e.report)
    KQL

    time_aggregation_method = "Count"
    operator                = "GreaterThan"
    threshold               = 0

    dimension {
      name     = "Target"
      operator = "Include"
      values   = ["*"]
    }

    failing_periods {
      minimum_failing_periods_to_trigger_alert = 1
      number_of_evaluation_periods             = 1
    }
  }

  action {
    action_groups = [data.azurerm_monitor_action_group.platform.id]
  }

  tags = local.tags
}
