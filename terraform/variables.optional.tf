variable "project_name" {
  description = "Short name for this project, used in every resource name (locals.naming.tf)."
  type        = string
  default     = "sectest"

  validation {
    # Short enough that `caj-<project>-<env>-zap` fits in 32: names are truncated silently.
    condition     = can(regex("^[a-z][a-z0-9]{1,14}$", var.project_name))
    error_message = "project_name must be 2-15 lowercase alphanumerics starting with a letter."
  }
}

variable "tags" {
  description = "Tags merged over the defaults in locals.tf."
  type        = map(string)
  default     = {}
}

variable "report_reader_object_ids" {
  description = "Extra Entra object IDs granted Storage Blob Data Reader on the reports container. `administrator_object_id` is always included, so this is only for a second person or a second machine."
  type        = list(string)
  default     = []
}

# Defaults match jay-withers/azure-container-apps' own; `make outputs` there confirms.

variable "platform_resource_group_name" {
  description = "Resource group holding the shared Container Apps environment, Log Analytics workspace and action group."
  type        = string
  default     = "rg-platform-dev"
}

variable "platform_environment_name" {
  description = "Name of the shared Container Apps environment the scanner job runs on."
  type        = string
  default     = "cae-platform-dev"
}

variable "platform_log_analytics_workspace_name" {
  description = "Name of the shared Log Analytics workspace the environment logs to. The findings alert queries it."
  type        = string
  default     = "log-platform-dev"
}

variable "platform_action_group_name" {
  description = "Name of the shared action group the findings alert notifies."
  type        = string
  default     = "mag-platform-dev"
}

variable "target_subscription_ids" {
  description = "Subscription IDs to discover container apps in. The scanner's identity gets Reader on each. Empty means the subscription this is applied into."
  type        = list(string)
  default     = []

  validation {
    condition     = alltrue([for id in var.target_subscription_ids : can(regex("^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$", id))])
    error_message = "target_subscription_ids must contain subscription GUIDs."
  }
}

variable "static_targets" {
  description = "Apps hosted outside the subscriptions, so discovery can't find them: name => hostname, each scanned over https."
  type        = map(string)
  default     = {}

  validation {
    condition = alltrue([for name, host in var.static_targets :
    can(regex("^[a-z0-9-]+$", name)) && can(regex("^[a-z0-9.-]+$", host))])
    error_message = "static_targets maps a lowercase name to a bare hostname, with no scheme or path."
  }
}

variable "passive_scan_cron_expression" {
  description = "When the passive scan of every app runs, in **UTC** — Container Apps jobs have no timezone setting. Each run ends by emailing the digest. The default is 06:00 UTC every Monday, so the digest is waiting at the start of the week under both GMT and BST."
  type        = string
  default     = "0 6 * * 1"

  validation {
    condition     = can(regex("^\\S+(\\s+\\S+){4}$", trimspace(var.passive_scan_cron_expression)))
    error_message = "passive_scan_cron_expression must be a 5-field cron expression, e.g. \"0 2 * * *\"."
  }
}

variable "digest_email_from" {
  description = "Sender of the digest, e.g. `Security scans <sectest@jaywithers.uk>`. Must be on a domain verified in Resend. The recipients are the Key Vault secret `DIGEST-EMAIL-TO`, not a variable, so no address lands in the repository or the state."
  type        = string
  default     = "Security scans <sectest@jaywithers.uk>"
}

variable "passive_scan_timeout_seconds" {
  description = "Upper bound on one whole passive run, across every target."
  type        = number
  default     = 7200

  validation {
    condition     = var.passive_scan_timeout_seconds > 0 && var.passive_scan_timeout_seconds <= 86400
    error_message = "passive_scan_timeout_seconds must be between 1 and 86400."
  }
}

variable "active_scan_timeout_seconds" {
  description = "Upper bound on one whole active run, across every target. Active scans take far longer per app than passive ones."
  type        = number
  default     = 21600

  validation {
    condition     = var.active_scan_timeout_seconds > 0 && var.active_scan_timeout_seconds <= 86400
    error_message = "active_scan_timeout_seconds must be between 1 and 86400."
  }
}

variable "scan_fail_on" {
  description = "Lowest ZAP alert risk that raises the findings alert: `Low`, `Medium` or `High`. Findings never fail the job itself — see main.alerts.tf."
  type        = string
  default     = "High"

  validation {
    condition     = contains(["Low", "Medium", "High"], var.scan_fail_on)
    error_message = "scan_fail_on must be one of: Low, Medium, High."
  }
}

variable "report_retention_days" {
  description = "Days scan reports are kept before the lifecycle policy deletes them."
  type        = number
  default     = 90

  validation {
    condition     = var.report_retention_days >= 1
    error_message = "report_retention_days must be at least 1."
  }
}
