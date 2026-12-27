locals {
  # Written out to match the archived Azure/naming module's names byte for byte.
  name_suffix = "${var.project_name}-${var.environment}"

  # First letter first, so it never starts with a digit. Fixed in state.
  name_unique_part = substr("${random_string.name_unique_first_letter.result}${random_string.name_unique.result}", 0, 4)

  names = {
    # Failed runs are reported by job name, so the name carries the workload. Names are cut silently
    # at 32, so check with `terraform console` before renaming. `zap` stays: renaming replaces the job.
    container_app_job_zap     = substr("caj-${local.name_suffix}-zap", 0, 32)
    container_app_job_zapfull = substr("caj-${local.name_suffix}-zapfull", 0, 32)
    # Global across every tenant, so these carry the random part.
    key_vault              = substr("kv-${local.name_suffix}-${local.name_unique_part}", 0, 24)
    resource_group         = substr("rg-${local.name_suffix}", 0, 90)
    storage_account        = substr("st${var.project_name}${var.environment}${local.name_unique_part}", 0, 24)
    user_assigned_identity = substr("uai-${local.name_suffix}", 0, 128)
  }
}
