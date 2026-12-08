locals {
  # Resource names, written out rather than taken from the archived
  # Azure/naming/azurerm registry module. Each is that module's formula
  # (0.4.4, no prefix): `<abbreviation>-<project>-<environment>[-<workload>]`,
  # cut to the resource's length limit, so every name is byte-identical to the
  # one the module gave. Both parts are validated non-empty and lowercase, so
  # nothing needs the module's `compact` or `lower`.
  name_suffix = "${var.project_name}-${var.environment}"

  # The module's `name_unique` part: the first four characters of its two
  # random strings (main.tf), first letter first so it never starts with a
  # digit. Generated once and fixed in state.
  name_unique_part = substr("${random_string.name_unique_first_letter.result}${random_string.name_unique.result}", 0, 4)

  names = {
    # One job per scan profile, suffixed with its workload. The platform's
    # workload-crashed alert splits on JobName_s, so a job's name has to carry
    # which workload it is: caj-<project>-<env>-<workload>.
    #
    # `caj-sectest-dev-zap` (passive) is 19 and `caj-sectest-dev-zapfull`
    # (active) 23 of the 32 characters container apps allow, 31 at the longest
    # project_name. Names are cut silently rather than refused, so check with
    # `terraform console` before renaming any part. `zap` is kept for the
    # passive job because renaming it would replace the existing job.
    container_app_job_zap     = substr("caj-${local.name_suffix}-zap", 0, 32)
    container_app_job_zapfull = substr("caj-${local.name_suffix}-zapfull", 0, 32)
    # Key Vault and storage account names are global across every Azure
    # tenant, so these two carry the random part (the module's `name_unique`).
    key_vault              = substr("kv-${local.name_suffix}-${local.name_unique_part}", 0, 24)
    resource_group         = substr("rg-${local.name_suffix}", 0, 90)
    storage_account        = substr("st${var.project_name}${var.environment}${local.name_unique_part}", 0, 24)
    user_assigned_identity = substr("uai-${local.name_suffix}", 0, 128)
  }
}
