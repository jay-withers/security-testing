terraform {
  required_version = ">= 1.9"

  # Partial: anything not touching state must init with -backend=false, or this prompts.
  backend "azurerm" {}

  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 5.0"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.0"
    }
  }
}

provider "azurerm" {
  features {
    resource_group {
      # Otherwise a destroy fails whenever Azure has parked anything unmanaged in the group.
      prevent_deletion_if_contains_resources = false
    }
    key_vault {
      # With purge protection off, a destroy frees the vault's global name at once.
      purge_soft_delete_on_destroy = true
    }
  }

  use_oidc = true
}
