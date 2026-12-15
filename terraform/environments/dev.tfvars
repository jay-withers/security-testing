environment = "dev"

# These run on Google Cloud Run.
static_targets = {
  health            = "health.jaywithers.uk"
  gcp-observability = "observability-gcp.jaywithers.uk"
}
