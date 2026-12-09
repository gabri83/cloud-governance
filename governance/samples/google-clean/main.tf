provider "google" {
  project = "governance-demo"
  default_labels = {
    owner       = "platform"
    environment = "dev"
    costcentre  = "demo"
    project     = "governance"
  }
}

resource "google_storage_bucket" "logs" {
  name                        = "governance-demo-private-logs"
  location                    = "EU"
  public_access_prevention    = "enforced"
  uniform_bucket_level_access = true
}
