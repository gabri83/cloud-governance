# Synthetic source-only demo. Do not deploy.
resource "google_storage_bucket" "public" {
  name                        = "governance-demo-public"
  location                    = "EU"
  public_access_prevention    = "inherited"
  uniform_bucket_level_access = false
}

resource "google_compute_firewall" "admin" {
  name          = "demo-internet-admin"
  network       = "default"
  source_ranges = ["0.0.0.0/0", "::/0"]
  allow {
    protocol = "tcp"
    ports    = ["22", "3389"]
  }
}

resource "google_storage_bucket_iam_member" "public" {
  bucket = google_storage_bucket.public.name
  role   = "roles/storage.objectViewer"
  member = "allUsers"
}
