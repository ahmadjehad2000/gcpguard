# The clean project. Every failure that a tool reports here is a false alarm.

locals {
  clean = google_project.clean.project_id
}

resource "google_compute_network" "clean" {
  project                 = local.clean
  name                    = "clean"
  auto_create_subnetworks = false
  depends_on              = [google_project_service.clean]
}

resource "google_compute_subnetwork" "clean" {
  project                  = local.clean
  name                     = "clean"
  network                  = google_compute_network.clean.id
  region                   = var.region
  ip_cidr_range            = "10.78.0.0/24"
  private_ip_google_access = true
}

resource "google_compute_firewall" "clean" {
  project       = local.clean
  name          = "clean-iap-ssh"
  network       = google_compute_network.clean.id
  source_ranges = ["35.235.240.0/20"]
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
  log_config { metadata = "EXCLUDE_ALL_METADATA" }
}

resource "google_storage_bucket" "clean" {
  project                     = local.clean
  name                        = "gg-clean-${local.tag}-data"
  location                    = "EU"
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  force_destroy               = true
  depends_on                  = [google_project_service.clean]
}

resource "google_service_account" "clean" {
  project    = local.clean
  account_id = "clean-app"
  depends_on = [google_project_service.clean]
}

resource "google_project_iam_member" "clean" {
  project = local.clean
  role    = "roles/logging.logWriter"
  member  = google_service_account.clean.member
}
