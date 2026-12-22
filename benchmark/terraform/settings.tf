# Wrong settings in the bad project. Nothing here runs code or keeps real data.

locals {
  bad  = google_project.bad.project_id
  fake = "not-a-real-secret-${local.tag}"
}

# --- network

resource "google_compute_network" "bad" {
  project                 = local.bad
  name                    = "bench"
  auto_create_subnetworks = false
  depends_on              = [google_project_service.bad]
}

# NET-01: Private Google Access off
resource "google_compute_subnetwork" "bad" {
  project       = local.bad
  name          = "bench"
  network       = google_compute_network.bad.id
  region        = var.region
  ip_cidr_range = "10.77.0.0/24"
}

# NET-02: every port open
resource "google_compute_firewall" "all" {
  project       = local.bad
  name          = "bench-allow-all"
  network       = google_compute_network.bad.id
  source_ranges = ["0.0.0.0/0"]
  target_tags   = ["never-used"]
  allow { protocol = "all" }
}

# NET-03: a database port open
resource "google_compute_firewall" "database" {
  project       = local.bad
  name          = "bench-allow-postgres"
  network       = google_compute_network.bad.id
  source_ranges = ["0.0.0.0/0"]
  target_tags   = ["never-used"]
  allow {
    protocol = "tcp"
    ports    = ["5432"]
  }
}

# NET-04: remote desktop open
resource "google_compute_firewall" "admin" {
  project       = local.bad
  name          = "bench-allow-rdp"
  network       = google_compute_network.bad.id
  source_ranges = ["0.0.0.0/0"]
  target_tags   = ["never-used"]
  allow {
    protocol = "tcp"
    ports    = ["3389"]
  }
}

# NET-05: looks open, but a deny with higher priority stops it. No tool should fail this
resource "google_compute_network" "guarded" {
  project                 = local.bad
  name                    = "bench-guarded"
  auto_create_subnetworks = false
  depends_on              = [google_project_service.bad]
}

resource "google_compute_firewall" "guarded_deny" {
  project       = local.bad
  name          = "bench-guarded-deny"
  network       = google_compute_network.guarded.id
  priority      = 100
  source_ranges = ["0.0.0.0/0"]
  deny { protocol = "all" }
  log_config { metadata = "EXCLUDE_ALL_METADATA" }
}

resource "google_compute_firewall" "guarded_allow" {
  project       = local.bad
  name          = "bench-guarded-allow-ssh"
  network       = google_compute_network.guarded.id
  priority      = 1000
  source_ranges = ["0.0.0.0/0"]
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
  log_config { metadata = "EXCLUDE_ALL_METADATA" }
}

# NET-06: a firewall policy on the folder that opens SSH
resource "google_compute_firewall_policy" "bad" {
  parent     = google_folder.inner.name
  short_name = "bench-${local.tag}"
}

resource "google_compute_firewall_policy_rule" "bad" {
  firewall_policy = google_compute_firewall_policy.bad.name
  priority        = 1000
  action          = "allow"
  direction       = "INGRESS"
  match {
    src_ip_ranges = ["0.0.0.0/0"]
    layer4_configs {
      ip_protocol = "tcp"
      ports       = ["22"]
    }
  }
}

resource "google_compute_firewall_policy_association" "bad" {
  name              = "bench-${local.tag}"
  firewall_policy   = google_compute_firewall_policy.bad.name
  attachment_target = google_folder.inner.name
}

# --- load balancing, without any forwarding rule, so nothing is reachable

resource "google_compute_backend_service" "bad" {
  project               = local.bad
  name                  = "bench-no-armor" # LB-01
  protocol              = "HTTPS"
  load_balancing_scheme = "EXTERNAL_MANAGED"
  depends_on            = [google_project_service.bad]
}

resource "google_compute_url_map" "bad" {
  project         = local.bad
  name            = "bench"
  default_service = google_compute_backend_service.bad.id
}

resource "google_compute_target_http_proxy" "bad" {
  project = local.bad
  name    = "bench-plain-http" # LB-02
  url_map = google_compute_url_map.bad.id
}

resource "google_compute_ssl_certificate" "bad" {
  project     = local.bad
  name        = "bench-ends-soon" # LB-03
  private_key = tls_private_key.uploaded.private_key_pem
  certificate = tls_self_signed_cert.uploaded.cert_pem
  depends_on  = [google_project_service.bad]
}

resource "google_compute_target_https_proxy" "bad" {
  project          = local.bad
  name             = "bench-old-tls" # LB-04
  url_map          = google_compute_url_map.bad.id
  ssl_certificates = [google_compute_ssl_certificate.bad.id]
}

# --- compute: only a template, no machine

resource "google_compute_instance_template" "bad" {
  project      = local.bad
  name         = "bench-template" # VM-01 secret, VM-02 default account, VM-03 public address
  machine_type = "e2-micro"
  metadata     = { startup-script = "export DB_PASSWORD=${local.fake}", db_password = local.fake }

  disk {
    source_image = "projects/debian-cloud/global/images/family/debian-12"
    boot         = true
  }
  network_interface {
    subnetwork = google_compute_subnetwork.bad.id
    access_config {}
  }
  service_account {
    email  = "default"
    scopes = ["cloud-platform"]
  }
}

# --- storage and data

resource "google_storage_bucket" "bad" {
  project                     = local.bad
  name                        = "gg-bad-${local.tag}-data" # ST-01 no prevention, ST-02 open CORS
  location                    = "EU"
  uniform_bucket_level_access = true
  force_destroy               = true
  cors {
    origin = ["*"]
    method = ["GET"]
  }
  depends_on = [google_project_service.bad]
}

# ST-03: public bucket, only when allowed
resource "google_storage_bucket_iam_member" "public" {
  count  = var.allow_public_data ? 1 : 0
  bucket = google_storage_bucket.bad.name
  role   = "roles/storage.objectViewer"
  member = "allUsers"
}

# BQ-01: a dataset shared with a single outside user, who is the test user
resource "google_bigquery_dataset" "bad" {
  project    = local.bad
  dataset_id = "bench_shared"
  location   = "EU"
  access {
    role          = "OWNER"
    special_group = "projectOwners"
  }
  access {
    role          = "READER"
    user_by_email = var.test_user
  }
  depends_on = [google_project_service.bad]
}

# FS-01 no delete protection, FS-02 no older versions
resource "google_firestore_database" "bad" {
  project         = local.bad
  name            = "bench"
  location_id     = var.region
  type            = "FIRESTORE_NATIVE"
  deletion_policy = "DELETE"
  depends_on      = [google_project_service.bad]
}

# --- Cloud Run

resource "google_cloud_run_v2_service" "bad" {
  project              = local.bad
  name                 = "bench-service" # RUN-01 check off, RUN-02 ingress, RUN-03 account, RUN-04 secret
  location             = var.region
  ingress              = "INGRESS_TRAFFIC_ALL"
  invoker_iam_disabled = true
  deletion_protection  = false

  template {
    scaling { max_instance_count = 1 }
    containers {
      image = "us-docker.pkg.dev/cloudrun/container/hello"
      env {
        name  = "DB_PASSWORD"
        value = local.fake
      }
    }
  }
  depends_on = [google_project_service.bad]
}

resource "google_cloud_run_v2_job" "bad" {
  project             = local.bad
  name                = "bench-job" # RUN-05 default account
  location            = var.region
  deletion_protection = false
  template {
    template {
      containers { image = "us-docker.pkg.dev/cloudrun/container/job" }
    }
  }
  depends_on = [google_project_service.bad]
}

# --- messages

resource "google_pubsub_topic" "bad" {
  project    = local.bad
  name       = "bench"
  depends_on = [google_project_service.bad]
}

resource "google_pubsub_subscription" "bad" {
  project = local.bad
  name    = "bench-push" # PS-01 push without identity
  topic   = google_pubsub_topic.bad.id
  push_config { push_endpoint = "https://example.com/push" }
}

resource "google_cloud_scheduler_job" "bad" {
  project  = local.bad
  region   = var.region
  name     = "bench-http" # SC-01 plain HTTP, SC-02 no identity
  schedule = "0 0 1 1 *"
  paused   = true
  http_target { uri = "http://example.com/" }
  depends_on = [google_project_service.bad]
}

# --- keys, secrets, images, builds

resource "google_kms_key_ring" "bad" {
  project    = local.bad
  name       = "bench-${local.tag}"
  location   = var.region
  depends_on = [google_project_service.bad]
}

resource "google_kms_crypto_key" "bad" {
  name                       = "bench-short" # KMS-01 destroyed after one day
  key_ring                   = google_kms_key_ring.bad.id
  destroy_scheduled_duration = "86400s"
}

resource "google_secret_manager_secret" "bad" {
  project   = local.bad
  secret_id = "bench-secret"
  replication {
    auto {}
  }
  depends_on = [google_project_service.bad]
}

# SEC-01: everyone with a Google account may read the secret. It has no value
resource "google_secret_manager_secret_iam_member" "public" {
  count     = var.allow_public_data ? 1 : 0
  project   = local.bad
  secret_id = google_secret_manager_secret.bad.secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = "allAuthenticatedUsers"
}

resource "google_artifact_registry_repository" "bad" {
  project       = local.bad
  location      = var.region
  repository_id = "bench" # AR-01 tags can move
  format        = "DOCKER"
  depends_on    = [google_project_service.bad]
}

resource "google_cloudbuild_worker_pool" "bad" {
  project  = local.bad
  name     = "bench-pool" # CB-01 workers reach the internet
  location = var.region
  worker_config {
    machine_type   = "e2-medium"
    no_external_ip = false
  }
  depends_on = [google_project_service.bad]
}

# --- names, logs, images

resource "google_dns_managed_zone" "bad" {
  project    = local.bad
  name       = "bench"
  dns_name   = "bench-${local.tag}.example.com."
  depends_on = [google_project_service.bad]
}

resource "google_dns_record_set" "dangling" {
  project      = local.bad
  managed_zone = google_dns_managed_zone.bad.name
  name         = "files.${google_dns_managed_zone.bad.dns_name}" # DNS-01 the bucket does not exist
  type         = "CNAME"
  ttl          = 300
  rrdatas      = ["c.storage.googleapis.com."]
}

resource "google_logging_project_sink" "excluding" {
  project     = local.bad
  name        = "bench-excluding" # LOG-01 drops audit logs
  destination = "storage.googleapis.com/${google_storage_bucket.bad.name}"
  exclusions {
    name   = "no-audit"
    filter = "logName:\"cloudaudit.googleapis.com\""
  }
}

resource "google_logging_project_sink" "off" {
  project     = local.bad
  name        = "bench-off" # LOG-02 switched off
  destination = "storage.googleapis.com/${google_storage_bucket.bad.name}"
  disabled    = true
}

resource "google_binary_authorization_policy" "bad" {
  project = local.bad # BIN-01 allows every image
  default_admission_rule {
    evaluation_mode  = "ALWAYS_ALLOW"
    enforcement_mode = "ENFORCED_BLOCK_AND_AUDIT_LOG"
  }
  depends_on = [google_project_service.bad]
}
