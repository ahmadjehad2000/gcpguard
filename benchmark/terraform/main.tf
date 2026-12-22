# A folder with mistakes on purpose, and one clean project next to them.
#
# Never apply this to a folder that holds anything else. Everything here is insecure by design.
# Read benchmark/README.md first.

terraform {
  required_version = ">= 1.9"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 7.0"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.6"
    }
    tls = {
      source  = "hashicorp/tls"
      version = "~> 4.0"
    }
  }
}

provider "google" {
  region = var.region
}

resource "random_id" "run" {
  byte_length = 3
}

locals {
  tag = random_id.run.hex
  apis = [
    "artifactregistry.googleapis.com", "bigquery.googleapis.com", "binaryauthorization.googleapis.com",
    "cloudasset.googleapis.com", "cloudbuild.googleapis.com", "cloudkms.googleapis.com",
    "cloudresourcemanager.googleapis.com", "cloudscheduler.googleapis.com", "compute.googleapis.com",
    "dns.googleapis.com", "firestore.googleapis.com", "iam.googleapis.com",
    "iamcredentials.googleapis.com", "logging.googleapis.com", "orgpolicy.googleapis.com",
    "pubsub.googleapis.com", "run.googleapis.com", "secretmanager.googleapis.com",
    "serviceusage.googleapis.com", "storage.googleapis.com",
  ]
}

resource "google_folder" "bench" {
  display_name        = "gcpguard-benchmark-${local.tag}"
  parent              = var.parent
  deletion_protection = false
}

resource "google_folder" "inner" {
  display_name        = "inner-${local.tag}"
  parent              = google_folder.bench.name
  deletion_protection = false
}

resource "google_project" "bad" {
  name                = "gcpguard bad"
  project_id          = "gg-bad-${local.tag}"
  folder_id           = google_folder.inner.name
  billing_account     = var.billing_account
  auto_create_network = false
  deletion_policy     = "DELETE"
}

resource "google_project" "other" {
  name                = "gcpguard other"
  project_id          = "gg-other-${local.tag}"
  folder_id           = google_folder.bench.name
  billing_account     = var.billing_account
  auto_create_network = false
  deletion_policy     = "DELETE"
}

resource "google_project" "clean" {
  name                = "gcpguard clean"
  project_id          = "gg-clean-${local.tag}"
  folder_id           = google_folder.bench.name
  billing_account     = var.billing_account
  auto_create_network = false
  deletion_policy     = "DELETE"
}

resource "google_project_service" "bad" {
  for_each           = toset(local.apis)
  project            = google_project.bad.project_id
  service            = each.value
  disable_on_destroy = false
}

resource "google_project_service" "clean" {
  for_each           = toset(["compute.googleapis.com", "iam.googleapis.com", "pubsub.googleapis.com", "storage.googleapis.com"])
  project            = google_project.clean.project_id
  service            = each.value
  disable_on_destroy = false
}

resource "google_project_service" "other" {
  for_each           = toset(["iam.googleapis.com", "iamcredentials.googleapis.com", "compute.googleapis.com"])
  project            = google_project.other.project_id
  service            = each.value
  disable_on_destroy = false
}
