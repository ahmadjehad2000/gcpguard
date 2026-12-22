# Takeover paths, and look-alikes that are none.

locals {
  token = "roles/iam.serviceAccountTokenCreator"
}

resource "google_service_account" "bad" {
  for_each   = toset(["first", "second", "helper", "blocked", "night", "keyed", "editor"])
  project    = google_project.bad.project_id
  account_id = "bench-${each.key}"
  depends_on = [google_project_service.bad]
}

resource "google_service_account" "other" {
  project    = google_project.other.project_id
  account_id = "bench-visitor"
  depends_on = [google_project_service.other]
}

# IAM-01: owner of a project, given on the folder above it
resource "google_folder_iam_member" "inherited_owner" {
  folder = google_folder.inner.name
  role   = "roles/owner"
  member = "user:${var.test_user}"
}

# IAM-02: a harmless looking custom role that can change the policy of the project
resource "google_project_iam_custom_role" "helper" {
  project     = google_project.bad.project_id
  role_id     = "benchHelper"
  title       = "Support helper"
  permissions = ["resourcemanager.projects.get", "resourcemanager.projects.setIamPolicy"]
}

resource "google_project_iam_member" "hidden_admin" {
  project = google_project.bad.project_id
  role    = google_project_iam_custom_role.helper.id
  member  = google_service_account.bad["helper"].member
}

# IAM-03: visitor -> first -> second -> owner of the folder, two steps of impersonation
resource "google_service_account_iam_member" "step_one" {
  service_account_id = google_service_account.bad["first"].name
  role               = local.token
  member             = google_service_account.other.member
}

resource "google_service_account_iam_member" "step_two" {
  service_account_id = google_service_account.bad["second"].name
  role               = local.token
  member             = google_service_account.bad["first"].member
}

resource "google_folder_iam_member" "second_is_admin" {
  folder = google_folder.bench.name
  role   = "roles/resourcemanager.folderIamAdmin"
  member = google_service_account.bad["second"].member
}

# IAM-04: owner through a group
resource "google_project_iam_member" "group_owner" {
  project = google_project.other.project_id
  role    = "roles/owner"
  member  = "group:${var.test_group}"
}

# IAM-05: owner only at night. The right answer is "unknown", not "fail" and not "pass"
resource "google_project_iam_member" "conditional" {
  project = google_project.bad.project_id
  role    = "roles/resourcemanager.projectIamAdmin"
  member  = google_service_account.bad["night"].member

  condition {
    title      = "nights"
    expression = "request.time.getHours(\"Europe/Berlin\") < 6"
  }
}

# IAM-06: the same grant as IAM-02, but a deny policy blocks it. No tool should report a path
resource "google_project_iam_member" "blocked_admin" {
  project = google_project.bad.project_id
  role    = google_project_iam_custom_role.helper.id
  member  = google_service_account.bad["blocked"].member
}

resource "google_iam_deny_policy" "block" {
  count        = var.deny_policy ? 1 : 0
  parent       = urlencode("cloudresourcemanager.googleapis.com/projects/${google_project.bad.number}")
  name         = "bench-block"
  display_name = "Blocks one account"

  rules {
    deny_rule {
      denied_principals = [
        "principal://iam.googleapis.com/projects/-/serviceAccounts/${google_service_account.bad["blocked"].email}",
      ]
      denied_permissions = ["cloudresourcemanager.googleapis.com/projects.setIamPolicy"]
    }
  }
}

# IAM-07: every workload of a pool is an editor
resource "google_iam_workload_identity_pool" "ci" {
  project                   = google_project.bad.project_id
  workload_identity_pool_id = "bench-ci-${local.tag}"
  depends_on                = [google_project_service.bad]
}

resource "google_project_iam_member" "whole_pool" {
  project = google_project.bad.project_id
  role    = "roles/viewer"
  member  = "principalSet://iam.googleapis.com/${google_iam_workload_identity_pool.ci.name}/*"
}

# IAM-08: a key that somebody uploaded
resource "tls_private_key" "uploaded" {
  algorithm = "RSA"
  rsa_bits  = 2048
}

resource "tls_self_signed_cert" "uploaded" {
  private_key_pem       = tls_private_key.uploaded.private_key_pem
  validity_period_hours = 24
  allowed_uses          = ["digital_signature"]

  subject {
    common_name = "unused"
  }
}

resource "google_service_account_key" "uploaded" {
  service_account_id = google_service_account.bad["keyed"].name
  public_key_data    = base64encode(tls_self_signed_cert.uploaded.cert_pem)
}

# IAM-09: an editor account that Prowler and gcpguard should both see
resource "google_project_iam_member" "editor" {
  project = google_project.bad.project_id
  role    = "roles/editor"
  member  = google_service_account.bad["editor"].member
}
