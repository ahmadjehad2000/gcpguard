output "folder" { value = google_folder.bench.name }
output "tag" { value = local.tag }
output "projects" {
  value = {
    bad   = google_project.bad.project_id
    other = google_project.other.project_id
    clean = google_project.clean.project_id
  }
}
output "project_numbers" {
  value = {
    bad   = google_project.bad.number
    other = google_project.other.number
    clean = google_project.clean.number
  }
}
output "group" { value = var.test_group }
