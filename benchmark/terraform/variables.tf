variable "parent" {
  description = "Where the test folder is created: organizations/123 or folders/123. Use a test organization."
  type        = string

  validation {
    condition     = can(regex("^(organizations|folders)/[0-9]+$", var.parent))
    error_message = "Write organizations/123 or folders/123."
  }
}

variable "billing_account" {
  description = "Billing account for the three test projects."
  type        = string
}

variable "test_user" {
  description = "Email of a user that you control, for example a second account of your own."
  type        = string
}

variable "test_group" {
  description = "Email of a Google group that you control. It needs at least one member."
  type        = string
}

variable "region" {
  description = "Region for all resources."
  type        = string
  default     = "europe-west1"
}

variable "allow_public_data" {
  description = "Also create grants to allUsers. Organization policies often forbid them."
  type        = bool
  default     = false
}

variable "deny_policy" {
  description = "Also create the deny policy. It needs roles/iam.denyAdmin on the organization."
  type        = bool
  default     = true
}
