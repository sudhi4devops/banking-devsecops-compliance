variable "repositories" {
  description = "Repositories governed as regulated (in PCI DSS scope)"
  type        = set(string)
  default = [
    "payments-api-encryption",
    "banking-secure-landing-zone",
    "vault-pki-secrets-management",
    "banking-devsecops-compliance",
    "banking-resilience-dr",
    "cuda-fraud-detection-gpu",
  ]
}

variable "required_approvals" {
  description = "Independent approvals needed to merge to the default branch"
  type        = number
  default     = 2

  validation {
    condition     = var.required_approvals >= 1
    error_message = "At least one independent approval (four-eyes) is mandatory."
  }
}

variable "required_checks" {
  description = "Status checks that must pass before merge"
  type        = list(string)
  default     = ["ci"]
}
