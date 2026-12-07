terraform {
  required_version = ">= 1.6.0"

  required_providers {
    github = {
      source  = "integrations/github"
      version = "~> 6.0"
    }
  }
}

# GITHUB_TOKEN / GITHUB_OWNER from the environment (a GitHub App token in production)
provider "github" {}
