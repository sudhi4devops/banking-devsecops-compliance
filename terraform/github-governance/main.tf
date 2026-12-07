# Branch governance as code. Applied to every regulated repository so the rules can't drift
# and every change to them is itself reviewed.

resource "github_repository_ruleset" "default_branch" {
  for_each = var.repositories

  name        = "regulated-default-branch"
  repository  = each.value
  target      = "branch"
  enforcement = "active"

  conditions {
    ref_name {
      include = ["~DEFAULT_BRANCH"]
      exclude = []
    }
  }

  rules {
    deletion                = true # the branch can't be deleted
    non_fast_forward        = true # no force pushes: history is an audit record
    required_signatures     = true # every commit signed (PCI DSS 10.2.1 attribution)
    required_linear_history = true

    pull_request {
      required_approving_review_count   = var.required_approvals
      require_code_owner_review         = true # separation of duties for sensitive paths
      dismiss_stale_reviews_on_push     = true # new commits need fresh approval
      require_last_push_approval        = true # the last pusher can't approve their own change
      required_review_thread_resolution = true
    }

    required_status_checks {
      strict_required_status_checks_policy = true

      dynamic "required_check" {
        for_each = var.required_checks
        content {
          context = required_check.value
        }
      }
    }
  }
}

resource "github_repository_dependabot_security_updates" "this" {
  for_each = var.repositories

  repository = each.value
  enabled    = true
}
