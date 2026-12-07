output "governed_repositories" {
  description = "Repositories with the regulated ruleset applied"
  value       = sort(tolist(var.repositories))
}
