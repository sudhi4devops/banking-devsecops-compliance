# Change management and segregation of duties

How a change reaches production in a regulated (PCI DSS / QCB) environment, and which control enforces
each step. Nothing here depends on people remembering a procedure: every gate is automated.

```mermaid
flowchart LR
  D[Developer: signed commits on a branch] --> PR[Pull request]
  PR --> G1{CI: tests, SAST, dependency audit,<br/>secret scan, IaC scan, policy gate}
  PR --> G2{Four-eyes: approval by someone<br/>other than the author}
  PR --> G3{Code owners: security team approves<br/>controls, pipelines, IaC}
  G1 & G2 & G3 --> M[Merge: linear history, no force push]
  M --> B[Build once: SBOM + SLSA provenance, signed]
  B --> V{Verify attestation}
  V --> E[GitHub environment 'prod':<br/>required reviewers = CAB approval]
  E --> P[Production]
  P --> EV[(Evidence: weekly report,<br/>400-day retention)]
```

| Step | Control | Enforced by | PCI DSS v4.0.1 |
|---|---|---|---|
| Every commit attributable | Signed commits required | Ruleset `required_signatures`, `pr-governance/signed-commits` | 10.2.1 |
| Independent review | ≥ 2 approvals, last pusher can't approve, stale approvals dismissed | Ruleset `pull_request`, `pr-governance/four-eyes` | 6.2.3, 6.5.1 |
| Separation of duties | Security team owns controls, pipelines and IaC | `CODEOWNERS` + `require_code_owner_review` | 6.5.4, 7.2.1 |
| Security testing before merge | Required status checks, strict (branch up to date) | Ruleset `required_status_checks` | 6.2.4, 11.3.1 |
| Secrets never reach the repository | Secret scanning push protection rejects pushes that contain a detected secret | Repository security settings; verified by the `push_protection_enabled` evidence check | 6.3, 8.3 |
| Tamper-proof history | No force push, no branch deletion, linear history | Ruleset | 6.5.1, 10.3 |
| Artifact integrity | Build once, signed SLSA provenance + SBOM, verified before use | `release.yml` | 6.3.2 |
| Production approval | Deployment needs reviewer approval (CAB) | GitHub environment protection rules | 6.5.1 |
| Continuous evidence | Weekly evidence per repo, hashed, retained 400 days | `weekly-evidence.yml` | 10.5.1, 12.4 |
| Crypto agility | Cryptographic inventory, broken algorithms block merge | `crypto-inventory` job | 12.3.3 |
