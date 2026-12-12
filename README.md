# Banking DevSecOps Compliance: Four-Eyes, Signed Supply Chain, PCI Evidence, PQC Readiness

![ci](https://github.com/sudhi4devops/banking-devsecops-compliance/actions/workflows/ci.yml/badge.svg)
![release](https://github.com/sudhi4devops/banking-devsecops-compliance/actions/workflows/release.yml/badge.svg)
![PCI DSS](https://img.shields.io/badge/PCI%20DSS-v4.0.1-1F3A5F)
![SLSA](https://img.shields.io/badge/SLSA-build%20provenance-4B0082)

Turns a bank's change-management and audit requirements into **automated, verifiable controls** on the
delivery pipeline:

- **Four-eyes and separation of duties**: nobody merges their own change, and the security team owns
  controls, pipelines and infrastructure code.
- **Signed, attributable history**: signed commits only, no force pushes, linear history.
- **Supply-chain integrity**: build once, then sign **SLSA build provenance** and an **SBOM** with Sigstore,
  and verify them before use.
- **Continuous compliance evidence**: a collector reads the live GitHub configuration and maps it to
  **PCI DSS v4.0.1** requirements, weekly, with tamper-evident reports kept 400 days.
- **Post-quantum readiness**: a **cryptographic inventory** (CBOM) scanner classifies every algorithm as
  broken, quantum-vulnerable or quantum-safe, and broken crypto blocks the merge.

See **[docs/change-management.md](docs/change-management.md)** for the full flow and control mapping.

## Components

| Component | What it does |
|---|---|
| `terraform/github-governance` | **Branch rulesets as code** for every regulated repo: 2 approvals, code-owner review, last-push approval, signed commits, strict status checks, no force push or deletion; Dependabot security updates on |
| `.github/workflows/pr-governance.yml` | PR gates: **four-eyes** (approval by a non-author) and **all commits verified** |
| `.github/workflows/release.yml` | Wheel + SPDX SBOM → `attest-build-provenance` + `attest-sbom` → `gh attestation verify` |
| `compliance/evidence.py` | Reads rulesets, CODEOWNERS, secret scanning and push protection, Dependabot alerts and a **sample of merged PRs** (were they independently approved?), maps them to PCI DSS controls, writes JSON + Markdown with a SHA-256 |
| `controls/pci-dss-4.0.1.yaml` | Control catalog: requirement → automated checks (6.2.3, 6.2.4, 6.3, 6.3.2, 6.3.3, 6.5.1, 6.5.4, 7.2.1, 8.3, 10.2.1, 11.3.1) |
| `compliance/crypto_inventory.py` | CBOM-style scan of code and IaC: MD5/SHA-1/DES/RC4/ECB/TLS < 1.2/RSA < 2048 are **broken**; RSA/ECC/DH are **quantum-vulnerable** (migrate to ML-KEM / ML-DSA, FIPS 203/204); AES-256, SHA-2 and PQC are **safe** |
| `.github/workflows/weekly-evidence.yml` | Scheduled evidence for all banking repos, kept as artifacts for 400 days |

## Example evidence report

```text
| Requirement | Control                                                | Status  | Evidence |
|-------------|--------------------------------------------------------|---------|----------|
| 6.2.3       | Code is reviewed before release to production          | ✅ PASS | 2 approving review(s) required on main; 14/14 merged PRs approved by someone other than the author |
| 6.5.1       | Changes to production follow change-control procedures | ✅ PASS | force pushes blocked; branch deletion blocked |
| 10.2.1      | Audit logs capture individual user actions             | ❌ FAIL | unsigned commits allowed |
```

## Example crypto inventory

```text
$ crypto-inventory ../payments-api-encryption --exclude tests
Crypto inventory: 12 findings, PQC readiness: migration-needed
  QUANTUM_SAFE  AES-256  x3
  QUANTUM_VULN  ECC      x2
  QUANTUM_VULN  RSA      x1
  QUANTUM_SAFE  SHA-2    x6
```

Intentional uses, such as a test that proves TLS 1.1 is *refused*, are marked inline with
`# crypto-inventory: ignore`, so every exception is visible in code review.

## Use it

```bash
pip install -r requirements-dev.txt && pytest                 # 20 tests
python -m compliance.crypto_inventory path/to/repo --json cbom.json
GITHUB_TOKEN=... python -m compliance.evidence --repo sudhi4devops/payments-api-encryption --out reports

cd terraform/github-governance && terraform init && terraform apply   # GITHUB_OWNER + GITHUB_TOKEN set
```

## License

MIT
