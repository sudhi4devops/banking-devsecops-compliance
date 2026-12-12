"""Collect delivery-process evidence from GitHub and map it to PCI DSS controls.

Auditors usually ask for screenshots of branch protection and a sample of approved changes.
This produces the same evidence continuously, as signed-off JSON and Markdown, from the API:

    GITHUB_TOKEN=... python -m compliance.evidence --repo owner/name --out reports/
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path

import yaml

Getter = Callable[[str], tuple[int, object]]
CONTROLS_FILE = Path(__file__).resolve().parent.parent / "controls" / "pci-dss-4.0.1.yaml"


@dataclass
class CheckResult:
    check: str
    status: str  # PASS | FAIL | UNKNOWN
    detail: str


def github_getter(token: str | None) -> Getter:
    def get(path: str) -> tuple[int, object]:
        req = urllib.request.Request(
            f"https://api.github.com{path}",
            headers={
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                **({"Authorization": f"Bearer {token}"} if token else {}),
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:  # noqa: S310 - fixed https host
                return resp.status, json.loads(resp.read() or b"null")
        except urllib.error.HTTPError as exc:
            return exc.code, None

    return get


class Collector:
    def __init__(self, repo: str, get: Getter, min_approvals: int = 1, sample: int = 20) -> None:
        self.repo, self.get, self.min_approvals, self.sample = repo, get, min_approvals, sample
        status, meta = get(f"/repos/{repo}")
        if status != 200 or not isinstance(meta, dict):
            raise RuntimeError(f"cannot read repository {repo} (HTTP {status})")
        self.meta = meta
        self.branch = meta.get("default_branch", "main")
        status, rules = get(f"/repos/{repo}/rules/branches/{self.branch}")
        self.rules = rules if status == 200 and isinstance(rules, list) else []

    def _rule(self, rule_type: str) -> dict | None:
        return next((r for r in self.rules if r.get("type") == rule_type), None)

    # ---- checks ---------------------------------------------------------------------------
    def pr_review_required(self) -> CheckResult:
        rule = self._rule("pull_request")
        n = (rule or {}).get("parameters", {}).get("required_approving_review_count", 0)
        ok = n >= self.min_approvals
        return CheckResult(
            "pr_review_required", "PASS" if ok else "FAIL", f"{n} approving review(s) required on {self.branch}"
        )

    def code_owners_review_required(self) -> CheckResult:
        rule = self._rule("pull_request")
        ok = bool((rule or {}).get("parameters", {}).get("require_code_owner_review"))
        return CheckResult(
            "code_owners_review_required",
            "PASS" if ok else "FAIL",
            "code owner review required" if ok else "code owner review not enforced",
        )

    def signed_commits_required(self) -> CheckResult:
        ok = self._rule("required_signatures") is not None
        return CheckResult(
            "signed_commits_required",
            "PASS" if ok else "FAIL",
            "signed commits enforced" if ok else "unsigned commits allowed",
        )

    def required_status_checks(self) -> CheckResult:
        rule = self._rule("required_status_checks")
        checks = [c.get("context") for c in (rule or {}).get("parameters", {}).get("required_status_checks", [])]
        return CheckResult(
            "required_status_checks",
            "PASS" if checks else "FAIL",
            f"required checks: {', '.join(checks)}" if checks else "no required status checks",
        )

    def no_force_push(self) -> CheckResult:
        ok = self._rule("non_fast_forward") is not None
        return CheckResult(
            "no_force_push", "PASS" if ok else "FAIL", "force pushes blocked" if ok else "force pushes allowed"
        )

    def no_branch_deletion(self) -> CheckResult:
        ok = self._rule("deletion") is not None
        return CheckResult(
            "no_branch_deletion", "PASS" if ok else "FAIL", "branch deletion blocked" if ok else "branch can be deleted"
        )

    def codeowners_file_present(self) -> CheckResult:
        for path in (".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS"):
            if self.get(f"/repos/{self.repo}/contents/{path}")[0] == 200:
                return CheckResult("codeowners_file_present", "PASS", path)
        return CheckResult("codeowners_file_present", "FAIL", "no CODEOWNERS file")

    def secret_scanning_enabled(self) -> CheckResult:
        sa = self.meta.get("security_and_analysis") or {}
        state = (sa.get("secret_scanning") or {}).get("status")
        if state is None:
            return CheckResult("secret_scanning_enabled", "UNKNOWN", "not visible with this token")
        return CheckResult(
            "secret_scanning_enabled", "PASS" if state == "enabled" else "FAIL", f"secret scanning {state}"
        )

    def push_protection_enabled(self) -> CheckResult:
        # Push protection blocks a push that contains a detected secret, before it reaches the repository
        sa = self.meta.get("security_and_analysis") or {}
        state = (sa.get("secret_scanning_push_protection") or {}).get("status")
        if state is None:
            return CheckResult("push_protection_enabled", "UNKNOWN", "not visible with this token")
        return CheckResult(
            "push_protection_enabled",
            "PASS" if state == "enabled" else "FAIL",
            f"secret scanning push protection {state}",
        )

    def dependency_alerts_enabled(self) -> CheckResult:
        status, _ = self.get(f"/repos/{self.repo}/vulnerability-alerts")
        if status == 204:
            return CheckResult("dependency_alerts_enabled", "PASS", "Dependabot alerts enabled")
        if status == 404:
            return CheckResult("dependency_alerts_enabled", "FAIL", "Dependabot alerts disabled")
        return CheckResult("dependency_alerts_enabled", "UNKNOWN", f"HTTP {status}")

    def no_open_critical_dependency_alerts(self) -> CheckResult:
        status, alerts = self.get(f"/repos/{self.repo}/dependabot/alerts?state=open&severity=critical&per_page=100")
        if status != 200 or not isinstance(alerts, list):
            return CheckResult("no_open_critical_dependency_alerts", "UNKNOWN", f"HTTP {status}")
        return CheckResult(
            "no_open_critical_dependency_alerts",
            "PASS" if not alerts else "FAIL",
            f"{len(alerts)} open critical alert(s)",
        )

    def merged_prs_independently_approved(self) -> CheckResult:
        status, prs = self.get(f"/repos/{self.repo}/pulls?state=closed&base={self.branch}&per_page={self.sample}")
        if status != 200 or not isinstance(prs, list):
            return CheckResult("merged_prs_independently_approved", "UNKNOWN", f"HTTP {status}")
        merged = [p for p in prs if p.get("merged_at")]
        if not merged:
            return CheckResult("merged_prs_independently_approved", "UNKNOWN", "no merged pull requests to sample")
        violations = []
        for pr in merged:
            author = pr["user"]["login"]
            _, reviews = self.get(f"/repos/{self.repo}/pulls/{pr['number']}/reviews")
            approvers = {r["user"]["login"] for r in reviews or [] if r.get("state") == "APPROVED"}
            if len(approvers - {author}) < self.min_approvals:
                violations.append(f"#{pr['number']}")
        detail = f"{len(merged) - len(violations)}/{len(merged)} merged PRs approved by someone other than the author"
        if violations:
            detail += f"; not independently approved: {', '.join(violations)}"
        return CheckResult("merged_prs_independently_approved", "FAIL" if violations else "PASS", detail)

    def run(self) -> dict[str, CheckResult]:
        names = [
            "pr_review_required",
            "code_owners_review_required",
            "signed_commits_required",
            "required_status_checks",
            "no_force_push",
            "no_branch_deletion",
            "codeowners_file_present",
            "secret_scanning_enabled",
            "push_protection_enabled",
            "dependency_alerts_enabled",
            "no_open_critical_dependency_alerts",
            "merged_prs_independently_approved",
        ]
        return {n: getattr(self, n)() for n in names}


def evaluate(results: dict[str, CheckResult], controls_file: Path = CONTROLS_FILE) -> list[dict]:
    catalog = yaml.safe_load(controls_file.read_text())
    out = []
    for control in catalog["controls"]:
        statuses = [results[c].status for c in control["checks"]]
        status = "FAIL" if "FAIL" in statuses else ("UNKNOWN" if "UNKNOWN" in statuses else "PASS")
        out.append(
            {
                "id": control["id"],
                "title": control["title"],
                "status": status,
                "checks": [asdict(results[c]) for c in control["checks"]],
            }
        )
    return out


def write_reports(repo: str, controls: list[dict], out_dir: Path) -> tuple[Path, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    generated = datetime.now(UTC).isoformat()
    body = {"repository": repo, "framework": "PCI DSS v4.0.1", "generated_at": generated, "controls": controls}
    payload = json.dumps(body, indent=2, sort_keys=True)
    digest = hashlib.sha256(payload.encode()).hexdigest()
    slug = repo.replace("/", "_")
    json_path = out_dir / f"evidence-{slug}.json"
    json_path.write_text(json.dumps({**body, "sha256": digest}, indent=2, sort_keys=True))

    icon = {"PASS": "✅", "FAIL": "❌", "UNKNOWN": "⚠️"}
    lines = [
        f"# Delivery-process evidence: `{repo}`",
        "",
        f"Framework: **PCI DSS v4.0.1** · Generated: `{generated}` · SHA-256: `{digest[:16]}…`",
        "",
        "| Requirement | Control | Status | Evidence |",
        "|---|---|---|---|",
    ]
    for c in controls:
        evidence = "<br>".join(f"{x['check']}: {x['detail']}" for x in c["checks"])
        lines.append(f"| {c['id']} | {c['title']} | {icon[c['status']]} {c['status']} | {evidence} |")
    md_path = out_dir / f"evidence-{slug}.md"
    md_path.write_text("\n".join(lines) + "\n")
    return json_path, md_path


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--repo", required=True)
    ap.add_argument("--out", type=Path, default=Path("reports"))
    ap.add_argument("--min-approvals", type=int, default=1)
    ap.add_argument("--strict", action="store_true", help="exit 1 if any control FAILs")
    args = ap.parse_args(argv)

    collector = Collector(args.repo, github_getter(os.getenv("GITHUB_TOKEN")), args.min_approvals)
    controls = evaluate(collector.run())
    json_path, md_path = write_reports(args.repo, controls, args.out)
    print(md_path.read_text())
    print(f"Evidence written to {json_path} and {md_path}")
    return 1 if args.strict and any(c["status"] == "FAIL" for c in controls) else 0


if __name__ == "__main__":
    sys.exit(main())
