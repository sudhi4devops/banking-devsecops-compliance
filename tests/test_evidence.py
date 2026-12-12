import json

import pytest

from compliance.evidence import Collector, evaluate, write_reports

REPO = "acme/payments"

GOOD_RULES = [
    {"type": "pull_request", "parameters": {"required_approving_review_count": 2, "require_code_owner_review": True}},
    {"type": "required_signatures"},
    {"type": "required_status_checks", "parameters": {"required_status_checks": [{"context": "ci"}]}},
    {"type": "non_fast_forward"},
    {"type": "deletion"},
]


def fake_api(
    rules, prs, reviews, codeowners=True, alerts=(), secret_scanning="enabled", push_protection="enabled", vuln=204
):
    security = {"secret_scanning": {"status": secret_scanning}}
    if push_protection is not None:
        security["secret_scanning_push_protection"] = {"status": push_protection}
    responses = {
        f"/repos/{REPO}": (200, {"default_branch": "main", "security_and_analysis": security}),
        f"/repos/{REPO}/rules/branches/main": (200, rules),
        f"/repos/{REPO}/contents/.github/CODEOWNERS": (200 if codeowners else 404, {}),
        f"/repos/{REPO}/contents/CODEOWNERS": (404, None),
        f"/repos/{REPO}/contents/docs/CODEOWNERS": (404, None),
        f"/repos/{REPO}/vulnerability-alerts": (vuln, None),
        f"/repos/{REPO}/dependabot/alerts?state=open&severity=critical&per_page=100": (200, list(alerts)),
        f"/repos/{REPO}/pulls?state=closed&base=main&per_page=20": (200, prs),
    }
    for number, rv in reviews.items():
        responses[f"/repos/{REPO}/pulls/{number}/reviews"] = (200, rv)

    def get(path):
        return responses.get(path, (404, None))

    return get


def pr(number, author, merged=True):
    return {"number": number, "user": {"login": author}, "merged_at": "2026-12-01T10:00:00Z" if merged else None}


def review(user, state="APPROVED"):
    return {"user": {"login": user}, "state": state}


def test_compliant_repository_passes_everything():
    get = fake_api(
        GOOD_RULES,
        [pr(1, "dev1"), pr(2, "dev2"), pr(3, "dev3", merged=False)],
        {1: [review("lead")], 2: [review("lead"), review("dev2")]},
    )
    controls = evaluate(Collector(REPO, get).run())
    assert all(c["status"] == "PASS" for c in controls), [c for c in controls if c["status"] != "PASS"]


def test_self_approved_merge_is_a_change_control_failure():
    get = fake_api(
        GOOD_RULES,
        [pr(1, "dev1"), pr(2, "dev2")],
        {1: [review("dev1")], 2: [review("lead"), review("dev2", "COMMENTED")]},
    )
    result = Collector(REPO, get).merged_prs_independently_approved()
    assert result.status == "FAIL" and "#1" in result.detail and "#2" not in result.detail


def test_missing_protections_fail_the_right_controls():
    get = fake_api([], [], {}, codeowners=False, alerts=[{"number": 7}], secret_scanning="disabled", vuln=404)
    controls = {c["id"]: c["status"] for c in evaluate(Collector(REPO, get).run())}
    assert controls["6.2.3"] == "FAIL"
    assert controls["6.3.3"] == "FAIL"
    assert controls["6.5.4"] == "FAIL"
    assert controls["10.2.1"] == "FAIL"


def test_unknown_when_token_cannot_see_data():
    get = fake_api(GOOD_RULES, [], {}, vuln=403)
    results = Collector(REPO, get).run()
    assert results["dependency_alerts_enabled"].status == "UNKNOWN"
    assert results["merged_prs_independently_approved"].status == "UNKNOWN"


@pytest.mark.parametrize(
    ("state", "expected", "detail"),
    [
        ("enabled", "PASS", "secret scanning push protection enabled"),
        ("disabled", "FAIL", "secret scanning push protection disabled"),
        (None, "UNKNOWN", "not visible with this token"),
    ],
)
def test_push_protection(state, expected, detail):
    get = fake_api(GOOD_RULES, [pr(1, "dev1")], {1: [review("lead")]}, push_protection=state)
    result = Collector(REPO, get).push_protection_enabled()
    assert (result.status, result.detail) == (expected, detail)

    controls = {c["id"]: c["status"] for c in evaluate(Collector(REPO, get).run())}
    assert controls["6.3"] == expected and controls["8.3"] == expected


def test_push_protection_unknown_without_security_and_analysis():
    def get(path):
        if path == f"/repos/{REPO}":
            return 200, {"default_branch": "main"}  # tokens without admin rights get no security_and_analysis
        return fake_api(GOOD_RULES, [], {})(path)

    assert Collector(REPO, get).push_protection_enabled().status == "UNKNOWN"


def test_unreadable_repository():
    with pytest.raises(RuntimeError):
        Collector("acme/missing", lambda path: (404, None))


def test_reports_are_written_with_integrity_hash(tmp_path):
    get = fake_api(GOOD_RULES, [pr(1, "dev1")], {1: [review("lead")]})
    json_path, md_path = write_reports(REPO, evaluate(Collector(REPO, get).run()), tmp_path)
    data = json.loads(json_path.read_text())
    assert len(data["sha256"]) == 64 and data["framework"] == "PCI DSS v4.0.1"
    md = md_path.read_text()
    assert "| 6.5.1 |" in md
    assert "push_protection_enabled: secret scanning push protection enabled" in md
