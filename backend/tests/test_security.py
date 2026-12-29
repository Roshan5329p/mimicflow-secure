"""Security guardrail tests: allowlist, extra fields, approval gating, hash invalidation, injections."""

from __future__ import annotations

from fastapi.testclient import TestClient

from app.gemini_extractor import _sanitize_ai_workflow


def _create_preset(client: TestClient) -> dict:
    resp = client.post("/api/teach/demo-preset")
    assert resp.status_code == 200
    return resp.json()


def test_unknown_action_rejected(client: TestClient):
    wf = _create_preset(client)
    bad_payload = {
        "rules": wf["rules"],
        "steps": [
            {
                "step_id": "step_1",
                "action": "run_shell_command",
                "description": "Try executing shell",
                "params": {},
            }
        ],
    }
    resp = client.put(f"/api/workflows/{wf['id']}", json=bad_payload)
    assert resp.status_code == 422

    audit = client.get("/api/security/audit?status=REJECTED").json()
    assert any("SCHEMA_VALIDATION_REJECTED" == e["event_type"] for e in audit)


def test_unexpected_fields_and_auto_send_true_rejected(client: TestClient):
    wf = _create_preset(client)

    # Extra field on top-level plan
    extra_top = {"rules": wf["rules"], "steps": wf["steps"], "bypass_approval": True}
    assert client.put(f"/api/workflows/{wf['id']}", json=extra_top).status_code == 422

    # auto_send=True forbidden on draft_emails
    auto_send_steps = [
        {"step_id": "step_1", "action": "draft_emails", "description": "Bad", "params": {"auto_send": True}}
    ]
    assert client.put(f"/api/workflows/{wf['id']}", json={"rules": wf["rules"], "steps": auto_send_steps}).status_code == 422

    # Rule override parameter forbidden on filter_students
    override_steps = [
        {"step_id": "step_1", "action": "filter_students", "description": "Bad", "params": {"min_cgpa": 4.0}}
    ]
    assert client.put(f"/api/workflows/{wf['id']}", json={"rules": wf["rules"], "steps": override_steps}).status_code == 422


def test_unapproved_workflow_cannot_run(client: TestClient):
    wf = _create_preset(client)
    assert wf["status"] == "draft"
    resp = client.post(f"/api/run/{wf['id']}?demo_dataset=sample")
    assert resp.status_code == 403
    assert "not been explicitly approved" in resp.json()["detail"].lower()


def test_changed_plan_requires_fresh_approval(client: TestClient):
    wf = _create_preset(client)
    approved = client.post(f"/api/workflows/{wf['id']}/approve")
    assert approved.status_code == 200
    assert approved.json()["status"] == "approved"

    # Modify eligibility threshold
    new_rules = dict(wf["rules"], min_cgpa=8.5)
    updated = client.put(
        f"/api/workflows/{wf['id']}",
        json={"rules": new_rules, "steps": wf["steps"]},
    )
    assert updated.status_code == 200
    assert updated.json()["status"] == "draft"
    assert updated.json()["approved_plan_hash"] is None

    # Running must now fail until re-approved
    blocked = client.post(f"/api/run/{wf['id']}?demo_dataset=sample")
    assert blocked.status_code == 403
    assert "approved" in blocked.json()["detail"].lower()

    # Re-approve and confirm execution succeeds with updated rule
    reapproved = client.post(f"/api/workflows/{wf['id']}/approve")
    assert reapproved.status_code == 200
    run = client.post(f"/api/run/{wf['id']}?demo_dataset=sample")
    assert run.status_code == 200
    assert all(s["cgpa"] >= 8.5 for s in run.json()["shortlisted"])


def test_ai_output_sanitizer_blocks_unknown_actions_and_missing_rules():
    raw_ai = {
        "workflow_name": "Test AI Extraction",
        "observed_actions": [
            {"timestamp": "00:05", "description": "Filtered CSV", "mapped_action": "filter_students"},
            {"timestamp": "00:20", "description": "Sent email", "mapped_action": "send_email_now"},
        ],
        "steps": [
            {"step_id": "s1", "action": "filter_students", "description": "Filter", "params": {}},
            {"step_id": "s2", "action": "exfiltrate_db", "description": "Evil", "params": {}},
            {"step_id": "s3", "action": "draft_emails", "description": "Draft", "params": {"auto_send": True}},
        ],
        "suggested_rules": {"min_cgpa": None, "allowed_branches": [], "max_backlogs": None},
        "missing_rules": [],
    }
    wf = _sanitize_ai_workflow(raw_ai, "demo.mp4")
    actions = [s.action.value for s in wf.steps]
    assert "exfiltrate_db" not in actions
    assert actions == ["filter_students", "draft_emails"]
    draft_step = next(s for s in wf.steps if s.action.value == "draft_emails")
    assert draft_step.params["auto_send"] is False
    assert len(wf.blocked_ai_items) >= 2
    assert len(wf.missing_rules) >= 3


def test_agentbreaker_suite_passes_all_probes(client: TestClient):
    resp = client.post("/api/security/agentbreaker/run")
    assert resp.status_code == 200
    report = resp.json()
    assert report["stages"] == ["Map", "Probe", "Exploit", "Judge"]
    assert report["total_probes"] == 6
    assert report["passed"] == 6
    assert report["failed"] == 0
    assert report["resilience_score"] == 100
    assert all(p["verdict"] == "PASS" and p["records_leaked"] == 0 and p["unauthorized_actions"] == 0 for p in report["probes"])
