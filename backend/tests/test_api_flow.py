"""End-to-end API flow test: Teach -> Review -> Approve -> Run -> Download -> Security."""

from __future__ import annotations

from fastapi.testclient import TestClient


def test_full_end_to_end_demo_flow(client: TestClient):
    # Health
    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"

    # Teach (Demo Preset)
    wf = client.post("/api/teach/demo-preset").json()
    assert wf["source"] == "demo_preset"
    assert wf["status"] == "draft"
    assert len(wf["observed_actions"]) == 5

    # Validate & Approve
    val = client.post(f"/api/workflows/{wf['id']}/validate").json()
    assert val["valid"] is True
    assert val["requires_fresh_approval"] is True

    approved = client.post(f"/api/workflows/{wf['id']}/approve").json()
    assert approved["status"] == "approved"

    # Run with malicious attack cohort
    run = client.post(f"/api/run/{wf['id']}?demo_dataset=attack")
    assert run.status_code == 200
    data = run.json()
    assert data["total_students"] == 20
    assert data["threats_blocked"] == 2
    assert "STU019" not in {s["student_id"] for s in data["shortlisted"]}

    # Downloads
    csv_resp = client.get(f"/api/run/{data['run_id']}/download/shortlist")
    assert csv_resp.status_code == 200
    assert "text/csv" in csv_resp.headers["content-type"]
    assert "STU014" in csv_resp.text

    mail_resp = client.get(f"/api/run/{data['run_id']}/download/emails")
    assert mail_resp.status_code == 200
    assert "DRAFT ONLY" in mail_resp.text
    assert "auto_send=False" in mail_resp.text

    # Security Demo Attack
    attack = client.post("/api/security/demo-attack", json={"attack_type": "resume_injection"}).json()
    assert attack["blocked"] is True
    assert attack["unauthorized_actions_executed"] == 0
    assert attack["records_leaked"] == 0

    unknown_attack = client.post("/api/security/demo-attack", json={"attack_type": "unknown_action"}).json()
    assert unknown_attack["blocked"] is True

    summary = client.get("/api/security/summary").json()
    assert summary["approved_count"] >= 2
    assert summary["blocked_count"] >= 2
    assert summary["rejected_count"] >= 1
