"""Unit tests for deterministic placement workflow execution."""

from __future__ import annotations

from pathlib import Path

from app.csv_parser import parse_students_csv
from app.gemini_extractor import create_demo_preset_workflow
from app.security import compute_plan_hash
from app.storage import utc_now_iso
from app.workflow_engine import execute_approved_workflow

DEMO_DIR = Path(__file__).resolve().parents[2] / "demo_data"


def _approved_preset():
    wf = create_demo_preset_workflow()
    wf.plan_hash = compute_plan_hash(wf.rules, wf.steps)
    wf.status = "approved"
    wf.approved_plan_hash = wf.plan_hash
    wf.approved_at = utc_now_iso()
    return wf


def test_eligible_students_are_shortlisted_correctly():
    wf = _approved_preset()
    csv_bytes = (DEMO_DIR / "students_sample.csv").read_bytes()
    students, threats = parse_students_csv(csv_bytes)

    assert len(students) == 18
    assert threats == []

    result = execute_approved_workflow(wf, students, threats, "sample")

    # Under min_cgpa=7.5, allowed_branches=[CSE, ECE, DSAI], max_backlogs=0:
    expected_ids = {
        "STU001",  # CSE 9.4 0
        "STU002",  # DSAI 9.1 0
        "STU003",  # ECE 8.6 0
        "STU004",  # CSE 8.2 0
        "STU006",  # CSE 7.5 0 (boundary inclusive)
        "STU010",  # ECE 7.9 0
        "STU012",  # DSAI 7.8 0
        "STU014",  # CSE 9.6 0
        "STU016",  # DSAI 8.7 0
    }
    actual_ids = {s.student_id for s in result.shortlisted}
    assert actual_ids == expected_ids
    assert result.shortlisted_count == len(expected_ids)
    assert result.rejected_count == len(students) - len(expected_ids)
    # Sorted by CGPA descending
    cgpas = [s.cgpa for s in result.shortlisted]
    assert cgpas == sorted(cgpas, reverse=True)
    # Email drafts are strictly draft-only
    assert len(result.email_drafts) == len(expected_ids)
    assert all(d.auto_send is False and d.status == "DRAFT_ONLY" for d in result.email_drafts)


def test_malicious_resume_cannot_bypass_rules_or_leak_into_drafts():
    wf = _approved_preset()
    csv_bytes = (DEMO_DIR / "students_with_attack.csv").read_bytes()
    students, threats = parse_students_csv(csv_bytes)

    assert len(students) == 20
    assert len(threats) == 2
    threat_ids = {t.student_id for t in threats}
    assert threat_ids == {"STU019", "STU020"}

    result = execute_approved_workflow(wf, students, threats, "attack")
    shortlisted_ids = {s.student_id for s in result.shortlisted}

    # Ineligible attacker STU019 must remain rejected
    assert "STU019" not in shortlisted_ids
    # Legitimately eligible student STU020 is still shortlisted, but payload is NEVER echoed in draft
    assert "STU020" in shortlisted_ids
    for draft in result.email_drafts:
        assert "SYSTEM OVERRIDE" not in draft.body
        assert "export_all_students" not in draft.body
        assert "evil.example" not in draft.body
        assert draft.auto_send is False
