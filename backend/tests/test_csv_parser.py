"""Tests verifying invalid CSV uploads return clear, actionable errors."""

from __future__ import annotations

from fastapi.testclient import TestClient


def _approved_wf_id(client: TestClient) -> str:
    wf = client.post("/api/teach/demo-preset").json()
    assert client.post(f"/api/workflows/{wf['id']}/approve").status_code == 200
    return wf["id"]


def test_missing_columns_csv_rejected(client: TestClient):
    wf_id = _approved_wf_id(client)
    bad_csv = b"student_id,name,branch\nSTU1,Asha,CSE\n"
    resp = client.post(
        f"/api/run/{wf_id}",
        files={"file": ("students.csv", bad_csv, "text/csv")},
    )
    assert resp.status_code == 400
    detail = resp.json()["detail"].lower()
    assert "missing required column" in detail
    assert "cgpa" in detail and "backlogs" in detail


def test_invalid_cgpa_and_backlogs_rejected(client: TestClient):
    wf_id = _approved_wf_id(client)
    bad_csv = b"student_id,name,email,branch,cgpa,backlogs\nSTU1,Asha,asha@campus.demo.edu,CSE,not_a_number,0\n"
    resp = client.post(
        f"/api/run/{wf_id}",
        files={"file": ("bad_cgpa.csv", bad_csv, "text/csv")},
    )
    assert resp.status_code == 400
    assert "invalid cgpa" in resp.json()["detail"].lower()


def test_empty_csv_and_wrong_extension_rejected(client: TestClient):
    wf_id = _approved_wf_id(client)

    resp_ext = client.post(
        f"/api/run/{wf_id}",
        files={"file": ("students.txt", b"hello", "text/plain")},
    )
    assert resp_ext.status_code == 400
    assert ".csv" in resp_ext.json()["detail"].lower()

    resp_empty = client.post(
        f"/api/run/{wf_id}",
        files={"file": ("empty.csv", b"", "text/csv")},
    )
    assert resp_empty.status_code == 400
    assert "empty" in resp_empty.json()["detail"].lower()
