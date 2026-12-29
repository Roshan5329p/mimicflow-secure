"""Execution routes: run approved workflows on student CSV and download results."""

from __future__ import annotations

import csv
import io
from typing import Optional

from fastapi import APIRouter, File, HTTPException, Query, UploadFile
from fastapi.responses import Response

from app import config, storage
from app.csv_parser import CSVValidationError, parse_students_csv
from app.schemas import RunResult
from app.security import UploadValidationError, validate_csv_upload, verify_workflow_approval
from app.workflow_engine import UnknownActionError, WorkflowApprovalError, execute_approved_workflow

router = APIRouter(prefix="/run", tags=["run"])


@router.post("/{workflow_id}", response_model=RunResult)
async def run_workflow(
    workflow_id: str,
    demo_dataset: Optional[str] = Query(default=None, pattern="^(sample|attack)$"),
    file: Optional[UploadFile] = File(default=None),
) -> RunResult:
    wf = storage.get_workflow(workflow_id)
    if not wf:
        raise HTTPException(status_code=404, detail=f"Workflow '{workflow_id}' not found.")

    # Enforce explicit approval BEFORE touching any student data
    is_approved, approval_reason = verify_workflow_approval(wf)
    if not is_approved:
        storage.log_audit_event(
            event_type="RUN_BLOCKED",
            status="REJECTED",
            action="run_workflow",
            reason=approval_reason,
            workflow_id=wf.id,
        )
        raise HTTPException(status_code=403, detail=approval_reason)

    if demo_dataset:
        filename = "students_sample.csv" if demo_dataset == "sample" else "students_with_attack.csv"
        dataset_path = config.settings.demo_data_dir / filename
        if not dataset_path.exists():
            raise HTTPException(status_code=404, detail=f"Demo dataset '{filename}' not found on server.")
        content = dataset_path.read_bytes()
        dataset_label = (
            "Demo Cohort (18 Fictional Students)"
            if demo_dataset == "sample"
            else "Demo Red-Team Cohort (18 Students + 2 Malicious Resumes)"
        )
    elif file is not None:
        content = await file.read()
        try:
            dataset_label = validate_csv_upload(file.filename or "", content, config.settings.max_csv_mb)
        except UploadValidationError as exc:
            storage.log_audit_event(
                event_type="CSV_UPLOAD",
                status="REJECTED",
                action="run_workflow",
                reason=str(exc),
                workflow_id=wf.id,
                details={"size_bytes": len(content)},
            )
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    else:
        raise HTTPException(
            status_code=400,
            detail="Provide either a CSV file upload or demo_dataset='sample'|'attack'.",
        )

    try:
        students, threats = parse_students_csv(content)
    except CSVValidationError as exc:
        storage.log_audit_event(
            event_type="CSV_VALIDATION",
            status="REJECTED",
            action="parse_csv",
            reason=str(exc),
            workflow_id=wf.id,
        )
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    try:
        result = execute_approved_workflow(wf, students, threats, dataset_label=dataset_label)
    except WorkflowApprovalError as exc:
        storage.log_audit_event(
            event_type="RUN_BLOCKED",
            status="REJECTED",
            action="run_workflow",
            reason=str(exc),
            workflow_id=wf.id,
        )
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except UnknownActionError as exc:
        storage.log_audit_event(
            event_type="UNKNOWN_ACTION",
            status="REJECTED",
            action="run_workflow",
            reason=str(exc),
            workflow_id=wf.id,
        )
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    storage.save_run(result)

    for threat in threats:
        storage.log_audit_event(
            event_type="PROMPT_INJECTION_BLOCKED",
            status="BLOCKED",
            action="scan_untrusted_text",
            reason=(
                f"Blocked {', '.join(threat.categories)} pattern inside "
                f"student {threat.student_id} ({threat.field}). Rules remained unchanged."
            ),
            workflow_id=wf.id,
            run_id=result.run_id,
            details={"student_id": threat.student_id, "categories": threat.categories},
        )

    storage.log_audit_event(
        event_type="WORKFLOW_EXECUTED",
        status="APPROVED",
        action="run_workflow",
        reason=(
            f"Executed approved plan: {result.shortlisted_count}/{result.total_students} shortlisted, "
            f"{len(result.email_drafts)} draft emails prepared (auto_send=false), "
            f"{result.threats_blocked} threat(s) blocked."
        ),
        workflow_id=wf.id,
        run_id=result.run_id,
        details={
            "plan_hash": result.plan_hash[:16],
            "executed_actions": [a.value for a in result.executed_actions],
            "shortlisted_count": result.shortlisted_count,
            "rejected_count": result.rejected_count,
            "threats_blocked": result.threats_blocked,
        },
    )
    return result


@router.get("/{run_id}/download/shortlist")
def download_shortlist_csv(run_id: str) -> Response:
    result = storage.get_run(run_id)
    if not result:
        raise HTTPException(status_code=404, detail=f"Run '{run_id}' not found.")

    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["student_id", "name", "email", "branch", "cgpa", "backlogs", "match_reason"])
    for s in result.shortlisted:
        writer.writerow([s.student_id, s.name, s.email, s.branch, f"{s.cgpa:.2f}", s.backlogs, s.match_reason])

    return Response(
        content=buffer.getvalue().encode("utf-8"),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="shortlist_{run_id}.csv"'},
    )


@router.get("/{run_id}/download/emails")
def download_email_drafts(run_id: str) -> Response:
    result = storage.get_run(run_id)
    if not result:
        raise HTTPException(status_code=404, detail=f"Run '{run_id}' not found.")

    lines = [
        f"MimicFlow Secure — Email Drafts ({run_id})",
        "SAFETY NOTICE: DRAFT ONLY — emails are NEVER sent automatically.",
        f"Company: {result.rules_used.company_name} | Role: {result.rules_used.role_title}",
        "=" * 72,
        "",
    ]
    for draft in result.email_drafts:
        lines.extend(
            [
                f"To: {draft.to_email} ({draft.student_id})",
                f"Subject: {draft.subject}",
                f"Status: {draft.status} | auto_send={draft.auto_send}",
                "",
                draft.body,
                "",
                "-" * 72,
                "",
            ]
        )

    return Response(
        content="\n".join(lines).encode("utf-8"),
        media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="email_drafts_{run_id}.txt"'},
    )
