"""Review & approval routes with strict Pydantic validation and hash-bound approval."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException

from app import storage
from app.schemas import (
    ActionName,
    ValidationResponse,
    WorkflowPlanUpdate,
    WorkflowRecord,
)
from app.security import compute_plan_hash

router = APIRouter(prefix="/workflows", tags=["workflows"])


def _get_or_404(workflow_id: str) -> WorkflowRecord:
    wf = storage.get_workflow(workflow_id)
    if not wf:
        raise HTTPException(status_code=404, detail=f"Workflow '{workflow_id}' not found.")
    return wf


def _validate_workflow_record(wf: WorkflowRecord) -> ValidationResponse:
    issues: list[str] = []
    warnings: list[str] = []

    if not wf.steps:
        issues.append("Workflow must contain at least one allowlisted step.")

    actions = [s.action for s in wf.steps]
    if ActionName.FILTER_STUDENTS not in actions:
        warnings.append("filter_students step is not explicitly listed; it will run automatically before shortlisting.")

    if wf.missing_rules:
        warnings.extend([f"Confirm rule: {m}" for m in wf.missing_rules])

    computed = compute_plan_hash(wf.rules, wf.steps)
    requires_fresh = wf.status != "approved" or wf.approved_plan_hash != computed

    return ValidationResponse(
        valid=len(issues) == 0,
        plan_hash=computed,
        issues=issues,
        warnings=warnings,
        requires_fresh_approval=requires_fresh,
    )


@router.get("", response_model=list[WorkflowRecord])
def list_all_workflows() -> list[WorkflowRecord]:
    return storage.list_workflows()


@router.get("/{workflow_id}", response_model=WorkflowRecord)
def get_single_workflow(workflow_id: str) -> WorkflowRecord:
    return _get_or_404(workflow_id)


@router.put("/{workflow_id}", response_model=WorkflowRecord)
def update_workflow(workflow_id: str, payload: WorkflowPlanUpdate) -> WorkflowRecord:
    wf = _get_or_404(workflow_id)
    new_hash = compute_plan_hash(payload.rules, payload.steps)
    plan_changed = new_hash != wf.plan_hash
    was_approved = wf.status == "approved"

    wf.name = payload.name or wf.name
    wf.rules = payload.rules
    wf.steps = payload.steps
    wf.missing_rules = payload.missing_rules
    wf.plan_hash = new_hash
    wf.updated_at = storage.utc_now_iso()

    if plan_changed and was_approved:
        wf.status = "draft"
        wf.approved_plan_hash = None
        wf.approved_at = None
        storage.log_audit_event(
            event_type="APPROVAL_INVALIDATED",
            status="REJECTED",
            action="update_workflow",
            reason="Plan changed after prior approval — approval revoked; fresh explicit approval required.",
            workflow_id=wf.id,
            details={"new_plan_hash": new_hash[:16]},
        )
    elif plan_changed:
        wf.status = "draft"
        wf.approved_plan_hash = None
        wf.approved_at = None
        storage.log_audit_event(
            event_type="WORKFLOW_UPDATED",
            status="INFO",
            action="update_workflow",
            reason="Draft workflow plan updated and validated against strict allowlist schema.",
            workflow_id=wf.id,
            details={"new_plan_hash": new_hash[:16]},
        )

    storage.save_workflow(wf)
    return wf


@router.post("/{workflow_id}/validate", response_model=ValidationResponse)
def validate_workflow(workflow_id: str) -> ValidationResponse:
    wf = _get_or_404(workflow_id)
    result = _validate_workflow_record(wf)
    storage.log_audit_event(
        event_type="WORKFLOW_VALIDATED",
        status="APPROVED" if result.valid else "REJECTED",
        action="validate_workflow",
        reason="Plan validated against strict schema." if result.valid else "; ".join(result.issues),
        workflow_id=wf.id,
        details={"plan_hash": result.plan_hash[:16], "warnings": len(result.warnings)},
    )
    return result


@router.post("/{workflow_id}/approve", response_model=WorkflowRecord)
def approve_workflow(workflow_id: str) -> WorkflowRecord:
    wf = _get_or_404(workflow_id)
    validation = _validate_workflow_record(wf)
    if not validation.valid:
        storage.log_audit_event(
            event_type="APPROVAL_DENIED",
            status="REJECTED",
            action="approve_workflow",
            reason="; ".join(validation.issues),
            workflow_id=wf.id,
        )
        raise HTTPException(status_code=400, detail={"issues": validation.issues})

    now = storage.utc_now_iso()
    wf.plan_hash = validation.plan_hash
    wf.status = "approved"
    wf.approved_plan_hash = validation.plan_hash
    wf.approved_at = now
    wf.missing_rules = []
    wf.updated_at = now

    storage.save_workflow(wf)
    storage.log_audit_event(
        event_type="WORKFLOW_APPROVED",
        status="APPROVED",
        action="approve_workflow",
        reason="User explicitly approved the exact workflow plan hash for execution.",
        workflow_id=wf.id,
        details={
            "plan_hash": wf.approved_plan_hash[:16],
            "min_cgpa": wf.rules.min_cgpa,
            "allowed_branches": wf.rules.allowed_branches,
            "max_backlogs": wf.rules.max_backlogs,
        },
    )
    return wf
