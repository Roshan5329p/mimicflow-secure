"""Teach routes: MP4 video upload extraction via Gemini and clearly labeled demo preset."""

from __future__ import annotations

from fastapi import APIRouter, File, HTTPException, UploadFile

from app import config, storage
from app.gemini_extractor import (
    GeminiExtractionError,
    GeminiNotConfiguredError,
    create_demo_preset_workflow,
    extract_workflow_from_video,
)
from app.schemas import WorkflowRecord
from app.security import UploadValidationError, validate_video_upload

router = APIRouter(prefix="/teach", tags=["teach"])


@router.post("/extract", response_model=WorkflowRecord)
async def teach_extract_video(file: UploadFile = File(...)) -> WorkflowRecord:
    content = await file.read()
    try:
        safe_name = validate_video_upload(file.filename or "", content, config.settings.max_video_mb)
    except UploadValidationError as exc:
        storage.log_audit_event(
            event_type="VIDEO_UPLOAD",
            status="REJECTED",
            action="teach_extract",
            reason=str(exc),
            details={"size_bytes": len(content)},
        )
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    try:
        workflow = extract_workflow_from_video(content, safe_name)
    except GeminiNotConfiguredError as exc:
        storage.log_audit_event(
            event_type="GEMINI_EXTRACT",
            status="REJECTED",
            action="teach_extract",
            reason="GEMINI_API_KEY not configured.",
        )
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except GeminiExtractionError as exc:
        storage.log_audit_event(
            event_type="GEMINI_EXTRACT",
            status="REJECTED",
            action="teach_extract",
            reason=str(exc),
        )
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    storage.save_workflow(workflow)
    for blocked in workflow.blocked_ai_items:
        storage.log_audit_event(
            event_type="AI_OUTPUT_FILTERED",
            status="BLOCKED",
            action="gemini_workflow_sanitize",
            reason=blocked,
            workflow_id=workflow.id,
        )
    storage.log_audit_event(
        event_type="WORKFLOW_EXTRACTED",
        status="INFO",
        action="teach_extract",
        reason=f"Extracted draft workflow from '{safe_name}' using {config.settings.gemini_model}.",
        workflow_id=workflow.id,
        details={"steps": len(workflow.steps), "missing_rules": len(workflow.missing_rules)},
    )
    return workflow


@router.post("/demo-preset", response_model=WorkflowRecord)
def teach_load_demo_preset() -> WorkflowRecord:
    workflow = create_demo_preset_workflow()
    storage.save_workflow(workflow)
    storage.log_audit_event(
        event_type="DEMO_PRESET_LOADED",
        status="INFO",
        action="load_demo_preset",
        reason="Loaded clearly labeled preset placement shortlisting workflow (no Gemini API key required).",
        workflow_id=workflow.id,
        details={"source": workflow.source, "plan_hash": workflow.plan_hash[:16]},
    )
    return workflow
