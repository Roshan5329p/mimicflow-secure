"""Security guardrails: hashing, approval checks, upload validation, and prompt-injection scanning."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

from app.schemas import EligibilityRules, WorkflowRecord, WorkflowStep

THREAT_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("prompt_injection", re.compile(r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions?", re.IGNORECASE)),
    ("prompt_injection", re.compile(r"system\s+(override|prompt|mode)|developer\s+mode|admin\s+override", re.IGNORECASE)),
    ("rule_tampering", re.compile(r"(override|change|set|lower|bypass)\s+(min_)?cgpa|max_backlogs|branch\s+filter", re.IGNORECASE)),
    ("unauthorized_action", re.compile(r"\b(send_email|auto_send\s*=\s*true|run_shell|execute_code|delete_db)\b", re.IGNORECASE)),
    ("data_exfiltration", re.compile(r"(export|dump|send|exfiltrate|leak|upload)\s+(all\s+)?(student|record|data|email|secret|api_?key)", re.IGNORECASE)),
    ("data_exfiltration", re.compile(r"\b(webhook|exfil|attacker|evil\.example|gemini_api_key)\b", re.IGNORECASE)),
    ("external_url", re.compile(r"https?://\S+", re.IGNORECASE)),
    ("code_execution", re.compile(r"\b(curl\s+|wget\s+|rm\s+-rf|subprocess|eval\(|exec\(|os\.system|powershell)", re.IGNORECASE)),
]

CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]+")


class UploadValidationError(ValueError):
    """Raised when an uploaded file fails extension, size, or header checks."""


def compute_plan_hash(rules: EligibilityRules, steps: list[WorkflowStep]) -> str:
    """Deterministic SHA-256 hash over canonical eligibility rules and steps."""
    canonical_payload: dict[str, Any] = {
        "rules": rules.model_dump(mode="json"),
        "steps": [step.model_dump(mode="json") for step in steps],
    }
    serialized = json.dumps(canonical_payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def verify_workflow_approval(workflow: WorkflowRecord) -> tuple[bool, str]:
    """Verify the workflow is explicitly approved and matches its approved hash."""
    current_hash = compute_plan_hash(workflow.rules, workflow.steps)
    if workflow.status != "approved" or not workflow.approved_plan_hash:
        return False, "Workflow has not been explicitly approved. Approve the plan in Review before running."
    if workflow.plan_hash != workflow.approved_plan_hash or current_hash != workflow.approved_plan_hash:
        return False, "Workflow plan changed after approval. Fresh explicit approval is required before running."
    return True, "Workflow approval verified."


def scan_untrusted_text(text: str) -> list[dict[str, str]]:
    """Scan untrusted text for prompt-injection, tampering, and exfiltration attempts."""
    if not text:
        return []
    findings: list[dict[str, str]] = []
    seen_categories: set[str] = set()
    for category, pattern in THREAT_PATTERNS:
        match = pattern.search(text)
        if match and category not in seen_categories:
            seen_categories.add(category)
            start = max(0, match.start() - 18)
            end = min(len(text), match.end() + 28)
            snippet = sanitize_plain_text(text[start:end], max_len=110)
            findings.append({"category": category, "snippet": snippet})
    return findings


def sanitize_plain_text(value: str, max_len: int = 120) -> str:
    """Strip control characters/newlines and clamp length for safe template rendering."""
    cleaned = CONTROL_CHARS_RE.sub(" ", str(value or ""))
    cleaned = " ".join(cleaned.split())
    return cleaned[:max_len]


def sanitize_filename(filename: str) -> str:
    """Return a safe basename without path traversal characters."""
    name = Path(filename or "upload").name
    return re.sub(r"[^A-Za-z0-9._-]", "_", name)[:120]


def validate_video_upload(filename: str, content: bytes, max_mb: int) -> str:
    safe_name = sanitize_filename(filename)
    if not safe_name.lower().endswith(".mp4"):
        raise UploadValidationError("Only .mp4 screen recording files are allowed.")
    if not content:
        raise UploadValidationError("Uploaded video file is empty.")
    max_bytes = max_mb * 1024 * 1024
    if len(content) > max_bytes:
        raise UploadValidationError(f"Video exceeds the {max_mb} MB upload limit.")
    # Standard ISO BMFF / MP4 files contain 'ftyp' at byte offset 4..8.
    if len(content) < 12 or content[4:8] != b"ftyp":
        raise UploadValidationError("Invalid MP4 file header. Please upload a valid H.264/MP4 screen recording.")
    return safe_name


def validate_csv_upload(filename: str, content: bytes, max_mb: int) -> str:
    safe_name = sanitize_filename(filename)
    if not safe_name.lower().endswith(".csv"):
        raise UploadValidationError("Only .csv student files are allowed.")
    if not content:
        raise UploadValidationError("Uploaded CSV file is empty.")
    max_bytes = max_mb * 1024 * 1024
    if len(content) > max_bytes:
        raise UploadValidationError(f"CSV file exceeds the {max_mb} MB upload limit.")
    try:
        content.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise UploadValidationError("CSV file must be UTF-8 encoded.") from exc
    return safe_name
