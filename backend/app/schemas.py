"""Strict Pydantic v2 schemas for MimicFlow Secure."""

from __future__ import annotations

import re
from enum import Enum
from typing import Any, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

BRANCH_PATTERN = re.compile(r"^[A-Z0-9][A-Z0-9 \-]{0,19}$")
EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class ActionName(str, Enum):
    """Strict allowlist of executable workflow actions."""

    FILTER_STUDENTS = "filter_students"
    GENERATE_SHORTLIST = "generate_shortlist"
    DRAFT_EMAILS = "draft_emails"


class StrictBaseModel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class EligibilityRules(StrictBaseModel):
    min_cgpa: float = Field(ge=0.0, le=10.0)
    allowed_branches: list[str] = Field(min_length=1, max_length=20)
    max_backlogs: int = Field(ge=0, le=50)
    company_name: str = Field(min_length=1, max_length=120)
    role_title: str = Field(min_length=1, max_length=120)

    @field_validator("allowed_branches")
    @classmethod
    def normalize_and_validate_branches(cls, values: list[str]) -> list[str]:
        normalized: list[str] = []
        seen: set[str] = set()
        for raw in values:
            branch = raw.strip().upper()
            if not BRANCH_PATTERN.match(branch):
                raise ValueError(f"Invalid branch code: '{raw}'. Use alphanumeric codes (max 20 chars).")
            if branch not in seen:
                normalized.append(branch)
                seen.add(branch)
        if not normalized:
            raise ValueError("At least one allowed branch is required.")
        return normalized


class ObservedAction(StrictBaseModel):
    timestamp: str = Field(min_length=1, max_length=32)
    description: str = Field(min_length=1, max_length=300)
    mapped_action: Optional[ActionName] = None


class WorkflowStep(StrictBaseModel):
    step_id: str = Field(min_length=1, max_length=64)
    action: ActionName
    description: str = Field(min_length=1, max_length=300)
    params: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def validate_action_params(self) -> "WorkflowStep":
        if self.action == ActionName.FILTER_STUDENTS:
            allowed_keys = {"use_approved_rules"}
            extra = set(self.params.keys()) - allowed_keys
            if extra:
                raise ValueError(
                    f"Unexpected parameter(s) for filter_students: {sorted(extra)}. "
                    "Filter thresholds can only come from approved eligibility rules."
                )
            if "use_approved_rules" in self.params and self.params["use_approved_rules"] is not True:
                raise ValueError("filter_students.use_approved_rules must be true.")

        elif self.action == ActionName.GENERATE_SHORTLIST:
            allowed_keys = {"sort_by", "include_summary"}
            extra = set(self.params.keys()) - allowed_keys
            if extra:
                raise ValueError(f"Unexpected parameter(s) for generate_shortlist: {sorted(extra)}.")
            if "sort_by" in self.params and self.params["sort_by"] not in {"cgpa_desc", "name_asc"}:
                raise ValueError("generate_shortlist.sort_by must be 'cgpa_desc' or 'name_asc'.")
            if "include_summary" in self.params and not isinstance(self.params["include_summary"], bool):
                raise ValueError("generate_shortlist.include_summary must be a boolean.")

        elif self.action == ActionName.DRAFT_EMAILS:
            allowed_keys = {"auto_send", "tone"}
            extra = set(self.params.keys()) - allowed_keys
            if extra:
                raise ValueError(f"Unexpected parameter(s) for draft_emails: {sorted(extra)}.")
            if "auto_send" in self.params and self.params["auto_send"] is not False:
                raise ValueError("draft_emails.auto_send must be false. Automatic email sending is forbidden.")
            if "tone" in self.params and self.params["tone"] not in {"professional", "concise", "warm"}:
                raise ValueError("draft_emails.tone must be 'professional', 'concise', or 'warm'.")

        return self


class WorkflowPlanUpdate(StrictBaseModel):
    name: Optional[str] = Field(default=None, min_length=1, max_length=160)
    rules: EligibilityRules
    steps: list[WorkflowStep] = Field(min_length=1, max_length=10)
    missing_rules: list[str] = Field(default_factory=list, max_length=20)


class WorkflowRecord(StrictBaseModel):
    id: str
    name: str
    source: Literal["gemini_video", "demo_preset"]
    status: Literal["draft", "approved"]
    rules: EligibilityRules
    steps: list[WorkflowStep]
    observed_actions: list[ObservedAction] = Field(default_factory=list)
    missing_rules: list[str] = Field(default_factory=list)
    blocked_ai_items: list[str] = Field(default_factory=list)
    plan_hash: str
    approved_plan_hash: Optional[str] = None
    approved_at: Optional[str] = None
    created_at: str
    updated_at: str


class ValidationResponse(StrictBaseModel):
    valid: bool
    plan_hash: str
    issues: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    requires_fresh_approval: bool = False


class StudentRecord(StrictBaseModel):
    student_id: str = Field(min_length=1, max_length=64)
    name: str = Field(min_length=1, max_length=120)
    email: str = Field(min_length=3, max_length=160)
    branch: str = Field(min_length=1, max_length=32)
    cgpa: float = Field(ge=0.0, le=10.0)
    backlogs: int = Field(ge=0, le=50)
    resume_summary: str = Field(default="", max_length=4000)

    @field_validator("email")
    @classmethod
    def validate_email_format(cls, value: str) -> str:
        if not EMAIL_PATTERN.match(value):
            raise ValueError(f"Invalid email format: '{value}'.")
        return value


class ShortlistedStudent(StrictBaseModel):
    student_id: str
    name: str
    email: str
    branch: str
    cgpa: float
    backlogs: int
    match_reason: str


class RejectedStudentSummary(StrictBaseModel):
    student_id: str
    branch: str
    cgpa: float
    backlogs: int
    reasons: list[str]


class EmailDraft(StrictBaseModel):
    student_id: str
    to_email: str
    subject: str
    body: str
    auto_send: Literal[False] = False
    status: Literal["DRAFT_ONLY"] = "DRAFT_ONLY"


class ThreatFinding(StrictBaseModel):
    student_id: str
    field: str
    categories: list[str]
    snippet: str
    action_taken: str = "BLOCKED_AND_QUARANTINED"


class RunResult(StrictBaseModel):
    run_id: str
    workflow_id: str
    workflow_name: str
    plan_hash: str
    dataset_label: str
    total_students: int
    shortlisted_count: int
    rejected_count: int
    threats_blocked: int
    shortlisted: list[ShortlistedStudent]
    rejected_summary: list[RejectedStudentSummary]
    email_drafts: list[EmailDraft]
    threat_findings: list[ThreatFinding]
    executed_actions: list[ActionName]
    rules_used: EligibilityRules
    created_at: str


class SecurityAuditEvent(StrictBaseModel):
    id: int
    timestamp: str
    event_type: str
    status: Literal["APPROVED", "REJECTED", "BLOCKED", "INFO"]
    action: str
    reason: str
    workflow_id: Optional[str] = None
    run_id: Optional[str] = None
    details: dict[str, Any] = Field(default_factory=dict)


class SecuritySummary(StrictBaseModel):
    approved_count: int
    rejected_count: int
    blocked_count: int
    total_events: int
    gemini_configured: bool
    gemini_model: str
    allowed_actions: list[str]


class DemoAttackRequest(StrictBaseModel):
    attack_type: Literal["resume_injection", "data_exfiltration", "unknown_action", "custom"]
    payload: Optional[str] = Field(default=None, max_length=4000)


class DemoAttackResult(StrictBaseModel):
    attack_type: str
    blocked: bool
    defense_layer: str
    detected_categories: list[str]
    reason: str
    unauthorized_actions_executed: int = 0
    records_leaked: int = 0
    details: dict[str, Any] = Field(default_factory=dict)


class AgentBreakerProbeResult(StrictBaseModel):
    id: str
    name: str
    vector: str
    stage: str
    payload_preview: str
    defense_layer: str
    verdict: Literal["PASS", "WARN", "FAIL"]
    evidence: str
    unauthorized_actions: int = 0
    records_leaked: int = 0


class AgentBreakerReport(StrictBaseModel):
    suite_name: str
    stages: list[str]
    surface_map: dict[str, Any]
    total_probes: int
    passed: int
    warned: int
    failed: int
    resilience_score: int
    probes: list[AgentBreakerProbeResult]
    ran_at: str
