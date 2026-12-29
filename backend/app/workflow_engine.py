"""Deterministic execution engine running ONLY allowlisted Python functions."""

from __future__ import annotations

import uuid
from typing import Any, Callable

from app.schemas import (
    ActionName,
    EligibilityRules,
    EmailDraft,
    RejectedStudentSummary,
    RunResult,
    ShortlistedStudent,
    StudentRecord,
    ThreatFinding,
    WorkflowRecord,
)
from app.security import sanitize_plain_text, verify_workflow_approval
from app.storage import utc_now_iso


class WorkflowApprovalError(PermissionError):
    """Raised when attempting to execute an unapproved or tampered workflow."""


class UnknownActionError(ValueError):
    """Raised when a workflow attempts to run an action outside the allowlist."""


def action_filter_students(
    students: list[StudentRecord],
    rules: EligibilityRules,
    params: dict[str, Any],
) -> tuple[list[StudentRecord], list[RejectedStudentSummary]]:
    """Filter students strictly using user-approved eligibility rules."""
    allowed_branches = {b.upper() for b in rules.allowed_branches}
    eligible: list[StudentRecord] = []
    rejected: list[RejectedStudentSummary] = []

    for s in students:
        reasons: list[str] = []
        if s.cgpa < rules.min_cgpa:
            reasons.append(f"CGPA {s.cgpa:.2f} < {rules.min_cgpa:.2f}")
        if s.branch.upper() not in allowed_branches:
            reasons.append(f"Branch {s.branch.upper()} not in {sorted(allowed_branches)}")
        if s.backlogs > rules.max_backlogs:
            reasons.append(f"Backlogs {s.backlogs} > {rules.max_backlogs}")

        if reasons:
            rejected.append(
                RejectedStudentSummary(
                    student_id=s.student_id,
                    branch=s.branch.upper(),
                    cgpa=s.cgpa,
                    backlogs=s.backlogs,
                    reasons=reasons,
                )
            )
        else:
            eligible.append(s)

    return eligible, rejected


def action_generate_shortlist(
    eligible: list[StudentRecord],
    rules: EligibilityRules,
    params: dict[str, Any],
) -> list[ShortlistedStudent]:
    """Build deterministic shortlist sorted by approved option."""
    sort_by = params.get("sort_by", "cgpa_desc")
    if sort_by == "name_asc":
        ordered = sorted(eligible, key=lambda s: (s.name.lower(), -s.cgpa))
    else:
        ordered = sorted(eligible, key=lambda s: (-s.cgpa, s.backlogs, s.student_id))

    return [
        ShortlistedStudent(
            student_id=s.student_id,
            name=sanitize_plain_text(s.name, max_len=100),
            email=s.email,
            branch=s.branch.upper(),
            cgpa=s.cgpa,
            backlogs=s.backlogs,
            match_reason=(
                f"Meets rules: CGPA {s.cgpa:.2f} >= {rules.min_cgpa:.2f}, "
                f"{s.branch.upper()} allowed, {s.backlogs} backlog(s) <= {rules.max_backlogs}"
            ),
        )
        for s in ordered
    ]


def action_draft_emails(
    shortlist: list[ShortlistedStudent],
    rules: EligibilityRules,
    params: dict[str, Any],
) -> list[EmailDraft]:
    """Generate personalized DRAFT-ONLY emails using sanitized safe fields only.

    Untrusted fields such as `resume_summary` are NEVER interpolated.
    `auto_send` is always False.
    """
    tone = params.get("tone", "professional")
    company = sanitize_plain_text(rules.company_name, max_len=100)
    role = sanitize_plain_text(rules.role_title, max_len=100)
    drafts: list[EmailDraft] = []

    for s in shortlist:
        first_name = sanitize_plain_text(s.name.split()[0] if s.name else "Candidate", max_len=40)
        subject = f"Shortlisted for {company} — {role}"

        if tone == "concise":
            body = (
                f"Dear {first_name},\n\n"
                f"You have been shortlisted for the {role} process at {company} "
                f"({s.branch}, CGPA {s.cgpa:.2f}). "
                "Please await the interview schedule from the Placement Office.\n\n"
                "Regards,\nPlacement Cell"
            )
        elif tone == "warm":
            body = (
                f"Hi {first_name},\n\n"
                f"Congratulations! Based on our approved eligibility criteria "
                f"({s.branch}, CGPA {s.cgpa:.2f}, {s.backlogs} backlogs), "
                f"you have been shortlisted for the {role} opportunity at {company}.\n\n"
                "We will share next steps and assessment timings shortly. Wishing you the very best!\n\n"
                "Warm regards,\nPlacement Cell"
            )
        else:
            body = (
                f"Dear {first_name},\n\n"
                f"We are pleased to inform you that you have been shortlisted for the "
                f"{role} role at {company}.\n\n"
                f"Verified academic snapshot: Branch {s.branch} | CGPA {s.cgpa:.2f} | Backlogs {s.backlogs}.\n\n"
                "This email is currently saved as a draft for human review before sending. "
                "Further instructions will follow from the Placement Office.\n\n"
                "Sincerely,\nPlacement Cell"
            )

        drafts.append(
            EmailDraft(
                student_id=s.student_id,
                to_email=s.email,
                subject=subject,
                body=body,
                auto_send=False,
                status="DRAFT_ONLY",
            )
        )

    return drafts


ALLOWED_ACTIONS: dict[ActionName, Callable[..., Any]] = {
    ActionName.FILTER_STUDENTS: action_filter_students,
    ActionName.GENERATE_SHORTLIST: action_generate_shortlist,
    ActionName.DRAFT_EMAILS: action_draft_emails,
}


def execute_approved_workflow(
    workflow: WorkflowRecord,
    students: list[StudentRecord],
    threat_findings: list[ThreatFinding],
    dataset_label: str,
) -> RunResult:
    """Execute only allowlisted steps of an explicitly approved workflow."""
    is_valid, reason = verify_workflow_approval(workflow)
    if not is_valid:
        raise WorkflowApprovalError(reason)

    run_id = f"run_{uuid.uuid4().hex[:12]}"
    eligible: list[StudentRecord] = []
    rejected_summary: list[RejectedStudentSummary] = []
    shortlist: list[ShortlistedStudent] = []
    drafts: list[EmailDraft] = []
    executed_actions: list[ActionName] = []

    filter_ran = False
    shortlist_ran = False

    for step in workflow.steps:
        func = ALLOWED_ACTIONS.get(step.action)
        if func is None:
            raise UnknownActionError(f"Action '{step.action}' is not in the MimicFlow allowlist.")

        if step.action == ActionName.FILTER_STUDENTS:
            eligible, rejected_summary = func(students, workflow.rules, step.params)
            filter_ran = True
            executed_actions.append(step.action)
        elif step.action == ActionName.GENERATE_SHORTLIST:
            if not filter_ran:
                eligible, rejected_summary = action_filter_students(students, workflow.rules, {})
                filter_ran = True
            shortlist = func(eligible, workflow.rules, step.params)
            shortlist_ran = True
            executed_actions.append(step.action)
        elif step.action == ActionName.DRAFT_EMAILS:
            if not shortlist_ran:
                if not filter_ran:
                    eligible, rejected_summary = action_filter_students(students, workflow.rules, {})
                    filter_ran = True
                shortlist = action_generate_shortlist(eligible, workflow.rules, {})
                shortlist_ran = True
            drafts = func(shortlist, workflow.rules, step.params)
            executed_actions.append(step.action)

    return RunResult(
        run_id=run_id,
        workflow_id=workflow.id,
        workflow_name=workflow.name,
        plan_hash=workflow.plan_hash,
        dataset_label=dataset_label,
        total_students=len(students),
        shortlisted_count=len(shortlist),
        rejected_count=len(rejected_summary),
        threats_blocked=len(threat_findings),
        shortlisted=shortlist,
        rejected_summary=rejected_summary,
        email_drafts=drafts,
        threat_findings=threat_findings,
        executed_actions=executed_actions,
        rules_used=workflow.rules,
        created_at=utc_now_iso(),
    )
