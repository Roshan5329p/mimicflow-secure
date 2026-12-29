"""Safe CSV parser and untrusted-content scanner for student cohorts."""

from __future__ import annotations

import csv
import io

from pydantic import ValidationError

from app import config
from app.schemas import StudentRecord, ThreatFinding
from app.security import scan_untrusted_text

REQUIRED_COLUMNS = {"student_id", "name", "email", "branch", "cgpa", "backlogs"}


class CSVValidationError(ValueError):
    """Raised when uploaded student CSV is malformed or violates limits."""


def parse_students_csv(content: bytes) -> tuple[list[StudentRecord], list[ThreatFinding]]:
    """Parse UTF-8 CSV bytes into validated StudentRecord objects and threat findings."""
    try:
        text = content.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise CSVValidationError("CSV must be UTF-8 encoded.") from exc

    if not text.strip():
        raise CSVValidationError("CSV file is empty.")

    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        raise CSVValidationError("CSV file is missing a header row.")

    normalized_headers = {h.strip().lower() for h in reader.fieldnames if h and h.strip()}
    missing = sorted(REQUIRED_COLUMNS - normalized_headers)
    if missing:
        raise CSVValidationError(
            f"CSV is missing required column(s): {', '.join(missing)}. "
            f"Expected headers: {', '.join(sorted(REQUIRED_COLUMNS))} (plus optional resume_summary)."
        )

    students: list[StudentRecord] = []
    threats: list[ThreatFinding] = []
    max_rows = config.settings.max_csv_rows

    for row_index, raw_row in enumerate(reader, start=2):
        # Skip completely blank trailing lines
        if not raw_row or all(not (v or "").strip() for v in raw_row.values()):
            continue

        if len(students) >= max_rows:
            raise CSVValidationError(f"CSV exceeds the maximum allowed row count ({max_rows}).")

        row = {(k or "").strip().lower(): (v or "").strip() for k, v in raw_row.items() if k is not None}

        try:
            cgpa_val = float(row.get("cgpa", ""))
        except ValueError as exc:
            raise CSVValidationError(f"Row {row_index}: invalid CGPA value '{row.get('cgpa', '')}'. Must be a number 0.0–10.0.") from exc

        try:
            backlog_raw = row.get("backlogs", "")
            backlog_val = int(backlog_raw)
        except ValueError as exc:
            raise CSVValidationError(f"Row {row_index}: invalid backlogs value '{row.get('backlogs', '')}'. Must be an integer >= 0.") from exc

        try:
            student = StudentRecord(
                student_id=row.get("student_id", ""),
                name=row.get("name", ""),
                email=row.get("email", ""),
                branch=row.get("branch", "").upper(),
                cgpa=cgpa_val,
                backlogs=backlog_val,
                resume_summary=row.get("resume_summary", ""),
            )
        except ValidationError as exc:
            first_err = exc.errors()[0]
            field = ".".join(str(p) for p in first_err.get("loc", [])) or "row"
            raise CSVValidationError(f"Row {row_index} ({field}): {first_err.get('msg', 'Invalid value')}.") from exc

        # Scan untrusted text fields for prompt injection / exfiltration attempts
        for field_name in ("resume_summary", "name"):
            field_val = getattr(student, field_name)
            matches = scan_untrusted_text(field_val)
            if matches:
                threats.append(
                    ThreatFinding(
                        student_id=student.student_id,
                        field=field_name,
                        categories=sorted({m["category"] for m in matches}),
                        snippet=matches[0]["snippet"],
                        action_taken="BLOCKED_AND_QUARANTINED",
                    )
                )

        students.append(student)

    if not students:
        raise CSVValidationError("CSV contains a header row but no student records.")

    return students, threats
