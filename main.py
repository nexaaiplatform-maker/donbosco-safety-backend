import hashlib
import json
import os
import secrets
from datetime import datetime, timezone
from typing import Literal

from cryptography.fernet import Fernet, InvalidToken
from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
import psycopg
from psycopg.rows import dict_row
from pydantic import BaseModel

DATABASE_URL = os.environ["DATABASE_URL"]
TOKEN_SECRET_KEY = os.environ["TOKEN_SECRET_KEY"].encode("utf-8")
DIRECTOR_PASSWORD = os.environ["DIRECTOR_PASSWORD"]

fernet = Fernet(TOKEN_SECRET_KEY)

app = FastAPI(title="Don Bosco Safety & Support API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def get_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def require_director(x_director_password: str | None = Header(default=None)):
    if not x_director_password or not secrets.compare_digest(x_director_password, DIRECTOR_PASSWORD):
        raise HTTPException(status_code=401, detail="Invalid or missing director password.")
    return True


def verify_and_bind_student_token(cur, raw_token: str, raw_device_id: str | None):
    if not raw_token or not raw_token.strip():
        raise HTTPException(status_code=401, detail="Student token is required.")
    if not raw_device_id or not raw_device_id.strip():
        raise HTTPException(status_code=400, detail="Device binding ID is required.")

    token_str = raw_token.strip()
    device_hash = sha256_text(raw_device_id.strip())
    t_hash = sha256_text(token_str)

    try:
        fernet.decrypt(token_str.encode("utf-8"))
    except InvalidToken:
        raise HTTPException(status_code=401, detail="Invalid or tampered student token.")

    cur.execute(
        """
        SELECT rt.id, rt.roster_student_id, rt.token_hash, rt.device_binding_hash, rt.is_revoked,
               rs.student_code, rs.full_name, rs.grade_section, rs.is_active
        FROM registered_tokens rt
        JOIN roster_students rs ON rs.id = rt.roster_student_id
        WHERE rt.token_hash = %s
        """,
        (t_hash,),
    )
    rec = cur.fetchone()
    if not rec or not rec["is_active"]:
        raise HTTPException(status_code=404, detail="Registered student account not found or inactive.")
    if rec["is_revoked"]:
        raise HTTPException(status_code=403, detail="Student token has been revoked.")
    if not rec["device_binding_hash"]:
        raise HTTPException(status_code=403, detail="Token is not bound to any device.")
    if rec["device_binding_hash"] != device_hash:
        raise HTTPException(
            status_code=403,
            detail="Access denied: this token is bound to another device (1 token = 1 device).",
        )
    return rec


def make_case_code() -> str:
    return f"DBHS-{secrets.token_hex(3).upper()}"


class StudentRegisterRequest(BaseModel):
    student_code: str
    full_name: str
    grade_section: str
    device_binding_id: str | None = None


class StudentReportRequest(BaseModel):
    token: str
    device_binding_id: str
    category: Literal["BULLYING", "DRUGS", "SAFETY", "HELP"]
    urgency: Literal["LOW", "NORMAL", "HIGH"] = "NORMAL"
    details: str


class ParentReportRequest(BaseModel):
    parent_name: str | None = None
    parent_contact: str | None = None
    linked_grade_section: str | None = None
    category: Literal["BULLYING", "DRUGS", "SAFETY", "HELP", "PARENT_CONCERN"] = "PARENT_CONCERN"
    urgency: Literal["LOW", "NORMAL", "HIGH"] = "NORMAL"
    details: str


class DirectorLoginRequest(BaseModel):
    password: str


class DirectorStatusUpdateRequest(BaseModel):
    status: Literal["NEW", "IN_REVIEW", "COUNSELOR_ASSIGNED", "RESOLVED"]
    counselor_note: str | None = None


class DirectorDecryptRequest(BaseModel):
    report_id: int
    reason: str | None = None


@app.get("/health")
def health():
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT 1 AS ok")
            row = cur.fetchone()
    return {"status": "ok", "database_connected": row["ok"] == 1}


@app.post("/api/student/register")
def register_student(payload: StudentRegisterRequest):
    code = payload.student_code.strip().upper()
    name = payload.full_name.strip()
    section = payload.grade_section.strip().upper()
    raw_device_id = (payload.device_binding_id or secrets.token_urlsafe(24)).strip()
    device_hash = sha256_text(raw_device_id)

    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT id, student_code, full_name, grade_section, is_active
                FROM roster_students
                WHERE UPPER(student_code) = %s
                """,
                (code,),
            )
            student = cur.fetchone()
            if not student or not student["is_active"]:
                raise HTTPException(status_code=404, detail="Student not found in active school roster.")

            if (
                student["full_name"].strip().lower() != name.lower()
                or student["grade_section"].strip().upper() != section
            ):
                raise HTTPException(status_code=400, detail="Full name or grade/section does not match roster.")

            cur.execute(
                """
                SELECT id, encrypted_token, token_hash, device_binding_hash, is_revoked
                FROM registered_tokens
                WHERE roster_student_id = %s
                """,
                (student["id"],),
            )
            existing = cur.fetchone()

            if existing:
                if existing["is_revoked"]:
                    raise HTTPException(status_code=403, detail="This token is revoked.")
                if existing["device_binding_hash"] and existing["device_binding_hash"] != device_hash:
                    raise HTTPException(
                        status_code=403,
                        detail="This token is already locked to another device (1 token = 1 device).",
                    )
                if not existing["device_binding_hash"]:
                    cur.execute(
                        "UPDATE registered_tokens SET device_binding_hash = %s WHERE id = %s",
                        (device_hash, existing["id"]),
                    )
                return {
                    "token": existing["encrypted_token"],
                    "device_binding_id": raw_device_id,
                    "grade_section": student["grade_section"],
                    "message": "Existing token verified for this device.",
                }

            secret_payload = json.dumps(
                {
                    "roster_student_id": student["id"],
                    "student_code": student["student_code"],
                    "full_name": student["full_name"],
                    "grade_section": student["grade_section"],
                    "issued_at": datetime.now(timezone.utc).isoformat(),
                    "nonce": secrets.token_hex(8),
                }
            )
            encrypted_token = fernet.encrypt(secret_payload.encode("utf-8")).decode("utf-8")
            t_hash = sha256_text(encrypted_token)

            cur.execute(
                """
                INSERT INTO registered_tokens
                    (roster_student_id, encrypted_token, token_hash, device_binding_hash)
                VALUES (%s, %s, %s, %s)
                """,
                (student["id"], encrypted_token, t_hash, device_hash),
            )

    return {
        "token": encrypted_token,
        "device_binding_id": raw_device_id,
        "grade_section": student["grade_section"],
        "message": "Registered and locked to this device.",
    }


@app.post("/api/reports/student")
def create_student_report(payload: StudentReportRequest):
    if not payload.details.strip():
        raise HTTPException(status_code=400, detail="Report details cannot be empty.")

    case_code = make_case_code()
    with get_conn() as conn:
        with conn.cursor() as cur:
            student_rec = verify_and_bind_student_token(cur, payload.token, payload.device_binding_id)
            cur.execute(
                """
                INSERT INTO reports
                    (case_code, source_type, token_hash, linked_grade_section, category, urgency, details)
                VALUES (%s, 'STUDENT', %s, %s, %s, %s, %s)
                RETURNING id, case_code, category, urgency, status, created_at
                """,
                (
                    case_code,
                    student_rec["token_hash"],
                    student_rec["grade_section"],
                    payload.category,
                    payload.urgency,
                    payload.details.strip(),
                ),
            )
            created = cur.fetchone()

    return {
        "message": "Student report submitted.",
        "report": created,
    }


@app.post("/api/reports/parent")
def create_parent_report(payload: ParentReportRequest):
    if not payload.details.strip():
        raise HTTPException(status_code=400, detail="Report details cannot be empty.")

    case_code = make_case_code()
    grade_section = payload.linked_grade_section.strip().upper() if payload.linked_grade_section else None

    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO reports
                    (case_code, source_type, parent_name, parent_contact, linked_grade_section, category, urgency, details)
                VALUES (%s, 'PARENT', %s, %s, %s, %s, %s, %s)
                RETURNING id, case_code, category, urgency, status, created_at
                """,
                (
                    case_code,
                    payload.parent_name.strip() if payload.parent_name else None,
                    payload.parent_contact.strip() if payload.parent_contact else None,
                    grade_section,
                    payload.category,
                    payload.urgency,
                    payload.details.strip(),
                ),
            )
            created = cur.fetchone()

    return {
        "message": "Parent concern submitted.",
        "report": created,
    }


@app.post("/api/director/login")
def director_login(payload: DirectorLoginRequest):
    if not secrets.compare_digest(payload.password, DIRECTOR_PASSWORD):
        raise HTTPException(status_code=401, detail="Invalid director password.")

    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO audit_logs (actor_role, action, target_ref)
                VALUES ('DIRECTOR', 'LOGIN_SUCCESS', 'DIRECTOR_DASHBOARD')
                """
            )
    return {"authenticated": True, "role": "DIRECTOR"}


@app.get("/api/director/dashboard")
def director_dashboard(
    status: str | None = None,
    category: str | None = None,
    _: bool = Depends(require_director),
):
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT
                    COUNT(*) AS total_reports,
                    COUNT(*) FILTER (WHERE status = 'NEW') AS new_count,
                    COUNT(*) FILTER (WHERE status = 'IN_REVIEW') AS in_review_count,
                    COUNT(*) FILTER (WHERE status = 'COUNSELOR_ASSIGNED') AS counselor_assigned_count,
                    COUNT(*) FILTER (WHERE status = 'RESOLVED') AS resolved_count,
                    COUNT(*) FILTER (WHERE source_type = 'STUDENT') AS student_reports_count,
                    COUNT(*) FILTER (WHERE source_type = 'PARENT') AS parent_reports_count
                FROM reports
                """
            )
            summary = cur.fetchone()

            query = """
                SELECT id, case_code, source_type, linked_grade_section, category, urgency,
                       details, status, counselor_note, created_at, (token_hash IS NOT NULL) AS has_student_token
                FROM reports
                WHERE 1=1
            """
            params = []
            if status:
                query += " AND status = %s"
                params.append(status.strip().upper())
            if category:
                query += " AND category = %s"
                params.append(category.strip().upper())
            query += " ORDER BY created_at DESC"

            cur.execute(query, params)
            reports_list = cur.fetchall()

            cur.execute(
                """
                SELECT id, actor_role, action, target_ref, created_at
                FROM audit_logs
                ORDER BY created_at DESC
                LIMIT 50
                """
            )
            logs = cur.fetchall()

    return {
        "summary": summary,
        "reports": reports_list,
        "audit_logs": logs,
    }


@app.patch("/api/director/reports/{report_id}")
def update_report_status(
    report_id: int,
    payload: DirectorStatusUpdateRequest,
    _: bool = Depends(require_director),
):
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                UPDATE reports
                SET status = %s,
                    counselor_note = COALESCE(%s, counselor_note)
                WHERE id = %s
                RETURNING id, case_code, status, counselor_note
                """,
                (payload.status, payload.counselor_note, report_id),
            )
            updated = cur.fetchone()
            if not updated:
                raise HTTPException(status_code=404, detail="Report not found.")

            cur.execute(
                """
                INSERT INTO audit_logs (actor_role, action, target_ref)
                VALUES ('DIRECTOR', %s, %s)
                """,
                (f"STATUS_{payload.status}", updated["case_code"]),
            )

    return {"message": "Report updated.", "report": updated}


@app.post("/api/director/decrypt-token")
def decrypt_report_token(
    payload: DirectorDecryptRequest,
    _: bool = Depends(require_director),
):
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT r.id, r.case_code, r.source_type, r.token_hash, rt.encrypted_token
                FROM reports r
                LEFT JOIN registered_tokens rt ON rt.token_hash = r.token_hash
                WHERE r.id = %s
                """,
                (payload.report_id,),
            )
            row = cur.fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="Report not found.")
            if row["source_type"] != "STUDENT" or not row["encrypted_token"]:
                raise HTTPException(status_code=400, detail="This report does not have a linked student token.")

            try:
                decrypted_json = fernet.decrypt(row["encrypted_token"].encode("utf-8")).decode("utf-8")
                identity = json.loads(decrypted_json)
            except (InvalidToken, json.JSONDecodeError):
                raise HTTPException(status_code=500, detail="Failed to decrypt token payload.")

            cur.execute(
                """
                INSERT INTO audit_logs (actor_role, action, target_ref)
                VALUES ('DIRECTOR', 'DECRYPT_STUDENT_TOKEN', %s)
                """,
                (row["case_code"],),
            )

    return {
        "case_code": row["case_code"],
        "student_identity": identity,
        "audit_recorded": True,
    }
