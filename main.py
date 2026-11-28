import hashlib
import json
import os
import secrets
import uuid
from datetime import datetime, timezone
from typing import Optional

from cryptography.fernet import Fernet, InvalidToken
from fastapi import FastAPI, Header, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
import psycopg
from psycopg.rows import dict_row
from pydantic import BaseModel, Field

# Load required environment variables configured on Render
DATABASE_URL = os.environ["DATABASE_URL"]
TOKEN_SECRET_KEY = os.environ["TOKEN_SECRET_KEY"]
DIRECTOR_PASSWORD = os.environ["DIRECTOR_PASSWORD"]

# Initialize symmetric Fernet encryption for issuing and decrypting user tokens
fernet = Fernet(TOKEN_SECRET_KEY.encode("utf-8") if isinstance(TOKEN_SECRET_KEY, str) else TOKEN_SECRET_KEY)

app = FastAPI(title="Don Bosco Safety & Support Backend")

# Allow browser requests from Netlify or other frontends
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


def get_conn():
    """Create a new PostgreSQL connection returning rows as dictionaries."""
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def sha256_text(value: str) -> str:
    """Return a SHA-256 hex digest for indexing and device/token verification."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def verify_director(x_director_password: Optional[str]):
    """Verify the director password using constant-time comparison."""
    if not x_director_password or not secrets.compare_digest(x_director_password, DIRECTOR_PASSWORD):
        raise HTTPException(status_code=401, detail="Invalid director password")


def record_audit(conn, actor_role: str, action: str, target_ref: Optional[str], details: dict):
    """Append an audit log entry inside the active database transaction."""
    conn.execute(
        """
        INSERT INTO audit_logs (actor_role, action, target_ref, details_json, created_at)
        VALUES (%s, %s, %s, %s, %s)
        """,
        (
            actor_role,
            action,
            target_ref,
            json.dumps(details),
            datetime.now(timezone.utc).isoformat(),
        ),
    )


def init_db():
    """Ensure required tables exist in PostgreSQL."""
    with get_conn() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS roster_students (
                id SERIAL PRIMARY KEY,
                student_code TEXT UNIQUE,
                full_name TEXT NOT NULL,
                grade_section TEXT NOT NULL,
                is_active BOOLEAN NOT NULL DEFAULT TRUE,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS registered_tokens (
                id SERIAL PRIMARY KEY,
                role TEXT NOT NULL,
                full_name TEXT NOT NULL,
                grade_section TEXT,
                student_code TEXT,
                contact_info TEXT,
                token_hash TEXT UNIQUE NOT NULL,
                encrypted_token TEXT NOT NULL,
                device_hash TEXT NOT NULL,
                is_revoked BOOLEAN NOT NULL DEFAULT FALSE,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS reports (
                id SERIAL PRIMARY KEY,
                case_code TEXT UNIQUE NOT NULL,
                source_type TEXT NOT NULL,
                category TEXT NOT NULL,
                urgency TEXT NOT NULL,
                details TEXT NOT NULL,
                linked_grade_section TEXT,
                token_hash TEXT,
                status TEXT NOT NULL DEFAULT 'NEW',
                counselor_note TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_logs (
                id SERIAL PRIMARY KEY,
                actor_role TEXT NOT NULL,
                action TEXT NOT NULL,
                target_ref TEXT,
                details_json TEXT,
                created_at TEXT NOT NULL
            )
            """
        )
        # Ensure columns added in later revisions exist on pre-existing tables
        conn.execute("ALTER TABLE roster_students ALTER COLUMN student_code DROP NOT NULL")
        conn.execute("ALTER TABLE roster_students ADD COLUMN IF NOT EXISTS created_at TEXT NOT NULL DEFAULT ''")
        conn.execute("ALTER TABLE registered_tokens ADD COLUMN IF NOT EXISTS role TEXT NOT NULL DEFAULT 'STUDENT'")
        conn.execute("ALTER TABLE registered_tokens ADD COLUMN IF NOT EXISTS contact_info TEXT")
        conn.execute("ALTER TABLE registered_tokens ADD COLUMN IF NOT EXISTS encrypted_token TEXT NOT NULL DEFAULT ''")
        conn.commit()


@app.on_event("startup")
def on_startup():
    """Run schema initialization when the FastAPI app starts."""
    try:
        init_db()
    except Exception as exc:
        raise RuntimeError(f"Failed initializing database schema: {exc}") from exc


@app.api_route("/", methods=["GET", "HEAD"])
def root():
    """Root endpoint so platform probes receive a clean 200 OK."""
    return {
        "service": "Don Bosco Safety & Support Backend",
        "status": "ok",
        "health_endpoint": "/health",
    }


@app.get("/health")
def health():
    """Health check endpoint confirming API and database connectivity."""
    try:
        with get_conn() as conn:
            conn.execute("SELECT 1")
        return {"status": "ok", "database_connected": True}
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Database error: {exc}")


class RegisterRequest(BaseModel):
    role: str = Field(..., pattern="^(STUDENT|PARENT)$")
    full_name: str = Field(..., min_length=2, max_length=120)
    grade_section: Optional[str] = Field(default=None, max_length=40)
    student_code: Optional[str] = Field(default=None, max_length=50)
    contact_info: Optional[str] = Field(default=None, max_length=120)
    device_binding_id: Optional[str] = None


@app.post("/api/register")
def register_user(req: RegisterRequest):
    """Issue a Fernet-encrypted token for a student or parent and bind it to a device."""
    role = req.role.strip().upper()
    full_name = req.full_name.strip()
    grade_section = (req.grade_section or "").strip().upper() or None
    student_code = (req.student_code or "").strip().upper() or None
    contact_info = (req.contact_info or "").strip() or None
    device_id = (req.device_binding_id or "").strip() or f"dev-{uuid.uuid4()}"
    device_hash = sha256_text(device_id)
    now_iso = datetime.now(timezone.utc).isoformat()

    payload = {
        "role": role,
        "full_name": full_name,
        "grade_section": grade_section,
        "student_code": student_code,
        "contact_info": contact_info,
        "issued_at": now_iso,
    }
    encrypted_token = fernet.encrypt(json.dumps(payload).encode("utf-8")).decode("utf-8")
    token_hash = sha256_text(encrypted_token)

    try:
        with get_conn() as conn:
            # If the school roster has active students, verify STUDENT registrations by name & grade/section
            if role == "STUDENT":
                roster_count_row = conn.execute(
                    "SELECT COUNT(*) AS cnt FROM roster_students WHERE is_active = TRUE"
                ).fetchone()
                has_roster = (roster_count_row["cnt"] if roster_count_row else 0) > 0
                if has_roster:
                    matched = conn.execute(
                        """
                        SELECT student_code, full_name, grade_section
                        FROM roster_students
                        WHERE is_active = TRUE
                          AND LOWER(TRIM(full_name)) = LOWER(%s::text)
                          AND (%s::text IS NULL OR UPPER(TRIM(grade_section)) = %s::text)
                        LIMIT 1
                        """,
                        (full_name, grade_section, grade_section),
                    ).fetchone()
                    if not matched:
                        raise HTTPException(
                            status_code=403,
                            detail="Student details do not match the active school roster. Please verify your full name and grade/section.",
                        )
                    full_name = matched["full_name"]
                    grade_section = matched["grade_section"]
                    student_code = matched["student_code"] or student_code

            conn.execute(
                """
                INSERT INTO registered_tokens (
                    role, full_name, grade_section, student_code, contact_info,
                    token_hash, encrypted_token, device_hash, is_revoked, created_at
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, FALSE, %s)
                """,
                (
                    role,
                    full_name,
                    grade_section,
                    student_code,
                    contact_info,
                    token_hash,
                    encrypted_token,
                    device_hash,
                    now_iso,
                ),
            )
            record_audit(
                conn,
                role,
                "ISSUE_TOKEN",
                token_hash[:12],
                {"role": role, "grade_section": grade_section},
            )
            conn.commit()

        return {
            "message": "Encrypted token generated and bound to this device.",
            "role": role,
            "token": encrypted_token,
            "device_binding_id": device_id,
            "grade_section": grade_section,
        }
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Token generation failed: {exc}")


class TokenReportRequest(BaseModel):
    token: str = Field(..., min_length=10)
    device_binding_id: Optional[str] = None
    category: str = Field(..., min_length=2, max_length=40)
    urgency: str = Field(default="NORMAL", pattern="^(LOW|NORMAL|HIGH)$")
    details: str = Field(..., min_length=5, max_length=4000)
    linked_grade_section: Optional[str] = Field(default=None, max_length=40)


@app.post("/api/reports/submit")
def submit_token_report(req: TokenReportRequest):
    """Validate a student or parent token and save a new report."""
    raw_token = req.token.strip()
    token_hash = sha256_text(raw_token)

    try:
        decrypted_raw = fernet.decrypt(raw_token.encode("utf-8")).decode("utf-8")
        json.loads(decrypted_raw)
    except (InvalidToken, ValueError, json.JSONDecodeError):
        raise HTTPException(status_code=401, detail="Invalid or corrupted token")

    try:
        with get_conn() as conn:
            row = conn.execute(
                """
                SELECT id, role, full_name, grade_section, device_hash, is_revoked
                FROM registered_tokens
                WHERE token_hash = %s
                """,
                (token_hash,),
            ).fetchone()

            if not row or row["is_revoked"]:
                raise HTTPException(status_code=401, detail="Token is not recognized or has been revoked")

            incoming_device = (req.device_binding_id or "").strip()
            if not incoming_device or sha256_text(incoming_device) != row["device_hash"]:
                raise HTTPException(status_code=403, detail="This token is locked to the phone/device it was issued on")

            source_type = "STUDENT_TOKEN" if row["role"] == "STUDENT" else "PARENT_TOKEN"
            grade_section = (req.linked_grade_section or row["grade_section"] or "").strip().upper() or None
            now_iso = datetime.now(timezone.utc).isoformat()
            case_code = f"DBHS-{uuid.uuid4().hex[:6].upper()}"

            created = conn.execute(
                """
                INSERT INTO reports (
                    case_code, source_type, category, urgency, details,
                    linked_grade_section, token_hash, status, counselor_note, created_at, updated_at
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, 'NEW', '', %s, %s)
                RETURNING id, case_code, source_type, category, urgency, details, linked_grade_section, status, counselor_note, created_at, updated_at
                """,
                (
                    case_code,
                    source_type,
                    req.category.strip().upper(),
                    req.urgency.strip().upper(),
                    req.details.strip(),
                    grade_section,
                    token_hash,
                    now_iso,
                    now_iso,
                ),
            ).fetchone()

            record_audit(
                conn,
                row["role"],
                "SUBMIT_REPORT",
                case_code,
                {"category": created["category"], "urgency": created["urgency"]},
            )
            conn.commit()

        report_dict = dict(created)
        report_dict["has_student_token"] = row["role"] == "STUDENT"
        return {"message": "Report submitted securely.", "report": report_dict}
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed submitting report: {exc}")


class DirectorLoginRequest(BaseModel):
    password: str


@app.post("/api/director/login")
def director_login(req: DirectorLoginRequest):
    """Authenticate the director password."""
    verify_director(req.password)
    return {"authenticated": True, "role": "DIRECTOR"}


@app.get("/api/director/dashboard")
def director_dashboard(
    status: Optional[str] = Query(default=None),
    category: Optional[str] = Query(default=None),
    x_director_password: Optional[str] = Header(default=None),
):
    """Return report statistics, filtered reports, and recent audit logs for the director."""
    verify_director(x_director_password)

    try:
        with get_conn() as conn:
            all_reports = conn.execute("SELECT * FROM reports ORDER BY id DESC").fetchall()

            filtered = []
            for r in all_reports:
                if status and r["status"] != status:
                    continue
                if category and r["category"] != category:
                    continue
                item = dict(r)
                item["has_student_token"] = bool(r["token_hash"]) and r["source_type"] == "STUDENT_TOKEN"
                filtered.append(item)

            summary = {
                "total_reports": len(all_reports),
                "new_count": sum(1 for r in all_reports if r["status"] == "NEW"),
                "in_review_count": sum(1 for r in all_reports if r["status"] == "IN_REVIEW"),
                "counselor_assigned_count": sum(1 for r in all_reports if r["status"] == "COUNSELOR_ASSIGNED"),
                "resolved_count": sum(1 for r in all_reports if r["status"] == "RESOLVED"),
                "student_reports_count": sum(1 for r in all_reports if r["source_type"] == "STUDENT_TOKEN"),
                "parent_reports_count": sum(1 for r in all_reports if r["source_type"] == "PARENT_TOKEN"),
            }

            audit_logs = conn.execute(
                "SELECT id, actor_role, action, target_ref, created_at FROM audit_logs ORDER BY id DESC LIMIT 50"
            ).fetchall()

        return {
            "summary": summary,
            "reports": filtered,
            "audit_logs": [dict(a) for a in audit_logs],
        }
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed loading dashboard: {exc}")


class UpdateReportRequest(BaseModel):
    status: str = Field(..., pattern="^(NEW|IN_REVIEW|COUNSELOR_ASSIGNED|RESOLVED)$")
    counselor_note: str = Field(default="", max_length=2000)


@app.patch("/api/director/reports/{report_id}")
def update_report(
    report_id: int,
    req: UpdateReportRequest,
    x_director_password: Optional[str] = Header(default=None),
):
    """Update a report's status and counselor/director notes."""
    verify_director(x_director_password)
    now_iso = datetime.now(timezone.utc).isoformat()

    try:
        with get_conn() as conn:
            updated = conn.execute(
                """
                UPDATE reports
                SET status = %s, counselor_note = %s, updated_at = %s
                WHERE id = %s
                RETURNING id, case_code, status, counselor_note, updated_at
                """,
                (req.status, req.counselor_note, now_iso, report_id),
            ).fetchone()

            if not updated:
                raise HTTPException(status_code=404, detail="Report not found")

            record_audit(
                conn,
                "DIRECTOR",
                "UPDATE_REPORT",
                updated["case_code"],
                {"status": req.status},
            )
            conn.commit()

        return {"message": "Report updated.", "report": dict(updated)}
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed updating report: {exc}")


class DirectorLookupTokenRequest(BaseModel):
    token: str = Field(..., min_length=10)
    report_id: Optional[int] = None
    reason: str = Field(default="Director identity verification", min_length=2, max_length=500)


@app.post("/api/director/lookup-token")
def director_lookup_token(
    req: DirectorLookupTokenRequest,
    x_director_password: Optional[str] = Header(default=None),
):
    """Decrypt a student or parent token so the director can view the registered name."""
    verify_director(x_director_password)
    raw_token = req.token.strip()
    token_hash = sha256_text(raw_token)

    try:
        decrypted_raw = fernet.decrypt(raw_token.encode("utf-8")).decode("utf-8")
        payload = json.loads(decrypted_raw)
    except (InvalidToken, ValueError, json.JSONDecodeError):
        raise HTTPException(status_code=400, detail="Token could not be decrypted")

    try:
        with get_conn() as conn:
            token_row = conn.execute(
                """
                SELECT id, role, full_name, grade_section, student_code, contact_info, created_at
                FROM registered_tokens
                WHERE token_hash = %s
                """,
                (token_hash,),
            ).fetchone()

            target_ref = token_hash[:12]
            if req.report_id:
                rep = conn.execute("SELECT case_code FROM reports WHERE id = %s", (req.report_id,)).fetchone()
                if rep:
                    target_ref = rep["case_code"]

            record_audit(
                conn,
                "DIRECTOR",
                "DECRYPT_TOKEN_LOOKUP",
                target_ref,
                {"reason": req.reason, "role": payload.get("role")},
            )
            conn.commit()

        identity = {
            "role": token_row["role"] if token_row else payload.get("role"),
            "full_name": token_row["full_name"] if token_row else payload.get("full_name"),
            "grade_section": token_row["grade_section"] if token_row else payload.get("grade_section"),
            "student_code": token_row["student_code"] if token_row else payload.get("student_code"),
            "contact_info": token_row["contact_info"] if token_row else payload.get("contact_info"),
            "issued_at": token_row["created_at"] if token_row else payload.get("issued_at"),
        }

        return {
            "case_code": target_ref,
            "audit_recorded": True,
            "identity": identity,
        }
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Token lookup failed: {exc}")


class DirectorDecryptReportRequest(BaseModel):
    report_id: int
    reason: str = Field(default="Authorized director safety/counseling review", min_length=2, max_length=500)


@app.post("/api/director/decrypt-token")
def director_decrypt_report_token(
    req: DirectorDecryptReportRequest,
    x_director_password: Optional[str] = Header(default=None),
):
    """Decrypt the student token associated with a specific report ID."""
    verify_director(x_director_password)

    try:
        with get_conn() as conn:
            rep = conn.execute(
                "SELECT id, case_code, token_hash FROM reports WHERE id = %s",
                (req.report_id,),
            ).fetchone()
            if not rep or not rep["token_hash"]:
                raise HTTPException(status_code=404, detail="Report or associated token not found")

            tok = conn.execute(
                """
                SELECT role, full_name, grade_section, student_code, contact_info, encrypted_token, created_at
                FROM registered_tokens
                WHERE token_hash = %s
                """,
                (rep["token_hash"],),
            ).fetchone()
            if not tok:
                raise HTTPException(status_code=404, detail="Token record not found")

            decrypted_raw = fernet.decrypt(tok["encrypted_token"].encode("utf-8")).decode("utf-8")
            payload = json.loads(decrypted_raw)

            record_audit(
                conn,
                "DIRECTOR",
                "DECRYPT_STUDENT_TOKEN",
                rep["case_code"],
                {"reason": req.reason, "report_id": req.report_id},
            )
            conn.commit()

        student_identity = {
            "role": tok["role"] or payload.get("role"),
            "full_name": tok["full_name"] or payload.get("full_name"),
            "grade_section": tok["grade_section"] or payload.get("grade_section"),
            "student_code": tok["student_code"] or payload.get("student_code"),
            "contact_info": tok["contact_info"] or payload.get("contact_info"),
            "issued_at": tok["created_at"] or payload.get("issued_at"),
        }

        return {
            "case_code": rep["case_code"],
            "audit_recorded": True,
            "student_identity": student_identity,
        }
    except HTTPException:
        raise
    except InvalidToken:
        raise HTTPException(status_code=400, detail="Stored token could not be decrypted")
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Decryption failed: {exc}")


# --- Director Student Roster Management Endpoints ---

class RosterStudentCreateRequest(BaseModel):
    student_code: Optional[str] = Field(default=None, max_length=50)
    full_name: str = Field(..., min_length=2, max_length=120)
    grade_section: str = Field(..., min_length=1, max_length=40)


class RosterBulkImportRequest(BaseModel):
    lines: str = Field(..., min_length=3, max_length=50000)


@app.get("/api/director/roster")
def list_roster_students(
    search: Optional[str] = Query(default=None),
    x_director_password: Optional[str] = Header(default=None),
):
    """List students in the school roster for the director."""
    verify_director(x_director_password)
    try:
        with get_conn() as conn:
            if search and search.strip():
                term = f"%{search.strip()}%"
                rows = conn.execute(
                    """
                    SELECT id, student_code, full_name, grade_section, is_active, created_at
                    FROM roster_students
                    WHERE full_name ILIKE %s OR grade_section ILIKE %s
                    ORDER BY grade_section ASC, full_name ASC
                    """,
                    (term, term),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT id, student_code, full_name, grade_section, is_active, created_at
                    FROM roster_students
                    ORDER BY grade_section ASC, full_name ASC
                    """
                ).fetchall()
        return {"students": [dict(r) for r in rows], "count": len(rows)}
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed loading roster: {exc}")


@app.post("/api/director/roster")
def add_roster_student(
    req: RosterStudentCreateRequest,
    x_director_password: Optional[str] = Header(default=None),
):
    """Add a student to the school roster using full name and grade/section (ID optional)."""
    verify_director(x_director_password)
    name = req.full_name.strip()
    grade = req.grade_section.strip().upper()
    code = (req.student_code or "").strip().upper() or None
    now_iso = datetime.now(timezone.utc).isoformat()

    try:
        with get_conn() as conn:
            existing = conn.execute(
                """
                SELECT id FROM roster_students
                WHERE LOWER(TRIM(full_name)) = LOWER(%s)
                  AND UPPER(TRIM(grade_section)) = %s
                LIMIT 1
                """,
                (name, grade),
            ).fetchone()

            if existing:
                row = conn.execute(
                    """
                    UPDATE roster_students
                    SET full_name = %s, grade_section = %s, is_active = TRUE
                    WHERE id = %s
                    RETURNING id, student_code, full_name, grade_section, is_active, created_at
                    """,
                    (name, grade, existing["id"]),
                ).fetchone()
            else:
                row = conn.execute(
                    """
                    INSERT INTO roster_students (student_code, full_name, grade_section, is_active, created_at)
                    VALUES (%s, %s, %s, TRUE, %s)
                    RETURNING id, student_code, full_name, grade_section, is_active, created_at
                    """,
                    (code, name, grade, now_iso),
                ).fetchone()

            record_audit(
                conn,
                "DIRECTOR",
                "UPSERT_ROSTER_STUDENT",
                name,
                {"full_name": name, "grade_section": grade},
            )
            conn.commit()
        return {"message": "Student saved to school roster.", "student": dict(row)}
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed saving student to roster: {exc}")


@app.post("/api/director/roster/bulk")
def bulk_import_roster_students(
    req: RosterBulkImportRequest,
    x_director_password: Optional[str] = Header(default=None),
):
    """Bulk import students from lines formatted as: FULL_NAME, GRADE_SECTION"""
    verify_director(x_director_password)
    now_iso = datetime.now(timezone.utc).isoformat()
    imported = 0
    skipped = 0

    try:
        with get_conn() as conn:
            for raw_line in req.lines.splitlines():
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue
                parts = [p.strip() for p in line.split(",")]
                if len(parts) < 2 or not parts[0] or not parts[1]:
                    skipped += 1
                    continue
                name = parts[0]
                grade = parts[1].upper()

                existing = conn.execute(
                    """
                    SELECT id FROM roster_students
                    WHERE LOWER(TRIM(full_name)) = LOWER(%s)
                      AND UPPER(TRIM(grade_section)) = %s
                    LIMIT 1
                    """,
                    (name, grade),
                ).fetchone()

                if existing:
                    conn.execute(
                        """
                        UPDATE roster_students
                        SET full_name = %s, grade_section = %s, is_active = TRUE
                        WHERE id = %s
                        """,
                        (name, grade, existing["id"]),
                    )
                else:
                    conn.execute(
                        """
                        INSERT INTO roster_students (student_code, full_name, grade_section, is_active, created_at)
                        VALUES (NULL, %s, %s, TRUE, %s)
                        """,
                        (name, grade, now_iso),
                    )
                imported += 1

            record_audit(
                conn,
                "DIRECTOR",
                "BULK_IMPORT_ROSTER",
                f"{imported}_STUDENTS",
                {"imported": imported, "skipped": skipped},
            )
            conn.commit()
        return {"message": f"Imported {imported} student(s) into roster.", "imported": imported, "skipped": skipped}
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Bulk import failed: {exc}")


@app.delete("/api/director/roster/{student_id}")
def delete_roster_student(
    student_id: int,
    x_director_password: Optional[str] = Header(default=None),
):
    """Remove a student from the school roster."""
    verify_director(x_director_password)
    try:
        with get_conn() as conn:
            deleted = conn.execute(
                "DELETE FROM roster_students WHERE id = %s RETURNING full_name",
                (student_id,),
            ).fetchone()
            if not deleted:
                raise HTTPException(status_code=404, detail="Roster student not found")
            record_audit(conn, "DIRECTOR", "DELETE_ROSTER_STUDENT", deleted["full_name"], {})
            conn.commit()
        return {"message": "Student removed from roster."}
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed deleting roster student: {exc}")


# --- Backward-compatible alias endpoints for legacy clients ---

class LegacyStudentRegisterRequest(BaseModel):
    student_code: str = Field(..., min_length=1, max_length=50)
    full_name: str = Field(..., min_length=2, max_length=120)
    grade_section: str = Field(..., min_length=1, max_length=40)
    device_binding_id: Optional[str] = None


@app.post("/api/student/register")
def legacy_student_register(req: LegacyStudentRegisterRequest):
    """Issue a student token without requiring a pre-populated roster."""
    return register_user(
        RegisterRequest(
            role="STUDENT",
            full_name=req.full_name,
            grade_section=req.grade_section,
            student_code=req.student_code,
            contact_info=None,
            device_binding_id=req.device_binding_id,
        )
    )


class LegacyStudentReportRequest(BaseModel):
    token: str = Field(..., min_length=10)
    device_binding_id: Optional[str] = None
    category: str = Field(..., min_length=2, max_length=40)
    urgency: str = Field(default="NORMAL", pattern="^(LOW|NORMAL|HIGH)$")
    details: str = Field(..., min_length=5, max_length=4000)


@app.post("/api/reports/student")
def legacy_student_report(req: LegacyStudentReportRequest):
    """Submit a student report via token."""
    return submit_token_report(
        TokenReportRequest(
            token=req.token,
            device_binding_id=req.device_binding_id,
            category=req.category,
            urgency=req.urgency,
            details=req.details,
            linked_grade_section=None,
        )
    )


class LegacyParentReportRequest(BaseModel):
    parent_name: Optional[str] = Field(default=None, max_length=120)
    parent_contact: Optional[str] = Field(default=None, max_length=120)
    linked_grade_section: Optional[str] = Field(default=None, max_length=40)
    category: str = Field(..., min_length=2, max_length=40)
    urgency: str = Field(default="NORMAL", pattern="^(LOW|NORMAL|HIGH)$")
    details: str = Field(..., min_length=5, max_length=4000)


@app.post("/api/reports/parent")
def legacy_parent_report(req: LegacyParentReportRequest):
    """Issue a parent token if needed and submit a parent report."""
    try:
        reg = register_user(
            RegisterRequest(
                role="PARENT",
                full_name=(req.parent_name or "Parent / Guardian").strip() or "Parent / Guardian",
                grade_section=req.linked_grade_section,
                student_code=None,
                contact_info=req.parent_contact,
                device_binding_id=None,
            )
        )
        return submit_token_report(
            TokenReportRequest(
                token=reg["token"],
                device_binding_id=reg["device_binding_id"],
                category=req.category,
                urgency=req.urgency,
                details=req.details,
                linked_grade_section=req.linked_grade_section,
            )
        )
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Parent report submission failed: {exc}")
