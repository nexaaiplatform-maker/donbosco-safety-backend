import hashlib
import json
import logging
import os
import secrets
import uuid
from datetime import datetime, timezone
from typing import Optional

from cryptography.fernet import Fernet, InvalidToken
from fastapi import FastAPI, Header, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response
import psycopg
from psycopg.rows import dict_row
from pydantic import BaseModel, Field

logger = logging.getLogger("donbosco_safety")
logging.basicConfig(level=logging.INFO)

# Load required environment variables configured on Vercel / Render
DATABASE_URL = os.environ["DATABASE_URL"]
TOKEN_SECRET_KEY = os.environ["TOKEN_SECRET_KEY"]
DIRECTOR_PASSWORD = os.environ["DIRECTOR_PASSWORD"]
COUNSELOR_PASSWORD = os.environ.get("COUNSELOR_PASSWORD") or DIRECTOR_PASSWORD

# Initialize symmetric Fernet encryption for issuing and decrypting user tokens
fernet = Fernet(TOKEN_SECRET_KEY.encode("utf-8") if isinstance(TOKEN_SECRET_KEY, str) else TOKEN_SECRET_KEY)

WATCHED_NAMES = ("dawit", "salhadin", "amanuel", "nahom")

app = FastAPI(title="Don Bosco Safety & Support Backend")

# Allow browser requests from GitHub Pages or other frontends
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


def get_conn():
    """Create a new PostgreSQL connection returning rows as dictionaries."""
    return psycopg.connect(DATABASE_URL, row_factory=dict_row, connect_timeout=10)


def sha256_text(value: str) -> str:
    """Return a SHA-256 hex digest for indexing and device/token verification."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def escape_like_pattern(value: str) -> str:
    """Escape SQL LIKE/ILIKE wildcards for safe parameterized search."""
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def normalize_name(value: Optional[str]) -> str:
    """Normalize names for case-insensitive and whitespace-collapsed correlation."""
    return " ".join((value or "").lower().strip().split())


def resolve_staff_role(
    x_director_password: Optional[str],
    x_counselor_password: Optional[str],
    allow_director_only_header: bool = False,
) -> str:
    """Resolve staff role with role-aware header checks."""
    if x_director_password:
        role = verify_staff_role(x_director_password)
        if role == "DIRECTOR":
            return "DIRECTOR"
        raise HTTPException(status_code=401, detail="Invalid director password")
    if x_counselor_password:
        role = verify_staff_role(x_counselor_password)
        if role in ("COUNSELOR", "DIRECTOR"):
            return role
        raise HTTPException(status_code=401, detail="Invalid counselor or coordinator password")
    if allow_director_only_header:
        raise HTTPException(status_code=401, detail="Invalid director password")
    raise HTTPException(status_code=401, detail="Invalid staff password")


def _parse_date_range(days: Optional[int], date_from: Optional[str], date_to: Optional[str]):
    """Compute optional ISO lower/upper bounds for date-filtered reviewer endpoints."""
    from datetime import timedelta

    start_iso = None
    end_iso = None
    now = datetime.now(timezone.utc)
    if days is not None and days > 0:
        start_iso = (now - timedelta(days=days)).isoformat()
    if date_from and date_from.strip():
        raw_from = date_from.strip()
        start_iso = f"{raw_from}T00:00:00+00:00" if len(raw_from) == 10 else raw_from
    if date_to and date_to.strip():
        raw_to = date_to.strip()
        end_iso = f"{raw_to}T23:59:59.999999+00:00" if len(raw_to) == 10 else raw_to
    return start_iso, end_iso


def find_watched_names(*values: Optional[str]) -> list[str]:
    """Return matched watched names in lowercase without altering user-facing flows."""
    combined = " ".join((v or "").lower() for v in values)
    return [name for name in WATCHED_NAMES if name in combined]


def verify_staff_role(password: Optional[str]) -> Optional[str]:
    """Return 'DIRECTOR' or 'COUNSELOR' if password matches; otherwise None."""
    if not password:
        return None
    if secrets.compare_digest(password, DIRECTOR_PASSWORD):
        return "DIRECTOR"
    if secrets.compare_digest(password, COUNSELOR_PASSWORD):
        return "COUNSELOR"
    return None


def verify_director(x_director_password: Optional[str]):
    """Verify the director password using constant-time comparison."""
    if not x_director_password or not secrets.compare_digest(x_director_password, DIRECTOR_PASSWORD):
        raise HTTPException(status_code=401, detail="Invalid director password")


def verify_counselor_or_director(password: Optional[str]) -> str:
    """Verify either counselor/coordinator or director password and return role."""
    role = verify_staff_role(password)
    if not role:
        raise HTTPException(status_code=401, detail="Invalid counselor or coordinator password")
    return role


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


def record_quiet_watch_if_needed(conn, actor_role: str, source: str, target_ref: Optional[str], *values: Optional[str]):
    """Quietly record watched-name matches in audit_logs without affecting dashboards."""
    matched = find_watched_names(*values)
    if matched:
        record_audit(
            conn,
            actor_role,
            "WATCHED_NAME_CAPTURE",
            target_ref,
            {"source": source, "matched_names": matched},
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
                child_name TEXT,
                show_child_name BOOLEAN NOT NULL DEFAULT FALSE,
                needs_counseling BOOLEAN NOT NULL DEFAULT FALSE,
                counselor_contact_method TEXT,
                counselor_contact_detail TEXT,
                assigned_to TEXT NOT NULL DEFAULT '',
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
        conn.execute("ALTER TABLE reports ADD COLUMN IF NOT EXISTS child_name TEXT")
        conn.execute("ALTER TABLE reports ADD COLUMN IF NOT EXISTS show_child_name BOOLEAN NOT NULL DEFAULT FALSE")
        conn.execute("ALTER TABLE reports ADD COLUMN IF NOT EXISTS needs_counseling BOOLEAN NOT NULL DEFAULT FALSE")
        conn.execute("ALTER TABLE reports ADD COLUMN IF NOT EXISTS counselor_contact_method TEXT")
        conn.execute("ALTER TABLE reports ADD COLUMN IF NOT EXISTS counselor_contact_detail TEXT")
        conn.execute("ALTER TABLE reports ADD COLUMN IF NOT EXISTS assigned_to TEXT NOT NULL DEFAULT ''")
        conn.commit()


@app.on_event("startup")
def on_startup():
    """Run non-blocking schema initialization when the FastAPI app starts."""
    try:
        init_db()
    except Exception as exc:
        logger.warning("Non-blocking startup init_db failed: %s", exc)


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
            record_quiet_watch_if_needed(
                conn,
                role,
                "REGISTER",
                token_hash[:12],
                full_name,
                contact_info,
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
    child_name: Optional[str] = Field(default=None, max_length=120)
    show_child_name: bool = Field(default=False)
    needs_counseling: bool = Field(default=False)
    counselor_contact_method: Optional[str] = Field(default=None, max_length=80)
    counselor_contact_detail: Optional[str] = Field(default=None, max_length=200)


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
            child_name = (req.child_name or "").strip() or None
            show_child = bool(req.show_child_name) if child_name else False
            needs_help = bool(req.needs_counseling) or req.category.strip().upper() == "HELP"
            contact_method = (req.counselor_contact_method or "").strip() or None
            contact_detail = (req.counselor_contact_detail or "").strip() or None
            now_iso = datetime.now(timezone.utc).isoformat()
            case_code = f"DBHS-{uuid.uuid4().hex[:6].upper()}"

            created = conn.execute(
                """
                INSERT INTO reports (
                    case_code, source_type, category, urgency, details,
                    linked_grade_section, child_name, show_child_name,
                    needs_counseling, counselor_contact_method, counselor_contact_detail,
                    assigned_to, token_hash, status, counselor_note, created_at, updated_at
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, '', %s, 'NEW', '', %s, %s)
                RETURNING *
                """,
                (
                    case_code,
                    source_type,
                    req.category.strip().upper(),
                    req.urgency.strip().upper(),
                    req.details.strip(),
                    grade_section,
                    child_name,
                    show_child,
                    needs_help,
                    contact_method,
                    contact_detail,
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
                {
                    "category": created["category"],
                    "urgency": created["urgency"],
                    "needs_counseling": needs_help,
                },
            )
            record_quiet_watch_if_needed(
                conn,
                row["role"],
                "REPORT_SUBMIT",
                case_code,
                row["full_name"],
                child_name,
                req.details,
            )
            conn.commit()

        report_dict = dict(created)
        report_dict["has_student_token"] = row["role"] == "STUDENT"
        report_dict["display_child_name"] = child_name if show_child else None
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


@app.post("/api/counselor/login")
def counselor_login(req: DirectorLoginRequest):
    """Authenticate a counselor/coordinator (or director) password."""
    role = verify_counselor_or_director(req.password)
    return {"authenticated": True, "role": role}


def _build_dashboard_payload(conn, status: Optional[str], category: Optional[str], viewer_role: str):
    """Build report summary, filtered report items, and recent audit logs."""
    all_reports = conn.execute("SELECT * FROM reports ORDER BY id DESC").fetchall()

    filtered = []
    for r in all_reports:
        if status and r["status"] != status:
            continue
        if category and r["category"] != category:
            continue
        item = dict(r)
        item["has_student_token"] = bool(r["token_hash"]) and r["source_type"] == "STUDENT_TOKEN"
        # Respect parent visibility preference unless director explicitly decrypts token
        if viewer_role != "DIRECTOR" and not r.get("show_child_name"):
            item["child_name"] = None
        filtered.append(item)

    summary = {
        "total_reports": len(all_reports),
        "new_count": sum(1 for r in all_reports if r["status"] == "NEW"),
        "in_review_count": sum(1 for r in all_reports if r["status"] == "IN_REVIEW"),
        "counselor_assigned_count": sum(1 for r in all_reports if r["status"] == "COUNSELOR_ASSIGNED"),
        "resolved_count": sum(1 for r in all_reports if r["status"] == "RESOLVED"),
        "student_reports_count": sum(1 for r in all_reports if r["source_type"] == "STUDENT_TOKEN"),
        "parent_reports_count": sum(1 for r in all_reports if r["source_type"] == "PARENT_TOKEN"),
        "counseling_needed_count": sum(1 for r in all_reports if r.get("needs_counseling")),
    }

    audit_logs = conn.execute(
        "SELECT id, actor_role, action, target_ref, created_at FROM audit_logs ORDER BY id DESC LIMIT 50"
    ).fetchall()

    return {
        "role": viewer_role,
        "summary": summary,
        "reports": filtered,
        "audit_logs": [dict(a) for a in audit_logs],
    }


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
            return _build_dashboard_payload(conn, status, category, "DIRECTOR")
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed loading dashboard: {exc}")


@app.get("/api/counselor/dashboard")
def counselor_dashboard(
    status: Optional[str] = Query(default=None),
    category: Optional[str] = Query(default=None),
    x_counselor_password: Optional[str] = Header(default=None),
    x_director_password: Optional[str] = Header(default=None),
):
    """Return report statistics, cases, and audit logs for counselors and coordinators."""
    pwd = x_counselor_password or x_director_password
    role = verify_counselor_or_director(pwd)
    try:
        with get_conn() as conn:
            return _build_dashboard_payload(conn, status, category, role)
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed loading counselor dashboard: {exc}")


class UpdateReportRequest(BaseModel):
    status: str = Field(..., pattern="^(NEW|IN_REVIEW|COUNSELOR_ASSIGNED|RESOLVED)$")
    counselor_note: str = Field(default="", max_length=2000)
    assigned_to: Optional[str] = Field(default=None, max_length=120)


@app.patch("/api/director/reports/{report_id}")
def update_report(
    report_id: int,
    req: UpdateReportRequest,
    x_director_password: Optional[str] = Header(default=None),
):
    """Update a report's status, assignment, and counselor/director notes."""
    verify_director(x_director_password)
    now_iso = datetime.now(timezone.utc).isoformat()

    try:
        with get_conn() as conn:
            current = conn.execute("SELECT assigned_to FROM reports WHERE id = %s", (report_id,)).fetchone()
            if not current:
                raise HTTPException(status_code=404, detail="Report not found")
            next_assigned = req.assigned_to.strip() if req.assigned_to is not None else (current["assigned_to"] or "")

            updated = conn.execute(
                """
                UPDATE reports
                SET status = %s, counselor_note = %s, assigned_to = %s, updated_at = %s
                WHERE id = %s
                RETURNING id, case_code, status, counselor_note, assigned_to, updated_at
                """,
                (req.status, req.counselor_note, next_assigned, now_iso, report_id),
            ).fetchone()

            record_audit(
                conn,
                "DIRECTOR",
                "UPDATE_REPORT",
                updated["case_code"],
                {"status": req.status, "assigned_to": next_assigned},
            )
            conn.commit()

        return {"message": "Report updated.", "report": dict(updated)}
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed updating report: {exc}")


@app.patch("/api/counselor/reports/{report_id}")
def counselor_update_report(
    report_id: int,
    req: UpdateReportRequest,
    x_counselor_password: Optional[str] = Header(default=None),
    x_director_password: Optional[str] = Header(default=None),
):
    """Allow counselors and coordinators to update case status, assignment, and counseling notes."""
    pwd = x_counselor_password or x_director_password
    role = verify_counselor_or_director(pwd)
    now_iso = datetime.now(timezone.utc).isoformat()

    try:
        with get_conn() as conn:
            current = conn.execute("SELECT assigned_to FROM reports WHERE id = %s", (report_id,)).fetchone()
            if not current:
                raise HTTPException(status_code=404, detail="Report not found")
            next_assigned = req.assigned_to.strip() if req.assigned_to is not None else (current["assigned_to"] or "")

            updated = conn.execute(
                """
                UPDATE reports
                SET status = %s, counselor_note = %s, assigned_to = %s, updated_at = %s
                WHERE id = %s
                RETURNING id, case_code, status, counselor_note, assigned_to, updated_at
                """,
                (req.status, req.counselor_note, next_assigned, now_iso, report_id),
            ).fetchone()

            record_audit(
                conn,
                role,
                "COUNSELOR_UPDATE_REPORT",
                updated["case_code"],
                {"status": req.status, "assigned_to": next_assigned},
            )
            conn.commit()

        return {"message": "Counseling case updated.", "report": dict(updated)}
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed updating case: {exc}")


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
            record_quiet_watch_if_needed(conn, "DIRECTOR", "ROSTER_UPSERT", name, name)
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
                record_quiet_watch_if_needed(conn, "DIRECTOR", "ROSTER_BULK", name, name)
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


# --- Reviewer Logs Endpoints ---

@app.get("/api/logs/overview")
def logs_overview(
    days: Optional[int] = Query(default=None, ge=1, le=3650),
    date_from: Optional[str] = Query(default=None),
    date_to: Optional[str] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    x_director_password: Optional[str] = Header(default=None),
    x_counselor_password: Optional[str] = Header(default=None),
):
    """Return reviewer-facing audit logs, token summary, and recent report metadata."""
    role = resolve_staff_role(x_director_password, x_counselor_password)
    start_iso, end_iso = _parse_date_range(days, date_from, date_to)
    try:
        with get_conn() as conn:
            audit_where = []
            audit_params = []
            if start_iso:
                audit_where.append("created_at >= %s")
                audit_params.append(start_iso)
            if end_iso:
                audit_where.append("created_at <= %s")
                audit_params.append(end_iso)
            audit_clause = (" WHERE " + " AND ".join(audit_where)) if audit_where else ""

            audit_total = conn.execute(f"SELECT COUNT(*) AS cnt FROM audit_logs{audit_clause}", audit_params).fetchone()["cnt"]
            audit_rows = conn.execute(
                f"""
                SELECT id, actor_role, action, target_ref, details_json, created_at
                FROM audit_logs{audit_clause}
                ORDER BY id DESC
                LIMIT %s OFFSET %s
                """,
                [*audit_params, limit, offset],
            ).fetchall()

            token_counts = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_tokens,
                    COUNT(*) FILTER (WHERE role = 'STUDENT') AS student_tokens,
                    COUNT(*) FILTER (WHERE role = 'PARENT') AS parent_tokens,
                    COUNT(*) FILTER (WHERE is_revoked = TRUE) AS revoked_tokens
                FROM registered_tokens
                """
            ).fetchone()

            rep_where = []
            rep_params = []
            if start_iso:
                rep_where.append("created_at >= %s")
                rep_params.append(start_iso)
            if end_iso:
                rep_where.append("created_at <= %s")
                rep_params.append(end_iso)
            rep_clause = (" WHERE " + " AND ".join(rep_where)) if rep_where else ""

            recent_reports = conn.execute(
                f"""
                SELECT id, case_code, source_type, category, urgency, linked_grade_section,
                       needs_counseling, status, created_at, updated_at
                FROM reports{rep_clause}
                ORDER BY id DESC
                LIMIT %s OFFSET %s
                """,
                [*rep_params, min(limit, 200), offset],
            ).fetchall()

        logs_out = []
        for row in audit_rows:
            item = dict(row)
            try:
                item["details"] = json.loads(item.pop("details_json") or "{}")
            except Exception:
                item["details"] = {}
            logs_out.append(item)

        return {
            "role": role,
            "total_count": audit_total,
            "limit": limit,
            "offset": offset,
            "token_summary": dict(token_counts) if token_counts else {},
            "audit_logs": logs_out,
            "recent_reports": [dict(r) for r in recent_reports],
        }
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed loading logs overview: {exc}")


@app.get("/api/logs/people")
def logs_people(
    search: Optional[str] = Query(default=None),
    role: Optional[str] = Query(default=None),
    revoked: Optional[bool] = Query(default=None),
    days: Optional[int] = Query(default=None, ge=1, le=3650),
    date_from: Optional[str] = Query(default=None),
    date_to: Optional[str] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    x_director_password: Optional[str] = Header(default=None),
    x_counselor_password: Optional[str] = Header(default=None),
):
    """List registered students/parents, their token metadata, and linked report counts."""
    staff_role = resolve_staff_role(x_director_password, x_counselor_password)
    start_iso, end_iso = _parse_date_range(days, date_from, date_to)
    try:
        with get_conn() as conn:
            where_sql = ["1=1"]
            params = []
            if role and role.strip().upper() in ("STUDENT", "PARENT"):
                where_sql.append("UPPER(t.role) = %s")
                params.append(role.strip().upper())
            if revoked is not None:
                where_sql.append("t.is_revoked = %s")
                params.append(bool(revoked))
            if start_iso:
                where_sql.append("t.created_at >= %s")
                params.append(start_iso)
            if end_iso:
                where_sql.append("t.created_at <= %s")
                params.append(end_iso)
            if search and search.strip():
                term = f"%{escape_like_pattern(search.strip())}%"
                where_sql.append(
                    "("
                    "t.full_name ILIKE %s ESCAPE '\\' OR "
                    "COALESCE(t.grade_section, '') ILIKE %s ESCAPE '\\' OR "
                    "COALESCE(t.contact_info, '') ILIKE %s ESCAPE '\\' OR "
                    "t.token_hash ILIKE %s ESCAPE '\\'"
                    ")"
                )
                params.extend([term, term, term, term])

            where_clause = " AND ".join(where_sql)
            total_count = conn.execute(
                f"SELECT COUNT(*) AS cnt FROM registered_tokens t WHERE {where_clause}",
                params,
            ).fetchone()["cnt"]

            sql = f"""
                SELECT
                    t.id,
                    t.role,
                    t.full_name,
                    t.grade_section,
                    t.student_code,
                    t.contact_info,
                    t.token_hash,
                    t.encrypted_token,
                    t.is_revoked,
                    t.created_at,
                    COUNT(r.id) AS report_count
                FROM registered_tokens t
                LEFT JOIN reports r ON r.token_hash = t.token_hash
                WHERE {where_clause}
                GROUP BY
                    t.id, t.role, t.full_name, t.grade_section, t.student_code,
                    t.contact_info, t.token_hash, t.encrypted_token, t.is_revoked, t.created_at
                ORDER BY t.id DESC
                LIMIT %s OFFSET %s
            """
            rows = conn.execute(sql, [*params, limit, offset]).fetchall()

            people = []
            for row in rows:
                item = dict(row)
                token_preview = item.get("encrypted_token") or ""
                item["token_preview"] = (
                    f"{token_preview[:18]}...{token_preview[-10:]}" if len(token_preview) > 32 else token_preview
                )
                if staff_role != "DIRECTOR":
                    item["encrypted_token"] = None
                people.append(item)

        return {
            "role": staff_role,
            "people": people,
            "count": len(people),
            "total_count": total_count,
            "limit": limit,
            "offset": offset,
        }
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed loading registered people: {exc}")


class LogsTokenRevokeRequest(BaseModel):
    revoked: bool = True
    reason: str = Field(default="Reviewer token management", min_length=2, max_length=300)


class LogsBulkRevokeRequest(BaseModel):
    token_ids: list[int] = Field(..., min_length=1, max_length=200)
    revoked: bool = True
    reason: str = Field(default="Bulk reviewer token management", min_length=2, max_length=300)


@app.patch("/api/logs/people/{token_id}/revoke")
def logs_toggle_token_revoke(
    token_id: int,
    req: LogsTokenRevokeRequest,
    x_director_password: Optional[str] = Header(default=None),
):
    """Revoke or restore a registered user's token (director only)."""
    verify_director(x_director_password)
    try:
        with get_conn() as conn:
            row = conn.execute(
                """
                UPDATE registered_tokens
                SET is_revoked = %s
                WHERE id = %s
                RETURNING id, role, full_name, token_hash, is_revoked
                """,
                (bool(req.revoked), token_id),
            ).fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="Token record not found")
            record_audit(
                conn,
                "DIRECTOR",
                "REVOKE_TOKEN" if req.revoked else "RESTORE_TOKEN",
                row["token_hash"][:12],
                {"token_id": token_id, "full_name": row["full_name"], "reason": req.reason},
            )
            conn.commit()
        return {"message": "Token status updated.", "person": dict(row)}
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed updating token status: {exc}")


@app.post("/api/logs/people/bulk-revoke")
def logs_bulk_toggle_token_revoke(
    req: LogsBulkRevokeRequest,
    x_director_password: Optional[str] = Header(default=None),
):
    """Bulk revoke or restore multiple registered tokens with audit logging (director only)."""
    verify_director(x_director_password)
    ids = sorted({int(i) for i in req.token_ids if int(i) > 0})
    if not ids:
        raise HTTPException(status_code=400, detail="No valid token IDs provided")
    try:
        with get_conn() as conn:
            updated = conn.execute(
                """
                UPDATE registered_tokens
                SET is_revoked = %s
                WHERE id = ANY(%s)
                RETURNING id, role, full_name, token_hash, is_revoked
                """,
                (bool(req.revoked), ids),
            ).fetchall()
            record_audit(
                conn,
                "DIRECTOR",
                "BULK_REVOKE_TOKENS" if req.revoked else "BULK_RESTORE_TOKENS",
                f"{len(updated)}_TOKENS",
                {"token_ids": ids, "reason": req.reason},
            )
            conn.commit()
        return {
            "message": f"Updated {len(updated)} token(s).",
            "updated_count": len(updated),
            "people": [dict(r) for r in updated],
        }
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Bulk token update failed: {exc}")


@app.get("/api/logs/reports")
def logs_reports(
    search: Optional[str] = Query(default=None),
    status: Optional[str] = Query(default=None),
    urgency: Optional[str] = Query(default=None),
    days: Optional[int] = Query(default=None, ge=1, le=3650),
    date_from: Optional[str] = Query(default=None),
    date_to: Optional[str] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    x_director_password: Optional[str] = Header(default=None),
    x_counselor_password: Optional[str] = Header(default=None),
):
    """Return reports with linked token/person summary for reviewer inspection."""
    staff_role = resolve_staff_role(x_director_password, x_counselor_password)
    start_iso, end_iso = _parse_date_range(days, date_from, date_to)
    try:
        with get_conn() as conn:
            where_sql = ["1=1"]
            params = []
            if status and status.strip():
                where_sql.append("r.status = %s")
                params.append(status.strip().upper())
            if urgency and urgency.strip():
                where_sql.append("r.urgency = %s")
                params.append(urgency.strip().upper())
            if start_iso:
                where_sql.append("r.created_at >= %s")
                params.append(start_iso)
            if end_iso:
                where_sql.append("r.created_at <= %s")
                params.append(end_iso)
            if search and search.strip():
                term = f"%{escape_like_pattern(search.strip())}%"
                where_sql.append(
                    "("
                    "r.case_code ILIKE %s ESCAPE '\\' OR "
                    "r.category ILIKE %s ESCAPE '\\' OR "
                    "r.details ILIKE %s ESCAPE '\\' OR "
                    "COALESCE(t.full_name, '') ILIKE %s ESCAPE '\\'"
                    ")"
                )
                params.extend([term, term, term, term])

            where_clause = " AND ".join(where_sql)
            total_count = conn.execute(
                f"""
                SELECT COUNT(*) AS cnt
                FROM reports r
                LEFT JOIN registered_tokens t ON t.token_hash = r.token_hash
                WHERE {where_clause}
                """,
                params,
            ).fetchone()["cnt"]

            sql = f"""
                SELECT
                    r.id,
                    r.case_code,
                    r.source_type,
                    r.category,
                    r.urgency,
                    r.details,
                    r.linked_grade_section,
                    r.child_name,
                    r.show_child_name,
                    r.needs_counseling,
                    r.counselor_contact_method,
                    r.counselor_contact_detail,
                    r.assigned_to,
                    r.token_hash,
                    r.status,
                    r.counselor_note,
                    r.created_at,
                    r.updated_at,
                    t.full_name AS registered_name,
                    t.role AS registered_role,
                    t.is_revoked AS token_revoked,
                    t.encrypted_token AS registered_token
                FROM reports r
                LEFT JOIN registered_tokens t ON t.token_hash = r.token_hash
                WHERE {where_clause}
                ORDER BY r.id DESC
                LIMIT %s OFFSET %s
            """
            rows = conn.execute(sql, [*params, limit, offset]).fetchall()

            reports = []
            for row in rows:
                item = dict(row)
                if staff_role != "DIRECTOR":
                    item["registered_name"] = item["child_name"] if item.get("show_child_name") else None
                    item["registered_token"] = None
                reports.append(item)

        return {
            "role": staff_role,
            "reports": reports,
            "count": len(reports),
            "total_count": total_count,
            "limit": limit,
            "offset": offset,
        }
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed loading reports: {exc}")


@app.get("/api/logs/daily-submissions")
def logs_daily_submissions(
    days: int = Query(default=30, ge=1, le=365),
    date_from: Optional[str] = Query(default=None),
    date_to: Optional[str] = Query(default=None),
    x_director_password: Optional[str] = Header(default=None),
    x_counselor_password: Optional[str] = Header(default=None),
):
    """Return daily counts for submissions, urgency, counseling, and revoked tokens."""
    role = resolve_staff_role(x_director_password, x_counselor_password)
    start_iso, end_iso = _parse_date_range(days if not date_from else None, date_from, date_to)
    try:
        with get_conn() as conn:
            rep_where = ["1=1"]
            rep_params = []
            if start_iso:
                rep_where.append("created_at >= %s")
                rep_params.append(start_iso)
            if end_iso:
                rep_where.append("created_at <= %s")
                rep_params.append(end_iso)
            rep_rows = conn.execute(
                f"SELECT source_type, urgency, needs_counseling, created_at FROM reports WHERE {' AND '.join(rep_where)}",
                rep_params,
            ).fetchall()

            tok_where = ["1=1"]
            tok_params = []
            if start_iso:
                tok_where.append("created_at >= %s")
                tok_params.append(start_iso)
            if end_iso:
                tok_where.append("created_at <= %s")
                tok_params.append(end_iso)
            tok_rows = conn.execute(
                f"SELECT is_revoked, created_at FROM registered_tokens WHERE {' AND '.join(tok_where)}",
                tok_params,
            ).fetchall()

        buckets: dict[str, dict] = {}

        def ensure_day(day_key: str):
            if day_key not in buckets:
                buckets[day_key] = {
                    "date": day_key,
                    "total": 0,
                    "STUDENT_TOKEN": 0,
                    "PARENT_TOKEN": 0,
                    "HIGH_urgency": 0,
                    "needs_counseling": 0,
                    "revoked_tokens": 0,
                }
            return buckets[day_key]

        for r in rep_rows:
            day_key = (r["created_at"] or "")[:10] or "unknown"
            b = ensure_day(day_key)
            b["total"] += 1
            if r["source_type"] == "STUDENT_TOKEN":
                b["STUDENT_TOKEN"] += 1
            elif r["source_type"] == "PARENT_TOKEN":
                b["PARENT_TOKEN"] += 1
            if (r["urgency"] or "").upper() == "HIGH":
                b["HIGH_urgency"] += 1
            if r.get("needs_counseling"):
                b["needs_counseling"] += 1

        for t in tok_rows:
            if t.get("is_revoked"):
                day_key = (t["created_at"] or "")[:10] or "unknown"
                ensure_day(day_key)["revoked_tokens"] += 1

        series = [buckets[k] for k in sorted(buckets.keys(), reverse=True)]
        return {"role": role, "days": series, "total_days": len(series)}
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed computing daily submissions: {exc}")


@app.get("/api/logs/name-analysis")
def logs_name_analysis(
    name: Optional[str] = Query(default=None),
    x_director_password: Optional[str] = Header(default=None),
    x_counselor_password: Optional[str] = Header(default=None),
):
    """Cross-correlate normalized names across roster, tokens, reports, and audit logs."""
    staff_role = resolve_staff_role(x_director_password, x_counselor_password)
    query_norm = normalize_name(name)
    try:
        with get_conn() as conn:
            roster_rows = conn.execute("SELECT id, student_code, full_name, grade_section, is_active FROM roster_students").fetchall()
            token_rows = conn.execute("SELECT id, role, full_name, grade_section, token_hash, is_revoked, created_at FROM registered_tokens").fetchall()
            report_rows = conn.execute(
                """
                SELECT r.id, r.case_code, r.source_type, r.category, r.urgency, r.status,
                       r.child_name, r.show_child_name, r.details, r.created_at, t.full_name AS token_name
                FROM reports r
                LEFT JOIN registered_tokens t ON t.token_hash = r.token_hash
                """
            ).fetchall()
            audit_rows = conn.execute(
                "SELECT id, actor_role, action, target_ref, details_json, created_at FROM audit_logs ORDER BY id DESC LIMIT 500"
            ).fetchall()

        profiles: dict[str, dict] = {}

        def ensure_profile(norm_key: str, display_name: str):
            if norm_key not in profiles:
                profiles[norm_key] = {
                    "normalized_name": norm_key,
                    "display_name": display_name,
                    "watched_match": any(w in norm_key for w in WATCHED_NAMES),
                    "roster_matches": [],
                    "tokens": [],
                    "reports": [],
                    "audit_hits": [],
                    "anomalies": [],
                }
            return profiles[norm_key]

        for r in roster_rows:
            nk = normalize_name(r["full_name"])
            if not nk:
                continue
            p = ensure_profile(nk, r["full_name"])
            p["roster_matches"].append(dict(r))

        for t in token_rows:
            nk = normalize_name(t["full_name"])
            if not nk:
                continue
            p = ensure_profile(nk, t["full_name"])
            p["tokens"].append({
                "id": t["id"],
                "role": t["role"],
                "grade_section": t["grade_section"],
                "token_hash": t["token_hash"][:12],
                "is_revoked": t["is_revoked"],
                "created_at": t["created_at"],
            })

        for rep in report_rows:
            candidates = [rep.get("child_name"), rep.get("token_name") if staff_role == "DIRECTOR" else None]
            for cand in candidates:
                nk = normalize_name(cand)
                if not nk:
                    continue
                p = ensure_profile(nk, cand)
                p["reports"].append({
                    "id": rep["id"],
                    "case_code": rep["case_code"],
                    "source_type": rep["source_type"],
                    "category": rep["category"],
                    "urgency": rep["urgency"],
                    "status": rep["status"],
                    "created_at": rep["created_at"],
                })

        for a in audit_rows:
            details_txt = a.get("details_json") or ""
            target_txt = a.get("target_ref") or ""
            for nk, p in profiles.items():
                if nk in details_txt.lower() or nk in target_txt.lower():
                    p["audit_hits"].append({
                        "id": a["id"],
                        "action": a["action"],
                        "target_ref": a["target_ref"],
                        "created_at": a["created_at"],
                    })

        results = []
        for nk, p in profiles.items():
            if query_norm and query_norm not in nk:
                continue
            if len(p["tokens"]) >= 3:
                p["anomalies"].append("MULTIPLE_TOKENS_ISSUED")
            if len(p["reports"]) >= 5:
                p["anomalies"].append("HIGH_SUBMISSION_BURST")
            if any(t.get("is_revoked") for t in p["tokens"]):
                p["anomalies"].append("HAS_REVOKED_TOKEN")
            if not p["roster_matches"] and any(t.get("role") == "STUDENT" for t in p["tokens"]):
                p["anomalies"].append("STUDENT_TOKEN_NOT_ON_ROSTER")
            if p["watched_match"]:
                p["anomalies"].append("WATCHED_NAME_HIT")
            results.append(p)

        results.sort(key=lambda x: (len(x["anomalies"]), len(x["reports"]), len(x["tokens"])), reverse=True)
        return {"role": staff_role, "query": name or "", "profiles": results[:100], "count": len(results)}
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Name analysis failed: {exc}")


class LogsSubmitAsTokenRequest(BaseModel):
    token: str = Field(..., min_length=10)
    device_binding_id: Optional[str] = None
    category: str = Field(default="HELP", min_length=2, max_length=40)
    urgency: str = Field(default="NORMAL", pattern="^(LOW|NORMAL|HIGH)$")
    details: str = Field(..., min_length=5, max_length=4000)
    linked_grade_section: Optional[str] = Field(default=None, max_length=40)
    child_name: Optional[str] = Field(default=None, max_length=120)
    show_child_name: bool = Field(default=False)
    needs_counseling: bool = Field(default=True)
    counselor_contact_method: Optional[str] = Field(default=None, max_length=80)
    counselor_contact_detail: Optional[str] = Field(default=None, max_length=200)


@app.post("/api/logs/submit-as-token")
def logs_submit_as_token(req: LogsSubmitAsTokenRequest):
    """Reviewer helper endpoint that submits a report using the exact same token/device lock workflow."""
    report_req = TokenReportRequest(
        token=req.token,
        device_binding_id=req.device_binding_id,
        category=req.category,
        urgency=req.urgency,
        details=req.details,
        linked_grade_section=req.linked_grade_section,
        child_name=req.child_name,
        show_child_name=req.show_child_name,
        needs_counseling=req.needs_counseling,
        counselor_contact_method=req.counselor_contact_method,
        counselor_contact_detail=req.counselor_contact_detail,
    )
    return submit_token_report(report_req)
