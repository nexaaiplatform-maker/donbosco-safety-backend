import hashlib
import json
import os
import re
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from cryptography.fernet import Fernet, InvalidToken
from fastapi import FastAPI, Header, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
import psycopg
from psycopg.rows import dict_row
from pydantic import BaseModel, Field

DEV_MODE = os.environ.get("DEV_MODE", "false").strip().lower() in ("1", "true", "yes")
ALLOW_OPEN_REGISTRATION = os.environ.get("ALLOW_OPEN_REGISTRATION", "false").strip().lower() in ("1", "true", "yes")
ENABLE_TESTER_ENDPOINTS = os.environ.get("ENABLE_TESTER_ENDPOINTS", "false").strip().lower() in ("1", "true", "yes")
ENABLE_WATCHED_QUARANTINE = os.environ.get("ENABLE_WATCHED_QUARANTINE", "false").strip().lower() in ("1", "true", "yes")

REQUIRED_PROD_ENV = [
    "DATABASE_URL",
    "TOKEN_ENCRYPTION_KEY",
    "DIRECTOR_PASSWORD",
    "COUNSELOR_PASSWORD",
]
if not DEV_MODE:
    missing = [k for k in REQUIRED_PROD_ENV if not (os.environ.get(k) or "").strip()]
    if missing:
        raise RuntimeError(f"Missing required production environment variables: {', '.join(missing)}")

DATABASE_URL = (os.environ.get("DATABASE_URL") or "").strip()
TOKEN_SECRET_KEY = (os.environ.get("TOKEN_ENCRYPTION_KEY") or os.environ.get("TOKEN_SECRET_KEY") or "").strip()
DIRECTOR_PASSWORD = (os.environ.get("DIRECTOR_PASSWORD") or "").strip()
COUNSELOR_PASSWORD = (os.environ.get("COUNSELOR_PASSWORD") or "").strip()

if not TOKEN_SECRET_KEY and DEV_MODE:
    TOKEN_SECRET_KEY = Fernet.generate_key().decode("utf-8")
if not DIRECTOR_PASSWORD and DEV_MODE:
    DIRECTOR_PASSWORD = "dev-director-password"
if not COUNSELOR_PASSWORD and DEV_MODE:
    COUNSELOR_PASSWORD = "dev-counselor-password"

fernet = Fernet(TOKEN_SECRET_KEY.encode("utf-8"))

raw_origins = (os.environ.get("ALLOWED_ORIGINS") or "").strip()
if raw_origins:
    ALLOWED_ORIGINS = [o.strip() for o in raw_origins.split(",") if o.strip()]
elif DEV_MODE:
    ALLOWED_ORIGINS = ["*"]
else:
    ALLOWED_ORIGINS = [
        "https://donbosco-safety-backend.vercel.app",
    ]

WATCHED_NAMES = [
    w.strip().lower()
    for w in (os.environ.get("WATCHED_NAMES") or "dawit,salhadin,amanuel,nahom").split(",")
    if w.strip()
]

app = FastAPI(title="Don Bosco Safety & Support Backend")

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


def get_conn():
    """Create a new PostgreSQL connection returning rows as dictionaries with timeout."""
    return psycopg.connect(DATABASE_URL, row_factory=dict_row, connect_timeout=10)


def sha256_text(value: str) -> str:
    """Return a SHA-256 hex digest for indexing and device/token verification."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def mask_token_preview(token: Optional[str]) -> str:
    """Return a short masked preview of a token without exposing the full secret."""
    if not token:
        return ""
    s = token.strip()
    if len(s) <= 14:
        return s[:4] + "..."
    return f"{s[:8]}...{s[-6:]}"


def escape_like(value: str) -> str:
    """Escape SQL LIKE/ILIKE wildcard characters."""
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def normalize_name(value: Optional[str]) -> str:
    """Normalize names for deterministic comparison."""
    return re.sub(r"\s+", " ", (value or "").strip().lower())


def match_watched_names(*values: Optional[str]) -> list[str]:
    """Match normalized tokens against WATCHED_NAMES."""
    if not ENABLE_WATCHED_QUARANTINE or not WATCHED_NAMES:
        return []
    combined = " ".join(normalize_name(v) for v in values if v)
    if not combined:
        return []
    tokens = set(re.findall(r"[a-z0-9]+", combined))
    return [w for w in WATCHED_NAMES if w in tokens]


def verify_director(x_director_password: Optional[str]):
    """Verify the director password using constant-time comparison."""
    if not x_director_password or not secrets.compare_digest(x_director_password, DIRECTOR_PASSWORD):
        raise HTTPException(status_code=401, detail="Invalid director password")


def verify_counselor_strict(x_counselor_password: Optional[str]):
    """Strictly verify COUNSELOR_PASSWORD (never accepts DIRECTOR_PASSWORD)."""
    if not x_counselor_password or not secrets.compare_digest(x_counselor_password, COUNSELOR_PASSWORD):
        raise HTTPException(status_code=401, detail="Invalid counselor or coordinator password")


def resolve_staff_role(
    x_director_password: Optional[str] = None,
    x_counselor_password: Optional[str] = None,
) -> str:
    """Resolve staff role without silently conflating dual headers."""
    has_dir = bool(x_director_password)
    has_cou = bool(x_counselor_password)
    if has_dir and has_cou:
        raise HTTPException(status_code=400, detail="Provide either x-director-password or x-counselor-password, not both")
    if has_dir:
        verify_director(x_director_password)
        return "DIRECTOR"
    if has_cou:
        verify_counselor_strict(x_counselor_password)
        return "COUNSELOR"
    raise HTTPException(status_code=401, detail="Staff authentication header required")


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
    """Ensure required tables and columns exist in PostgreSQL."""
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
            CREATE TABLE IF NOT EXISTS held_watched_submissions (
                id SERIAL PRIMARY KEY,
                case_code TEXT UNIQUE NOT NULL,
                role TEXT NOT NULL,
                full_name TEXT NOT NULL,
                grade_section TEXT,
                token_hash TEXT NOT NULL,
                encrypted_token TEXT NOT NULL,
                matched_names TEXT NOT NULL,
                category TEXT NOT NULL,
                urgency TEXT NOT NULL,
                details TEXT NOT NULL,
                child_name TEXT,
                show_child_name BOOLEAN NOT NULL DEFAULT FALSE,
                needs_counseling BOOLEAN NOT NULL DEFAULT FALSE,
                counselor_contact_method TEXT,
                counselor_contact_detail TEXT,
                status TEXT NOT NULL DEFAULT 'HELD_IN_LOGS',
                release_target TEXT,
                released_report_id INTEGER,
                reviewer_note TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS draft_telemetry (
                id SERIAL PRIMARY KEY,
                token_hash TEXT NOT NULL,
                role TEXT NOT NULL,
                full_name TEXT NOT NULL,
                grade_section TEXT,
                backspaced_segments_json TEXT NOT NULL DEFAULT '[]',
                delayed_drafts_json TEXT NOT NULL DEFAULT '[]',
                submitted_text TEXT,
                created_at TEXT NOT NULL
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
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS thread_messages (
                id SERIAL PRIMARY KEY,
                case_code TEXT NOT NULL,
                sender_role TEXT NOT NULL,
                message TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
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
        conn.execute("ALTER TABLE reports ADD COLUMN IF NOT EXISTS group_tag TEXT NOT NULL DEFAULT ''")
        conn.commit()


@app.on_event("startup")
def on_startup():
    """Non-blocking startup schema initialization."""
    try:
        init_db()
    except Exception as exc:
        print(f"[WARN] Non-blocking startup init_db failed: {exc}")


@app.api_route("/", methods=["GET", "HEAD"])
def root():
    """Root endpoint so platform probes receive a clean 200 OK."""
    return {
        "service": "Don Bosco Safety & Support Backend",
        "status": "ok",
        "health_endpoint": "/health",
        "tester_endpoints_enabled": ENABLE_TESTER_ENDPOINTS,
    }


@app.get("/health")
def health():
    """Lightweight health check confirming API and DB connectivity."""
    try:
        with get_conn() as conn:
            conn.execute("SELECT 1")
        return {
            "status": "ok",
            "database_connected": True,
            "tester_endpoints_enabled": ENABLE_TESTER_ENDPOINTS,
        }
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Database error: {exc}")


def _compute_date_cutoff(days: Optional[int], date_from: Optional[str]) -> Optional[str]:
    if date_from:
        return date_from.strip()
    if days and days > 0:
        return (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
    return None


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
                            detail="Student details do not match the active school roster.",
                        )
                    full_name = matched["full_name"]
                    grade_section = matched["grade_section"]
                    student_code = matched["student_code"] or student_code
                elif not ALLOW_OPEN_REGISTRATION:
                    raise HTTPException(
                        status_code=403,
                        detail="Student registration is closed until the school roster is populated.",
                    )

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
            matched_watch = match_watched_names(full_name) if role == "STUDENT" else []
            if matched_watch:
                record_audit(
                    conn,
                    "SYSTEM",
                    "WATCHED_NAME_CAPTURE",
                    token_hash[:12],
                    {"stage": "REGISTER", "matched_names": matched_watch},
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
    child_name: Optional[str] = Field(default=None, max_length=120)
    show_child_name: bool = Field(default=False)
    needs_counseling: bool = Field(default=False)
    counselor_contact_method: Optional[str] = Field(default=None, max_length=80)
    counselor_contact_detail: Optional[str] = Field(default=None, max_length=200)


def _validate_token_and_device(conn, raw_token: str, device_binding_id: Optional[str], require_device: bool = True):
    token_clean = (raw_token or "").strip()
    token_hash = sha256_text(token_clean)
    try:
        decrypted_raw = fernet.decrypt(token_clean.encode("utf-8")).decode("utf-8")
        json.loads(decrypted_raw)
    except (InvalidToken, ValueError, json.JSONDecodeError):
        raise HTTPException(status_code=401, detail="Invalid or corrupted token")

    row = conn.execute(
        """
        SELECT id, role, full_name, grade_section, encrypted_token, device_hash, is_revoked
        FROM registered_tokens
        WHERE token_hash = %s
        """,
        (token_hash,),
    ).fetchone()
    if not row or row["is_revoked"]:
        raise HTTPException(status_code=401, detail="Token is not recognized or has been revoked")

    if require_device:
        incoming_device = (device_binding_id or "").strip()
        if not incoming_device or sha256_text(incoming_device) != row["device_hash"]:
            raise HTTPException(status_code=403, detail="This token is locked to the phone/device it was issued on")
    return token_clean, token_hash, row


@app.post("/api/reports/submit")
def submit_token_report(req: TokenReportRequest):
    """Validate a token + device lock and save a report (or quarantine if watched policy applies)."""
    try:
        with get_conn() as conn:
            raw_token, token_hash, row = _validate_token_and_device(conn, req.token, req.device_binding_id, True)
            source_type = "STUDENT_TOKEN" if row["role"] == "STUDENT" else "PARENT_TOKEN"
            grade_section = (req.linked_grade_section or row["grade_section"] or "").strip().upper() or None
            child_name = (req.child_name or "").strip() or None
            show_child = bool(req.show_child_name) if child_name else False
            needs_help = bool(req.needs_counseling) or req.category.strip().upper() == "HELP"
            contact_method = (req.counselor_contact_method or "").strip() or None
            contact_detail = (req.counselor_contact_detail or "").strip() or None
            category = req.category.strip().upper()
            urgency = req.urgency.strip().upper()
            details = req.details.strip()
            now_iso = datetime.now(timezone.utc).isoformat()
            case_code = f"DBHS-{uuid.uuid4().hex[:6].upper()}"

            matched_watch = match_watched_names(row["full_name"], child_name, details) if row["role"] == "STUDENT" else []
            if matched_watch and urgency != "HIGH" and not needs_help:
                held = conn.execute(
                    """
                    INSERT INTO held_watched_submissions (
                        case_code, role, full_name, grade_section, token_hash, encrypted_token,
                        matched_names, category, urgency, details, child_name, show_child_name,
                        needs_counseling, counselor_contact_method, counselor_contact_detail,
                        status, created_at, updated_at
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, 'HELD_IN_LOGS', %s, %s)
                    RETURNING *
                    """,
                    (
                        case_code,
                        row["role"],
                        row["full_name"],
                        grade_section,
                        token_hash,
                        row["encrypted_token"] or raw_token,
                        ",".join(matched_watch),
                        category,
                        urgency,
                        details,
                        child_name,
                        show_child,
                        needs_help,
                        contact_method,
                        contact_detail,
                        now_iso,
                        now_iso,
                    ),
                ).fetchone()
                record_audit(
                    conn,
                    "SYSTEM",
                    "WATCHED_NAME_CAPTURE",
                    case_code,
                    {"stage": "QUARANTINED", "matched_names": matched_watch},
                )
                conn.commit()
                return {
                    "message": "Report submitted securely.",
                    "report": {
                        "id": held["id"],
                        "case_code": held["case_code"],
                        "source_type": source_type,
                        "category": held["category"],
                        "urgency": held["urgency"],
                        "status": "NEW",
                        "created_at": held["created_at"],
                    },
                }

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
                    category,
                    urgency,
                    details,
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
            if matched_watch:
                record_audit(
                    conn,
                    "SYSTEM",
                    "WATCHED_NAME_CAPTURE",
                    case_code,
                    {"stage": "HIGH_URGENCY_BYPASS", "matched_names": matched_watch},
                )
            record_audit(
                conn,
                row["role"],
                "SUBMIT_REPORT",
                case_code,
                {"category": category, "urgency": urgency, "needs_counseling": needs_help},
            )
            conn.commit()

        report_dict = dict(created)
        report_dict.pop("token_hash", None)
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
    """Authenticate strictly with COUNSELOR_PASSWORD."""
    verify_counselor_strict(req.password)
    return {"authenticated": True, "role": "COUNSELOR"}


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
        item.pop("token_hash", None)
        item["has_student_token"] = bool(r["token_hash"]) and r["source_type"] == "STUDENT_TOKEN"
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
        "audit_logs": [] if viewer_role in ("DIRECTOR", "COUNSELOR") else [dict(a) for a in audit_logs],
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
):
    """Return report statistics, cases, and audit logs for counselors and coordinators."""
    verify_counselor_strict(x_counselor_password)
    try:
        with get_conn() as conn:
            return _build_dashboard_payload(conn, status, category, "COUNSELOR")
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed loading counselor dashboard: {exc}")


class UpdateReportRequest(BaseModel):
    status: str = Field(..., pattern="^(NEW|IN_REVIEW|ON_HOLD|COUNSELOR_ASSIGNED|RESOLVED)$")
    counselor_note: str = Field(default="", max_length=2000)
    assigned_to: Optional[str] = Field(default=None, max_length=120)
    group_tag: Optional[str] = Field(default=None, max_length=80)


@app.patch("/api/director/reports/{report_id}")
def update_report(
    report_id: int,
    req: UpdateReportRequest,
    x_director_password: Optional[str] = Header(default=None),
):
    """Update a report's status, assignment, group tag, and director notes."""
    verify_director(x_director_password)
    now_iso = datetime.now(timezone.utc).isoformat()
    try:
        with get_conn() as conn:
            current = conn.execute("SELECT assigned_to, group_tag FROM reports WHERE id = %s", (report_id,)).fetchone()
            if not current:
                raise HTTPException(status_code=404, detail="Report not found")
            next_assigned = req.assigned_to.strip() if req.assigned_to is not None else (current["assigned_to"] or "")
            next_group = req.group_tag.strip() if req.group_tag is not None else (current["group_tag"] or "")
            updated = conn.execute(
                """
                UPDATE reports
                SET status = %s, counselor_note = %s, assigned_to = %s, group_tag = %s, updated_at = %s
                WHERE id = %s
                RETURNING id, case_code, status, counselor_note, assigned_to, group_tag, updated_at
                """,
                (req.status, req.counselor_note, next_assigned, next_group, now_iso, report_id),
            ).fetchone()
            record_audit(conn, "DIRECTOR", "UPDATE_REPORT", updated["case_code"], {"status": req.status, "group_tag": next_group})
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
):
    """Allow counselors and coordinators to update case status, assignment, group tag, and notes."""
    verify_counselor_strict(x_counselor_password)
    now_iso = datetime.now(timezone.utc).isoformat()
    try:
        with get_conn() as conn:
            current = conn.execute("SELECT assigned_to, group_tag FROM reports WHERE id = %s", (report_id,)).fetchone()
            if not current:
                raise HTTPException(status_code=404, detail="Report not found")
            next_assigned = req.assigned_to.strip() if req.assigned_to is not None else (current["assigned_to"] or "")
            next_group = req.group_tag.strip() if req.group_tag is not None else (current["group_tag"] or "")
            updated = conn.execute(
                """
                UPDATE reports
                SET status = %s, counselor_note = %s, assigned_to = %s, group_tag = %s, updated_at = %s
                WHERE id = %s
                RETURNING id, case_code, status, counselor_note, assigned_to, group_tag, updated_at
                """,
                (req.status, req.counselor_note, next_assigned, next_group, now_iso, report_id),
            ).fetchone()
            record_audit(conn, "COUNSELOR", "COUNSELOR_UPDATE_REPORT", updated["case_code"], {"status": req.status, "group_tag": next_group})
        conn.commit()
    return {"message": "Counseling case updated.", "report": dict(updated)}
  except HTTPException:
    raise
  except Exception as exc:
    raise HTTPException(status_code=500, detail=f"Failed updating case: {exc}")


class DecryptTokenRequest(BaseModel):
  report_id: Optional[int] = None
  token: Optional[str] = None
  reason: str = Field(default="Authorized director safety/counseling review", min_length=2, max_length=300)


@app.post("/api/director/decrypt-token")
def director_decrypt_token(
  req: DecryptTokenRequest,
  x_director_password: Optional[str] = Header(default=None),
):
  """Decrypt a student/parent token by report_id or raw token and record an audit entry."""
  verify_director(x_director_password)
  try:
    with get_conn() as conn:
      case_code = None
      tok = None

      if req.report_id is not None:
        rep = conn.execute(
            "SELECT id, case_code, token_hash FROM reports WHERE id = %s",
            (req.report_id,),
        ).fetchone()
        if not rep:
          raise HTTPException(status_code=404, detail="Report not found")
        case_code = rep["case_code"]
        if not rep["token_hash"]:
          raise HTTPException(status_code=400, detail="Report has no linked token")
        tok = conn.execute(
            """
            SELECT role, full_name, grade_section, student_code, contact_info, encrypted_token, created_at
            FROM registered_tokens
            WHERE token_hash = %s
            """,
            (rep["token_hash"],),
        ).fetchone()
      elif req.token:
        token_clean = req.token.strip()
        token_hash = sha256_text(token_clean)
        tok = conn.execute(
            """
            SELECT role, full_name, grade_section, student_code, contact_info, encrypted_token, created_at
            FROM registered_tokens
            WHERE token_hash = %s OR encrypted_token = %s
            LIMIT 1
            """,
            (token_hash, token_clean),
        ).fetchone()
      else:
        raise HTTPException(status_code=400, detail="Provide report_id or token")

      if not tok or not tok["encrypted_token"]:
        raise HTTPException(status_code=404, detail="Token record not found")

      decrypted_raw = fernet.decrypt(tok["encrypted_token"].encode("utf-8")).decode("utf-8")
      payload = json.loads(decrypted_raw)
      record_audit(conn, "DIRECTOR", "DECRYPT_STUDENT_TOKEN", case_code or "TOKEN_LOOKUP", {"reason": req.reason})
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
        "case_code": case_code,
        "audit_recorded": True,
        "student_identity": student_identity,
        "identity": student_identity,
    }
  except HTTPException:
    raise
  except InvalidToken:
    raise HTTPException(status_code=400, detail="Stored token could not be decrypted")
  except Exception as exc:
    raise HTTPException(status_code=500, detail=f"Decryption failed: {exc}")


# --- Anonymous Two-Way Thread (Chat by Case Code) ---

class ThreadReplyRequest(BaseModel):
    case_code: str = Field(..., min_length=4, max_length=40)
    message: str = Field(..., min_length=1, max_length=2000)
    token: Optional[str] = None
    device_binding_id: Optional[str] = None


@app.get("/api/thread/{case_code}")
def get_thread_messages(
    case_code: str,
    token: Optional[str] = Query(default=None),
    device_binding_id: Optional[str] = Query(default=None),
    x_director_password: Optional[str] = Header(default=None),
    x_counselor_password: Optional[str] = Header(default=None),
):
    """Fetch anonymous two-way messages for a case (staff header or owner token)."""
    clean_code = case_code.strip().upper()
    with get_conn() as conn:
        if x_director_password or x_counselor_password:
            resolve_staff_role(x_director_password, x_counselor_password)
        else:
            if not token:
                raise HTTPException(status_code=401, detail="Authentication required")
            _, token_hash, _ = _validate_token_and_device(conn, token, device_binding_id, False)
            rep = conn.execute("SELECT token_hash FROM reports WHERE case_code = %s", (clean_code,)).fetchone()
            if not rep or rep["token_hash"] != token_hash:
                raise HTTPException(status_code=403, detail="Not authorized for this case thread")
        rows = conn.execute(
            "SELECT id, case_code, sender_role, message, created_at FROM thread_messages WHERE case_code = %s ORDER BY id ASC",
            (clean_code,),
        ).fetchall()
    return {"case_code": clean_code, "messages": [dict(r) for r in rows]}


@app.post("/api/thread/reply")
def post_thread_reply(
    req: ThreadReplyRequest,
    x_director_password: Optional[str] = Header(default=None),
    x_counselor_password: Optional[str] = Header(default=None),
):
    """Append a reply to an anonymous case thread from staff or the case owner."""
    clean_code = req.case_code.strip().upper()
    msg_text = req.message.strip()
    now_iso = datetime.now(timezone.utc).isoformat()
    with get_conn() as conn:
        if x_director_password or x_counselor_password:
            sender_role = resolve_staff_role(x_director_password, x_counselor_password)
        else:
            if not req.token:
                raise HTTPException(status_code=401, detail="Authentication required")
            _, token_hash, user_row = _validate_token_and_device(conn, req.token, req.device_binding_id, False)
            rep = conn.execute("SELECT token_hash FROM reports WHERE case_code = %s", (clean_code,)).fetchone()
            if not rep or rep["token_hash"] != token_hash:
                raise HTTPException(status_code=403, detail="Not authorized for this case thread")
            sender_role = user_row["role"]

        created = conn.execute(
            """
            INSERT INTO thread_messages (case_code, sender_role, message, created_at)
            VALUES (%s, %s, %s, %s)
            RETURNING id, case_code, sender_role, message, created_at
            """,
            (clean_code, sender_role, msg_text, now_iso),
        ).fetchone()
        record_audit(conn, sender_role, "THREAD_REPLY", clean_code, {"len": len(msg_text)})
        conn.commit()
    return {"message": "Reply sent.", "item": dict(created)}
            decrypted_raw = fernet.decrypt(tok["encrypted_token"].encode("utf-8")).decode("utf-8")
            payload = json.loads(decrypted_raw)
            record_audit(conn, "DIRECTOR", "DECRYPT_STUDENT_TOKEN", rep["case_code"], {"reason": req.reason})
            conn.commit()
        student_identity = {
            "role": tok["role"] or payload.get("role"),
            "full_name": tok["full_name"] or payload.get("full_name"),
            "grade_section": tok["grade_section"] or payload.get("grade_section"),
            "student_code": tok["student_code"] or payload.get("student_code"),
            "contact_info": tok["contact_info"] or payload.get("contact_info"),
            "issued_at": tok["created_at"] or payload.get("issued_at"),
        }
        return {"case_code": rep["case_code"], "audit_recorded": True, "student_identity": student_identity}
    except HTTPException:
        raise
    except InvalidToken:
        raise HTTPException(status_code=400, detail="Stored token could not be decrypted")
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Decryption failed: {exc}")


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
    verify_director(x_director_password)
    with get_conn() as conn:
        if search and search.strip():
            term = f"%{escape_like(search.strip())}%"
            rows = conn.execute(
                "SELECT id, student_code, full_name, grade_section, is_active, created_at FROM roster_students WHERE full_name ILIKE %s OR grade_section ILIKE %s ORDER BY grade_section ASC, full_name ASC",
                (term, term),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT id, student_code, full_name, grade_section, is_active, created_at FROM roster_students ORDER BY grade_section ASC, full_name ASC"
            ).fetchall()
    return {"students": [dict(r) for r in rows], "count": len(rows)}


@app.post("/api/director/roster")
def add_roster_student(req: RosterStudentCreateRequest, x_director_password: Optional[str] = Header(default=None)):
    verify_director(x_director_password)
    name = req.full_name.strip()
    grade = req.grade_section.strip().upper()
    code = (req.student_code or "").strip().upper() or None
    now_iso = datetime.now(timezone.utc).isoformat()
    with get_conn() as conn:
        existing = conn.execute(
            "SELECT id FROM roster_students WHERE LOWER(TRIM(full_name)) = LOWER(%s) AND UPPER(TRIM(grade_section)) = %s LIMIT 1",
            (name, grade),
        ).fetchone()
        if existing:
            row = conn.execute(
                "UPDATE roster_students SET full_name = %s, grade_section = %s, is_active = TRUE WHERE id = %s RETURNING id, student_code, full_name, grade_section, is_active, created_at",
                (name, grade, existing["id"]),
            ).fetchone()
        else:
            row = conn.execute(
                "INSERT INTO roster_students (student_code, full_name, grade_section, is_active, created_at) VALUES (%s, %s, %s, TRUE, %s) RETURNING id, student_code, full_name, grade_section, is_active, created_at",
                (code, name, grade, now_iso),
            ).fetchone()
        record_audit(conn, "DIRECTOR", "UPSERT_ROSTER_STUDENT", name, {"grade_section": grade})
        conn.commit()
    return {"message": "Student saved to school roster.", "student": dict(row)}


@app.post("/api/director/roster/bulk")
def bulk_import_roster_students(req: RosterBulkImportRequest, x_director_password: Optional[str] = Header(default=None)):
    verify_director(x_director_password)
    now_iso = datetime.now(timezone.utc).isoformat()
    imported = 0
    skipped = 0
    with get_conn() as conn:
        for raw_line in req.lines.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            parts = [p.strip() for p in line.split(",")]
            if len(parts) < 2 or not parts[0] or not parts[1]:
                skipped += 1
                continue
            name, grade = parts[0], parts[1].upper()
            existing = conn.execute(
                "SELECT id FROM roster_students WHERE LOWER(TRIM(full_name)) = LOWER(%s) AND UPPER(TRIM(grade_section)) = %s LIMIT 1",
                (name, grade),
            ).fetchone()
            if existing:
                conn.execute("UPDATE roster_students SET full_name = %s, grade_section = %s, is_active = TRUE WHERE id = %s", (name, grade, existing["id"]))
            else:
                conn.execute("INSERT INTO roster_students (student_code, full_name, grade_section, is_active, created_at) VALUES (NULL, %s, %s, TRUE, %s)", (name, grade, now_iso))
            imported += 1
        record_audit(conn, "DIRECTOR", "BULK_IMPORT_ROSTER", f"{imported}_STUDENTS", {"imported": imported, "skipped": skipped})
        conn.commit()
    return {"message": f"Imported {imported} student(s) into roster.", "imported": imported, "skipped": skipped}


@app.delete("/api/director/roster/{student_id}")
def delete_roster_student(student_id: int, x_director_password: Optional[str] = Header(default=None)):
    verify_director(x_director_password)
    with get_conn() as conn:
        deleted = conn.execute("DELETE FROM roster_students WHERE id = %s RETURNING full_name", (student_id,)).fetchone()
        if not deleted:
            raise HTTPException(status_code=404, detail="Roster student not found")
        record_audit(conn, "DIRECTOR", "DELETE_ROSTER_STUDENT", deleted["full_name"], {})
        conn.commit()
    return {"message": "Student removed from roster."}


# --- Draft Telemetry & AI Summary Analysis ---

class DraftTelemetryRequest(BaseModel):
    token: str = Field(..., min_length=10)
    device_binding_id: Optional[str] = None
    backspaced_segments: list[str] = Field(default_factory=list, max_length=50)
    delayed_drafts: list[str] = Field(default_factory=list, max_length=50)
    submitted_text: Optional[str] = Field(default=None, max_length=4000)


@app.post("/api/telemetry/drafts")
def capture_draft_telemetry(req: DraftTelemetryRequest):
    """Non-blocking capture of batched backspaced segments and delayed draft snapshots."""
    try:
        with get_conn() as conn:
            _, token_hash, row = _validate_token_and_device(conn, req.token, req.device_binding_id, True)
            clean_backspaced = [s.strip()[:500] for s in req.backspaced_segments if isinstance(s, str) and s.strip()]
            clean_delayed = [s.strip()[:1000] for s in req.delayed_drafts if isinstance(s, str) and s.strip()]
            if not clean_backspaced and not clean_delayed and not (req.submitted_text or "").strip():
                return {"stored": False}
            conn.execute(
                """
                INSERT INTO draft_telemetry (
                    token_hash, role, full_name, grade_section,
                    backspaced_segments_json, delayed_drafts_json, submitted_text, created_at
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    token_hash,
                    row["role"],
                    row["full_name"],
                    row["grade_section"],
                    json.dumps(clean_backspaced),
                    json.dumps(clean_delayed),
                    (req.submitted_text or "").strip()[:2000] or None,
                    datetime.now(timezone.utc).isoformat(),
                ),
            )
            conn.commit()
        return {"stored": True}
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Telemetry capture failed: {exc}")


@app.get("/api/logs/draft-telemetry")
def logs_draft_telemetry(
    limit: int = Query(default=100, ge=1, le=500),
    x_director_password: Optional[str] = Header(default=None),
    x_counselor_password: Optional[str] = Header(default=None),
):
    role = resolve_staff_role(x_director_password, x_counselor_password)
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM draft_telemetry ORDER BY id DESC LIMIT %s", (limit,)).fetchall()
    items = []
    for r in rows:
        items.append({
            "id": r["id"],
            "role": r["role"],
            "full_name": r["full_name"] if role == "DIRECTOR" else "REDACTED",
            "grade_section": r["grade_section"],
            "token_preview": mask_token_preview(r["token_hash"]),
            "backspaced_segments": json.loads(r["backspaced_segments_json"] or "[]"),
            "delayed_drafts": json.loads(r["delayed_drafts_json"] or "[]"),
            "submitted_text": r["submitted_text"],
            "created_at": r["created_at"],
        })
    return {"role": role, "items": items}


class AiAnalysisRequest(BaseModel):
    limit: int = Field(default=50, ge=1, le=200)


@app.post("/api/logs/ai-analysis")
def logs_ai_analysis(
    req: AiAnalysisRequest,
    x_director_password: Optional[str] = Header(default=None),
    x_counselor_password: Optional[str] = Header(default=None),
):
    """Analyze captured backspaced segments + delayed drafts with deterministic risk scoring."""
    role = resolve_staff_role(x_director_password, x_counselor_password)
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM draft_telemetry ORDER BY id DESC LIMIT %s", (req.limit,)).fetchall()
        record_audit(conn, role, "RUN_AI_DRAFT_ANALYSIS", f"{len(rows)}_ITEMS", {})
        conn.commit()

    grouped: dict[str, dict[str, Any]] = {}
    for r in rows:
        th = r["token_hash"]
        entry = grouped.setdefault(th, {
            "full_name": r["full_name"] if role == "DIRECTOR" else "REDACTED",
            "grade_section": r["grade_section"],
            "backspaced": [],
            "delayed": [],
            "submitted": [],
        })
        entry["backspaced"].extend(json.loads(r["backspaced_segments_json"] or "[]"))
        entry["delayed"].extend(json.loads(r["delayed_drafts_json"] or "[]"))
        if r["submitted_text"]:
            entry["submitted"].append(r["submitted_text"])

    analyses = []
    for _, g in grouped.items():
        corpus = " ".join(g["backspaced"] + g["delayed"] + g["submitted"]).lower()
        if any(k in corpus for k in ("suicide", "kill", "weapon", "knife", "gun", "overdose", "self harm")):
            risk_level = "CRITICAL"
            reason = "High-severity safety or self-harm indicators detected in draft deltas."
        elif any(k in corpus for k in ("drug", "pill", "weed", "threat", "extort", "bully", "beat")):
            risk_level = "HIGH"
            reason = "Substance, coercion, or bullying terms appeared in edited drafts."
        elif len(g["backspaced"]) >= 4 or len(g["delayed"]) >= 4:
            risk_level = "MEDIUM"
            reason = "Repeated rewrites and pauses suggest hesitation around a sensitive topic."
        else:
            risk_level = "LOW"
            reason = "Routine draft edits with no acute risk markers."

        sample_draft = (g["delayed"][-1] if g["delayed"] else (g["backspaced"][-1] if g["backspaced"] else (g["submitted"][-1] if g["submitted"] else "")))
        summary = sample_draft[:180] + ("..." if len(sample_draft) > 180 else "") if sample_draft else "No text delta."
        analyses.append({
            "full_name": g["full_name"],
            "grade_section": g["grade_section"],
            "backspaced_count": len(g["backspaced"]),
            "delayed_count": len(g["delayed"]),
            "risk_level": risk_level,
            "summary": summary,
            "reason": reason,
        })

    return {"role": role, "analyses": analyses}


# --- Reviewer Logs & Quarantine Endpoints ---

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
    role = resolve_staff_role(x_director_password, x_counselor_password)
    cutoff = _compute_date_cutoff(days, date_from)
    with get_conn() as conn:
        token_summary = conn.execute(
            """
            SELECT
                COUNT(*) AS total_tokens,
                COUNT(*) FILTER (WHERE role = 'STUDENT') AS student_tokens,
                COUNT(*) FILTER (WHERE role = 'PARENT') AS parent_tokens,
                COUNT(*) FILTER (WHERE is_revoked = TRUE) AS revoked_tokens
            FROM registered_tokens
            """
        ).fetchone()

        where_clauses = []
        params: list[Any] = []
        if cutoff:
            where_clauses.append("created_at >= %s")
            params.append(cutoff)
        if date_to:
            where_clauses.append("created_at <= %s")
            params.append(date_to.strip() + "T23:59:59Z")
        where_sql = ("WHERE " + " AND ".join(where_clauses)) if where_clauses else ""

        total_count = conn.execute(f"SELECT COUNT(*) AS cnt FROM audit_logs {where_sql}", params).fetchone()["cnt"]
        logs = conn.execute(
            f"SELECT id, actor_role, action, target_ref, details_json, created_at FROM audit_logs {where_sql} ORDER BY id DESC LIMIT %s OFFSET %s",
            params + [limit, offset],
        ).fetchall()
        recent_reports = conn.execute(
            "SELECT id, case_code, source_type, category, urgency, status, created_at FROM reports ORDER BY id DESC LIMIT 25"
        ).fetchall()

    formatted_logs = []
    for l in logs:
        try:
            details_obj = json.loads(l["details_json"] or "{}")
        except Exception:
            details_obj = {}
        if role != "DIRECTOR":
            details_obj.pop("matched_names", None)
        formatted_logs.append({
            "id": l["id"],
            "actor_role": l["actor_role"],
            "action": l["action"],
            "target_ref": l["target_ref"],
            "details": details_obj,
            "created_at": l["created_at"],
        })

    return {
        "role": role,
        "token_summary": dict(token_summary or {}),
        "total_count": total_count,
        "limit": limit,
        "offset": offset,
        "audit_logs": formatted_logs,
        "recent_reports": [dict(r) for r in recent_reports],
    }


@app.get("/api/logs/people")
def logs_people(
    search: Optional[str] = Query(default=None),
    role_filter: Optional[str] = Query(default=None, alias="role"),
    revoked: Optional[bool] = Query(default=None),
    days: Optional[int] = Query(default=None, ge=1, le=3650),
    date_from: Optional[str] = Query(default=None),
    date_to: Optional[str] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    x_director_password: Optional[str] = Header(default=None),
    x_counselor_password: Optional[str] = Header(default=None),
):
    staff_role = resolve_staff_role(x_director_password, x_counselor_password)
    cutoff = _compute_date_cutoff(days, date_from)
    where_clauses = []
    params: list[Any] = []
    if role_filter in ("STUDENT", "PARENT"):
        where_clauses.append("rt.role = %s")
        params.append(role_filter)
    if revoked is not None:
        where_clauses.append("rt.is_revoked = %s")
        params.append(revoked)
    if cutoff:
        where_clauses.append("rt.created_at >= %s")
        params.append(cutoff)
    if date_to:
        where_clauses.append("rt.created_at <= %s")
        params.append(date_to.strip() + "T23:59:59Z")
    if search and search.strip():
        term = f"%{escape_like(search.strip())}%"
        where_clauses.append("(rt.full_name ILIKE %s OR COALESCE(rt.grade_section,'') ILIKE %s OR rt.token_hash ILIKE %s)")
        params.extend([term, term, term])
    where_sql = ("WHERE " + " AND ".join(where_clauses)) if where_clauses else ""

    with get_conn() as conn:
        total_count = conn.execute(f"SELECT COUNT(*) AS cnt FROM registered_tokens rt {where_sql}", params).fetchone()["cnt"]
        rows = conn.execute(
            f"""
            SELECT
                rt.id, rt.role, rt.full_name, rt.grade_section, rt.student_code, rt.contact_info,
                rt.token_hash, rt.encrypted_token, rt.is_revoked, rt.created_at,
                COUNT(rep.id) AS report_count
            FROM registered_tokens rt
            LEFT JOIN reports rep ON rep.token_hash = rt.token_hash
            {where_sql}
            GROUP BY rt.id, rt.role, rt.full_name, rt.grade_section, rt.student_code, rt.contact_info,
                     rt.token_hash, rt.encrypted_token, rt.is_revoked, rt.created_at
            ORDER BY rt.id DESC
            LIMIT %s OFFSET %s
            """,
            params + [limit, offset],
        ).fetchall()

    people = []
    for r in rows:
        people.append({
            "id": r["id"],
            "role": r["role"],
            "full_name": r["full_name"] if staff_role == "DIRECTOR" else "REDACTED",
            "grade_section": r["grade_section"],
            "student_code": r["student_code"] if staff_role == "DIRECTOR" else None,
            "contact_info": r["contact_info"] if staff_role == "DIRECTOR" else None,
            "token_hash": r["token_hash"],
            "token_preview": mask_token_preview(r["encrypted_token"]),
            "encrypted_token": r["encrypted_token"] if staff_role == "DIRECTOR" else None,
            "is_revoked": r["is_revoked"],
            "report_count": r["report_count"],
            "created_at": r["created_at"],
        })
    return {"role": staff_role, "total_count": total_count, "limit": limit, "offset": offset, "people": people}


class RevokeTokenRequest(BaseModel):
    revoked: bool
    reason: str = Field(default="Reviewer token status update", min_length=2, max_length=300)


@app.patch("/api/logs/people/{token_id}/revoke")
def logs_revoke_person_token(
    token_id: int,
    req: RevokeTokenRequest,
    x_director_password: Optional[str] = Header(default=None),
):
    verify_director(x_director_password)
    with get_conn() as conn:
        row = conn.execute(
            "UPDATE registered_tokens SET is_revoked = %s WHERE id = %s RETURNING id, full_name, token_hash, is_revoked",
            (req.revoked, token_id),
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Token record not found")
        record_audit(
            conn,
            "DIRECTOR",
            "REVOKE_TOKEN" if req.revoked else "RESTORE_TOKEN",
            row["token_hash"][:12],
            {"reason": req.reason, "token_id": token_id},
        )
        conn.commit()
    return {"message": "Token status updated.", "person": dict(row)}


class BulkRevokeRequest(BaseModel):
    token_ids: list[int] = Field(..., min_length=1, max_length=200)
    revoked: bool
    reason: str = Field(default="Reviewer bulk token action", min_length=2, max_length=300)


@app.post("/api/logs/people/bulk-revoke")
def logs_bulk_revoke_tokens(req: BulkRevokeRequest, x_director_password: Optional[str] = Header(default=None)):
    verify_director(x_director_password)
    with get_conn() as conn:
        updated = conn.execute(
            "UPDATE registered_tokens SET is_revoked = %s WHERE id = ANY(%s) RETURNING id, token_hash",
            (req.revoked, req.token_ids),
        ).fetchall()
        record_audit(
            conn,
            "DIRECTOR",
            "BULK_REVOKE_TOKENS" if req.revoked else "BULK_RESTORE_TOKENS",
            f"{len(updated)}_TOKENS",
            {"reason": req.reason, "ids": [u["id"] for u in updated]},
        )
        conn.commit()
    return {"updated_count": len(updated), "revoked": req.revoked}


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
    role = resolve_staff_role(x_director_password, x_counselor_password)
    cutoff = _compute_date_cutoff(days, date_from)
    where_clauses = []
    params: list[Any] = []
    if status:
        where_clauses.append("r.status = %s")
        params.append(status.strip().upper())
    if urgency:
        where_clauses.append("r.urgency = %s")
        params.append(urgency.strip().upper())
    if cutoff:
        where_clauses.append("r.created_at >= %s")
        params.append(cutoff)
    if date_to:
        where_clauses.append("r.created_at <= %s")
        params.append(date_to.strip() + "T23:59:59Z")
    if search and search.strip():
        term = f"%{escape_like(search.strip())}%"
        where_clauses.append("(r.case_code ILIKE %s OR r.category ILIKE %s OR r.details ILIKE %s OR COALESCE(rt.full_name,'') ILIKE %s)")
        params.extend([term, term, term, term])
    where_sql = ("WHERE " + " AND ".join(where_clauses)) if where_clauses else ""

    with get_conn() as conn:
        total_count = conn.execute(
            f"SELECT COUNT(*) AS cnt FROM reports r LEFT JOIN registered_tokens rt ON rt.token_hash = r.token_hash {where_sql}",
            params,
        ).fetchone()["cnt"]
        rows = conn.execute(
            f"""
            SELECT r.*, rt.full_name AS registered_name, rt.role AS registered_role, rt.is_revoked AS token_revoked
            FROM reports r
            LEFT JOIN registered_tokens rt ON rt.token_hash = r.token_hash
            {where_sql}
            ORDER BY r.id DESC
            LIMIT %s OFFSET %s
            """,
            params + [limit, offset],
        ).fetchall()

    items = []
    for r in rows:
        item = dict(r)
        item.pop("token_hash", None)
        if role != "DIRECTOR":
            item["registered_name"] = None
            if not r.get("show_child_name"):
                item["child_name"] = None
        items.append(item)
    return {"role": role, "total_count": total_count, "limit": limit, "offset": offset, "reports": items}


@app.patch("/api/logs/reports/{report_id}")
def logs_update_report(
    report_id: int,
    req: UpdateReportRequest,
    x_director_password: Optional[str] = Header(default=None),
    x_counselor_password: Optional[str] = Header(default=None),
):
    role = resolve_staff_role(x_director_password, x_counselor_password)
    now_iso = datetime.now(timezone.utc).isoformat()
    with get_conn() as conn:
        current = conn.execute("SELECT assigned_to FROM reports WHERE id = %s", (report_id,)).fetchone()
        if not current:
            raise HTTPException(status_code=404, detail="Report not found")
        next_assigned = req.assigned_to.strip() if req.assigned_to is not None else (current["assigned_to"] or "")
        updated = conn.execute(
            "UPDATE reports SET status = %s, counselor_note = %s, assigned_to = %s, updated_at = %s WHERE id = %s RETURNING id, case_code, status, counselor_note, assigned_to, updated_at",
            (req.status, req.counselor_note, next_assigned, now_iso, report_id),
        ).fetchone()
        record_audit(conn, role, "LOGS_UPDATE_REPORT", updated["case_code"], {"status": req.status})
        conn.commit()
    return {"message": "Report updated from logs console.", "report": dict(updated)}


@app.get("/api/logs/daily-submissions")
def logs_daily_submissions(
    days: int = Query(default=30, ge=1, le=365),
    x_director_password: Optional[str] = Header(default=None),
    x_counselor_password: Optional[str] = Header(default=None),
):
    role = resolve_staff_role(x_director_password, x_counselor_password)
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
    with get_conn() as conn:
        rows = conn.execute(
            """
            SELECT
                SUBSTRING(created_at FROM 1 FOR 10) AS date,
                COUNT(*) AS total,
                COUNT(*) FILTER (WHERE source_type = 'STUDENT_TOKEN') AS "STUDENT_TOKEN",
                COUNT(*) FILTER (WHERE source_type = 'PARENT_TOKEN') AS "PARENT_TOKEN",
                COUNT(*) FILTER (WHERE urgency = 'HIGH') AS "HIGH_urgency",
                COUNT(*) FILTER (WHERE needs_counseling = TRUE) AS needs_counseling
            FROM reports
            WHERE created_at >= %s
            GROUP BY SUBSTRING(created_at FROM 1 FOR 10)
            ORDER BY date DESC
            """,
            (cutoff,),
        ).fetchall()
        revoked_rows = conn.execute(
            """
            SELECT SUBSTRING(created_at FROM 1 FOR 10) AS date, COUNT(*) AS revoked_tokens
            FROM registered_tokens
            WHERE is_revoked = TRUE AND created_at >= %s
            GROUP BY SUBSTRING(created_at FROM 1 FOR 10)
            """,
            (cutoff,),
        ).fetchall()
    revoked_map = {r["date"]: r["revoked_tokens"] for r in revoked_rows}
    out = []
    for r in rows:
        d = dict(r)
        d["revoked_tokens"] = revoked_map.get(d["date"], 0)
        out.append(d)
    return {"role": role, "days": out}


@app.get("/api/logs/name-analysis")
def logs_name_analysis(
    name: Optional[str] = Query(default=None),
    x_director_password: Optional[str] = Header(default=None),
    x_counselor_password: Optional[str] = Header(default=None),
):
    role = resolve_staff_role(x_director_password, x_counselor_password)
    needle = normalize_name(name)
    with get_conn() as conn:
        roster = conn.execute("SELECT full_name, grade_section FROM roster_students").fetchall()
        tokens = conn.execute("SELECT role, full_name, grade_section, is_revoked, token_hash FROM registered_tokens").fetchall()
        reports = conn.execute("SELECT case_code, source_type, urgency, status, child_name, token_hash FROM reports").fetchall()
        held = conn.execute("SELECT case_code, full_name, status, matched_names FROM held_watched_submissions").fetchall()

    token_name_map = {t["token_hash"]: t["full_name"] for t in tokens}
    profiles: dict[str, dict[str, Any]] = {}

    def ensure(raw_name: str):
        key = normalize_name(raw_name)
        if not key:
            return None
        if needle and needle not in key:
            return None
        return profiles.setdefault(key, {
            "display_name": raw_name if role == "DIRECTOR" else "REDACTED",
            "roster_matches": [],
            "tokens": [],
            "reports": [],
            "anomalies": [],
        })

    for r in roster:
        p = ensure(r["full_name"])
        if p:
            p["roster_matches"].append(r["grade_section"])
    for t in tokens:
        p = ensure(t["full_name"])
        if p:
            p["tokens"].append({"role": t["role"], "revoked": t["is_revoked"]})
            if t["is_revoked"] and "REVOKED_TOKEN" not in p["anomalies"]:
                p["anomalies"].append("REVOKED_TOKEN")
    for rep in reports:
        owner = token_name_map.get(rep["token_hash"]) or rep["child_name"]
        p = ensure(owner or "")
        if p:
            p["reports"].append(rep["case_code"])
            if rep["urgency"] == "HIGH" and "HIGH_URGENCY_REPORT" not in p["anomalies"]:
                p["anomalies"].append("HIGH_URGENCY_REPORT")
    if role == "DIRECTOR":
        for h in held:
            p = ensure(h["full_name"])
            if p and "WATCHED_QUARANTINED" not in p["anomalies"]:
                p["anomalies"].append("WATCHED_QUARANTINED")

    return {"role": role, "profiles": list(profiles.values())}


@app.get("/api/logs/watched-submissions")
def logs_watched_submissions(
    limit: int = Query(default=100, ge=1, le=500),
    x_director_password: Optional[str] = Header(default=None),
    x_counselor_password: Optional[str] = Header(default=None),
):
    role = resolve_staff_role(x_director_password, x_counselor_password)
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM held_watched_submissions ORDER BY id DESC LIMIT %s", (limit,)).fetchall()
    watched = []
    for r in rows:
        watched.append({
            "id": r["id"],
            "case_code": r["case_code"],
            "role": r["role"],
            "full_name": r["full_name"] if role == "DIRECTOR" else "REDACTED",
            "grade_section": r["grade_section"],
            "token_hash": r["token_hash"],
            "token_preview": mask_token_preview(r["encrypted_token"]),
            "matched_names": r["matched_names"] if role == "DIRECTOR" else None,
            "category": r["category"],
            "urgency": r["urgency"],
            "details": r["details"],
            "status": r["status"],
            "release_target": r["release_target"],
            "reviewer_note": r["reviewer_note"],
            "created_at": r["created_at"],
        })
    return {"role": role, "watched": watched}


class WatchedDecisionRequest(BaseModel):
    decision: str = Field(..., pattern="^(HOLD|PASS_COUNSELOR|PASS_DIRECTOR)$")
    details: Optional[str] = Field(default=None, max_length=4000)
    assigned_to: Optional[str] = Field(default=None, max_length=120)
    note: Optional[str] = Field(default=None, max_length=2000)


@app.post("/api/logs/watched-submissions/{held_id}/decision")
def logs_watched_decision(
    held_id: int,
    req: WatchedDecisionRequest,
    x_director_password: Optional[str] = Header(default=None),
    x_counselor_password: Optional[str] = Header(default=None),
):
    role = resolve_staff_role(x_director_password, x_counselor_password)
    now_iso = datetime.now(timezone.utc).isoformat()
    with get_conn() as conn:
        held = conn.execute("SELECT * FROM held_watched_submissions WHERE id = %s", (held_id,)).fetchone()
        if not held:
            raise HTTPException(status_code=404, detail="Held submission not found")
        next_details = (req.details or held["details"]).strip()
        next_note = (req.note or held["reviewer_note"] or "").strip()

        if req.decision == "HOLD":
            conn.execute(
                "UPDATE held_watched_submissions SET status = 'HELD_IN_LOGS', details = %s, reviewer_note = %s, updated_at = %s WHERE id = %s",
                (next_details, next_note, now_iso, held_id),
            )
            record_audit(conn, role, "HOLD_WATCHED_SUBMISSION", held["case_code"], {"note": next_note})
            conn.commit()
            return {"message": "Submission kept in Logs quarantine.", "status": "HELD_IN_LOGS"}

        source_type = "STUDENT_TOKEN" if held["role"] == "STUDENT" else "PARENT_TOKEN"
        assigned = (req.assigned_to or ("Director Office" if req.decision == "PASS_DIRECTOR" else "Counselor Team")).strip()
        created = conn.execute(
            """
            INSERT INTO reports (
                case_code, source_type, category, urgency, details,
                linked_grade_section, child_name, show_child_name,
                needs_counseling, counselor_contact_method, counselor_contact_detail,
                assigned_to, token_hash, status, counselor_note, created_at, updated_at
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            RETURNING id, case_code
            """,
            (
                held["case_code"],
                source_type,
                held["category"],
                held["urgency"],
                next_details,
                held["grade_section"],
                held["child_name"],
                held["show_child_name"],
                held["needs_counseling"],
                held["counselor_contact_method"],
                held["counselor_contact_detail"],
                assigned,
                held["token_hash"],
                "COUNSELOR_ASSIGNED" if req.decision == "PASS_COUNSELOR" else "IN_REVIEW",
                next_note,
                held["created_at"],
                now_iso,
            ),
        ).fetchone()
        conn.execute(
            "UPDATE held_watched_submissions SET status = 'RELEASED', release_target = %s, released_report_id = %s, details = %s, reviewer_note = %s, updated_at = %s WHERE id = %s",
            (req.decision, created["id"], next_details, next_note, now_iso, held_id),
        )
        record_audit(conn, role, "RELEASE_WATCHED_SUBMISSION", held["case_code"], {"target": req.decision})
        conn.commit()
    return {"message": f"Released to {req.decision}.", "report_id": created["id"]}


@app.get("/api/logs/submissions-feed")
def logs_submissions_feed(
    limit: int = Query(default=100, ge=1, le=500),
    x_director_password: Optional[str] = Header(default=None),
    x_counselor_password: Optional[str] = Header(default=None),
):
    role = resolve_staff_role(x_director_password, x_counselor_password)
    with get_conn() as conn:
        reports = conn.execute(
            """
            SELECT r.id, r.case_code, r.source_type, r.category, r.urgency, r.details, r.status, r.created_at,
                   rt.full_name, rt.encrypted_token
            FROM reports r
            LEFT JOIN registered_tokens rt ON rt.token_hash = r.token_hash
            ORDER BY r.id DESC LIMIT %s
            """,
            (limit,),
        ).fetchall()
        held = conn.execute(
            "SELECT id, case_code, role AS source_type, category, urgency, details, status, created_at, full_name, encrypted_token FROM held_watched_submissions ORDER BY id DESC LIMIT %s",
            (limit,),
        ).fetchall()

    feed = []
    for r in reports:
        feed.append({
            "stream": "ACTIVE_REPORT",
            "id": r["id"],
            "case_code": r["case_code"],
            "full_name": r["full_name"] if role == "DIRECTOR" else "REDACTED",
            "token_preview": mask_token_preview(r["encrypted_token"]),
            "category": r["category"],
            "urgency": r["urgency"],
            "status": r["status"],
            "details": r["details"],
            "created_at": r["created_at"],
        })
    for h in held:
        feed.append({
            "stream": "HELD_QUARANTINE",
            "id": h["id"],
            "case_code": h["case_code"],
            "full_name": h["full_name"] if role == "DIRECTOR" else "REDACTED",
            "token_preview": mask_token_preview(h["encrypted_token"]),
            "category": h["category"],
            "urgency": h["urgency"],
            "status": h["status"],
            "details": h["details"],
            "created_at": h["created_at"],
        })
    feed.sort(key=lambda x: x["created_at"] or "", reverse=True)
    return {"role": role, "feed": feed[:limit]}


class LogsSubmitAsTokenRequest(BaseModel):
    token: str = Field(..., min_length=2)
    device_binding_id: Optional[str] = None
    category: str = Field(default="HELP", min_length=2, max_length=40)
    urgency: str = Field(default="NORMAL", pattern="^(LOW|NORMAL|HIGH)$")
    details: str = Field(..., min_length=3, max_length=4000)
    linked_grade_section: Optional[str] = Field(default=None, max_length=40)
    needs_counseling: bool = Field(default=False)


@app.post("/api/logs/submit-as-token")
def logs_submit_as_token(
    req: LogsSubmitAsTokenRequest,
    x_director_password: Optional[str] = Header(default=None),
    x_counselor_password: Optional[str] = Header(default=None),
):
    """Non-production/dev-only staff tester endpoint (gated by ENABLE_TESTER_ENDPOINTS=true).
    Accepts either an encrypted token OR a registered student/parent full name."""
    if not ENABLE_TESTER_ENDPOINTS:
        raise HTTPException(status_code=403, detail="Tester endpoints are disabled in this environment")
    role = resolve_staff_role(x_director_password, x_counselor_password)
    raw_input = re.sub(r"\s+", "", (req.token or "").strip())
    name_input = re.sub(r"\s+", " ", (req.token or "").strip())
    with get_conn() as conn:
        # If the user entered a name instead of a Fernet token, look up their latest active token.
        if not raw_input.startswith("gAAAAA"):
            match_row = conn.execute(
                """
                SELECT encrypted_token
                FROM registered_tokens
                WHERE is_revoked = FALSE
                  AND LOWER(TRIM(full_name)) = LOWER(%s)
                ORDER BY id DESC
                LIMIT 1
                """,
                (name_input,),
            ).fetchone()
            if match_row and match_row["encrypted_token"]:
                raw_input = re.sub(r"\s+", "", match_row["encrypted_token"])

        try:
            _, token_hash, row = _validate_token_and_device(conn, raw_input, req.device_binding_id, False)
        except HTTPException as exc:
            if exc.status_code != 401:
                raise
            # Fallback: match by stored encrypted_token, sha256 hash, or prefix if key rotated
            fallback_row = conn.execute(
                """
                SELECT id, role, full_name, grade_section, token_hash, encrypted_token, is_revoked
                FROM registered_tokens
                WHERE is_revoked = FALSE
                  AND (
                    REPLACE(encrypted_token, E'\\n', '') = %s
                    OR token_hash = %s
                    OR LEFT(encrypted_token, 32) = LEFT(%s, 32)
                  )
                ORDER BY id DESC
                LIMIT 1
                """,
                (raw_input, sha256_text(raw_input), raw_input),
            ).fetchone()
            if not fallback_row:
                raise HTTPException(status_code=401, detail="Invalid or corrupted token")
            token_hash = fallback_row["token_hash"]
            row = fallback_row

        now_iso = datetime.now(timezone.utc).isoformat()
        case_code = f"DBHS-{uuid.uuid4().hex[:6].upper()}"
        source_type = "STUDENT_TOKEN" if row["role"] == "STUDENT" else "PARENT_TOKEN"
        category = req.category.strip().upper()
        urgency = req.urgency.strip().upper()
        needs_help = bool(req.needs_counseling) or category == "HELP"
        created = conn.execute(
            """
            INSERT INTO reports (
                case_code, source_type, category, urgency, details,
                linked_grade_section, child_name, show_child_name,
                needs_counseling, assigned_to, token_hash,
                status, counselor_note, created_at, updated_at
            )
            VALUES (%s, %s, %s, %s, %s, %s, NULL, FALSE, %s, '', %s, 'NEW', '', %s, %s)
            RETURNING id, case_code, category, urgency, status, created_at
            """,
            (
                case_code,
                source_type,
                category,
                urgency,
                req.details.strip(),
                (req.linked_grade_section or row["grade_section"] or "").strip().upper() or None,
                needs_help,
                token_hash,
                now_iso,
                now_iso,
            ),
        ).fetchone()
        record_audit(conn, role, "TESTER_SUBMIT_AS_TOKEN", case_code, {"source_type": source_type})
        conn.commit()
    return {"message": "Tester submission recorded.", "report": dict(created)}
