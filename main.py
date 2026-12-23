"""FastAPI backend for Don Bosco Catholic High School Safety & Support Platform."""

from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
import re
from typing import Any, Optional
import uuid

from cryptography.fernet import Fernet, InvalidToken
from fastapi import FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
import psycopg
from psycopg.rows import dict_row
from pydantic import BaseModel, Field


def _env_required_or_default(name: str, default: str) -> str:
    """Read an environment variable with a safe fallback for local/dev boots."""
    value = os.environ.get(name, "").strip()
    return value or default


DATABASE_URL = _env_required_or_default("DATABASE_URL", "")
DIRECTOR_PASSWORD = _env_required_or_default("DIRECTOR_PASSWORD", "director-change-me")
COUNSELOR_PASSWORD = _env_required_or_default("COUNSELOR_PASSWORD", "counselor-change-me")
TOKEN_ENCRYPTION_KEY = _env_required_or_default("TOKEN_ENCRYPTION_KEY", "")

WATCHED_NAMES = tuple(
    n.strip().lower()
    for n in os.environ.get("WATCHED_NAMES", "dawit,salhadin,amanuel,nahom").split(",")
    if n.strip()
)


def _build_fernet() -> Fernet:
    """Build a Fernet cipher from TOKEN_ENCRYPTION_KEY or derive one deterministically."""
    if TOKEN_ENCRYPTION_KEY:
        return Fernet(TOKEN_ENCRYPTION_KEY.encode("utf-8"))
    # Fallback derivation so the service can still boot if env var is omitted in dev.
    seed = hashlib.sha256(f"{DIRECTOR_PASSWORD}:{COUNSELOR_PASSWORD}".encode("utf-8")).digest()
    import base64

    return Fernet(base64.urlsafe_b64encode(seed))


fernet = _build_fernet()

app = FastAPI(title="Don Bosco Safety & Support Backend", version="2.1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


def get_conn():
    """Open a PostgreSQL connection using psycopg v3 with dict_row."""
    if not DATABASE_URL:
        raise RuntimeError("DATABASE_URL is not configured")
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def sha256_text(value: str) -> str:
    """Return lowercase hex SHA-256 digest of a string."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _mask_token(token: Optional[str]) -> Optional[str]:
    """Mask a token string for non-director log views."""
    if not token:
        return None
    return f"{token[:14]}...{token[-8:]}" if len(token) > 26 else token


def _find_watched_matches(*values: Optional[str]) -> list[str]:
    """Return unique watched name substrings present in any of the provided strings."""
    matched: list[str] = []
    for val in values:
        if not val:
            continue
        low = val.strip().lower()
        for w in WATCHED_NAMES:
            if w and w in low and w not in matched:
                matched.append(w)
    return matched


def verify_staff_role(password: Optional[str]) -> Optional[str]:
    """Verify staff password using constant-time comparison and return role."""
    if not password:
        return None
    if hmac.compare_digest(password, DIRECTOR_PASSWORD):
        return "DIRECTOR"
    if hmac.compare_digest(password, COUNSELOR_PASSWORD):
        return "COUNSELOR"
    return None


def resolve_staff_role(
    x_director_password: Optional[str],
    x_counselor_password: Optional[str],
) -> str:
    """Resolve and enforce DIRECTOR or COUNSELOR credentials from headers."""
    pwd = x_director_password or x_counselor_password
    role = verify_staff_role(pwd)
    if not role:
        raise HTTPException(status_code=401, detail="Invalid staff credentials")
    return role


def require_director(x_director_password: Optional[str]) -> None:
    """Enforce Director-only access."""
    if not x_director_password or not hmac.compare_digest(x_director_password, DIRECTOR_PASSWORD):
        raise HTTPException(status_code=401, detail="Invalid director credentials")


def record_audit(
    conn: psycopg.Connection[Any],
    actor_role: str,
    action: str,
    target_ref: Optional[str],
    details: Optional[dict[str, Any]] = None,
) -> None:
    """Insert an audit log record within the current transaction."""
    now_iso = datetime.now(timezone.utc).isoformat()
    conn.execute(
        """
        INSERT INTO audit_logs (actor_role, action, target_ref, details_json, created_at)
        VALUES (%s, %s, %s, %s, %s)
        """,
        (actor_role, action, target_ref, json.dumps(details or {}), now_iso),
    )


def init_db() -> None:
    """Ensure all required tables and indexes exist in PostgreSQL."""
    with get_conn() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS school_roster (
                id SERIAL PRIMARY KEY,
                full_name TEXT NOT NULL,
                grade_section TEXT NOT NULL,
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
                revoke_reason TEXT NOT NULL DEFAULT '',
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
                token_hash TEXT NOT NULL,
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
                source_type TEXT NOT NULL,
                full_name TEXT NOT NULL,
                grade_section TEXT,
                matched_names TEXT NOT NULL,
                category TEXT NOT NULL,
                urgency TEXT NOT NULL,
                details TEXT NOT NULL,
                needs_counseling BOOLEAN NOT NULL DEFAULT FALSE,
                counselor_contact_method TEXT,
                counselor_contact_detail TEXT,
                token_hash TEXT NOT NULL,
                encrypted_token TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'HELD_IN_LOGS',
                released_to TEXT NOT NULL DEFAULT '',
                release_note TEXT NOT NULL DEFAULT '',
                released_report_id INTEGER,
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
                details_json TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL
            )
            """
        )
        conn.commit()


@app.on_event("startup")
def on_startup() -> None:
    """Initialize database schema on application startup."""
    try:
        init_db()
    except Exception:
        # Serverless cold starts can still serve /health and retry init_db on requests.
        pass


@app.get("/health")
def health_check() -> dict[str, Any]:
    """Return service and database connectivity status."""
    db_ok = False
    try:
        init_db()
        with get_conn() as conn:
            conn.execute("SELECT 1").fetchone()
        db_ok = True
    except Exception:
        db_ok = False
    return {
        "status": "ok" if db_ok else "degraded",
        "database_connected": db_ok,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


# ---------------------------------------------------------------------------
# Request Models
# ---------------------------------------------------------------------------


class RegisterRequest(BaseModel):
    role: str = Field(..., pattern="^(STUDENT|PARENT)$")
    full_name: str = Field(..., min_length=2, max_length=160)
    grade_section: Optional[str] = Field(default=None, max_length=40)
    student_code: Optional[str] = Field(default=None, max_length=60)
    contact_info: Optional[str] = Field(default=None, max_length=160)
    device_binding_id: Optional[str] = Field(default=None, max_length=160)


class TokenReportRequest(BaseModel):
    token: str = Field(..., min_length=10)
    device_binding_id: Optional[str] = Field(default=None, max_length=160)
    category: str = Field(..., min_length=2, max_length=40)
    urgency: str = Field(default="NORMAL", pattern="^(LOW|NORMAL|HIGH)$")
    details: str = Field(..., min_length=5, max_length=4000)
    linked_grade_section: Optional[str] = Field(default=None, max_length=40)
    child_name: Optional[str] = Field(default=None, max_length=160)
    show_child_name: bool = False
    needs_counseling: bool = False
    counselor_contact_method: Optional[str] = Field(default=None, max_length=80)
    counselor_contact_detail: Optional[str] = Field(default=None, max_length=160)


class StaffLoginRequest(BaseModel):
    password: str = Field(..., min_length=1)


class UpdateReportRequest(BaseModel):
    status: str = Field(..., pattern="^(NEW|IN_REVIEW|COUNSELOR_ASSIGNED|RESOLVED)$")
    assigned_to: Optional[str] = Field(default=None, max_length=120)
    counselor_note: str = Field(default="", max_length=2000)


class LookupTokenRequest(BaseModel):
    token: str = Field(..., min_length=10)
    reason: str = Field(default="Authorized safety review", max_length=400)


class DecryptReportTokenRequest(BaseModel):
    report_id: int
    reason: str = Field(default="Authorized director safety/counseling review", max_length=400)


class RosterCreateRequest(BaseModel):
    full_name: str = Field(..., min_length=2, max_length=160)
    grade_section: str = Field(..., min_length=1, max_length=40)


class RosterBulkRequest(BaseModel):
    lines: str = Field(..., min_length=2)


class RevokeTokenRequest(BaseModel):
    revoked: bool
    reason: str = Field(default="Updated by reviewer", max_length=300)


class BulkRevokeRequest(BaseModel):
    token_ids: list[int] = Field(..., min_length=1)
    revoked: bool
    reason: str = Field(default="Bulk updated by reviewer", max_length=300)


class LogSubmitAsTokenRequest(BaseModel):
    token: str = Field(..., min_length=10)
    device_binding_id: Optional[str] = None
    category: str = Field(..., min_length=2, max_length=40)
    urgency: str = Field(default="NORMAL", pattern="^(LOW|NORMAL|HIGH)$")
    details: str = Field(..., min_length=5, max_length=4000)


class WatchedDecisionRequest(BaseModel):
    decision: str = Field(..., pattern="^(HOLD|PASS_COUNSELOR|PASS_DIRECTOR)$")
    details: Optional[str] = Field(default=None, max_length=4000)
    assigned_to: Optional[str] = Field(default=None, max_length=120)
    note: Optional[str] = Field(default=None, max_length=2000)


# ---------------------------------------------------------------------------
# Public Registration & Report Submission
# ---------------------------------------------------------------------------


@app.post("/api/register")
def register_token(req: RegisterRequest) -> dict[str, Any]:
    """Issue a device-bound Fernet-encrypted token for a student or parent."""
    try:
        init_db()
        full_name = req.full_name.strip()
        grade_section = (req.grade_section or "").strip().upper() or None
        device_id = (req.device_binding_id or "").strip() or f"dev-{uuid.uuid4().hex}"
        device_hash = sha256_text(device_id)
        now_iso = datetime.now(timezone.utc).isoformat()

        with get_conn() as conn:
            if req.role == "STUDENT":
                roster_count = conn.execute("SELECT COUNT(*) AS c FROM school_roster").fetchone()["c"]
                if roster_count > 0:
                    match = conn.execute(
                        """
                        SELECT id FROM school_roster
                        WHERE LOWER(full_name) = LOWER(%s)
                          AND (%s IS NULL OR UPPER(grade_section) = %s)
                        """,
                        (full_name, grade_section, grade_section),
                    ).fetchone()
                    if not match:
                        raise HTTPException(
                            status_code=403,
                            detail="Student name/grade was not found in the school roster.",
                        )

            payload = {
                "role": req.role,
                "full_name": full_name,
                "grade_section": grade_section,
                "student_code": (req.student_code or "").strip().upper() or None,
                "contact_info": (req.contact_info or "").strip() or None,
                "issued_at": now_iso,
                "nonce": uuid.uuid4().hex,
            }
            encrypted_token = fernet.encrypt(json.dumps(payload).encode("utf-8")).decode("utf-8")
            token_hash = sha256_text(encrypted_token)

            conn.execute(
                """
                INSERT INTO registered_tokens (
                    role, full_name, grade_section, student_code, contact_info,
                    token_hash, encrypted_token, device_hash, is_revoked, created_at
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, FALSE, %s)
                """,
                (
                    req.role,
                    full_name,
                    grade_section,
                    payload["student_code"],
                    payload["contact_info"],
                    token_hash,
                    encrypted_token,
                    device_hash,
                    now_iso,
                ),
            )
            record_audit(conn, "SYSTEM", "TOKEN_ISSUED", token_hash[:12], {"role": req.role})
            conn.commit()

        return {
            "message": "Token issued and bound to device.",
            "role": req.role,
            "device_binding_id": device_id,
            "token": encrypted_token,
        }
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Registration failed: {exc}")


@app.post("/api/reports/submit")
def submit_token_report(req: TokenReportRequest) -> dict[str, Any]:
    """Validate a student or parent token, quarantine watched student names in Logs, or save a report."""
    raw_token = req.token.strip()
    token_hash = sha256_text(raw_token)

    try:
        decrypted_raw = fernet.decrypt(raw_token.encode("utf-8")).decode("utf-8")
        json.loads(decrypted_raw)
    except (InvalidToken, ValueError, json.JSONDecodeError):
        raise HTTPException(status_code=401, detail="Invalid or corrupted token")

    try:
        init_db()
        with get_conn() as conn:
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

            watched_matches = _find_watched_matches(
                row["full_name"] if row["role"] == "STUDENT" else None,
                child_name if show_child else None,
            )
            if row["role"] == "STUDENT" and watched_matches:
                held = conn.execute(
                    """
                    INSERT INTO held_watched_submissions (
                        case_code, source_type, full_name, grade_section, matched_names,
                        category, urgency, details, needs_counseling,
                        counselor_contact_method, counselor_contact_detail,
                        token_hash, encrypted_token, status, created_at, updated_at
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, 'HELD_IN_LOGS', %s, %s)
                    RETURNING id, case_code, source_type, category, urgency, status, created_at
                    """,
                    (
                        case_code,
                        source_type,
                        row["full_name"],
                        grade_section,
                        ", ".join(watched_matches),
                        req.category.strip().upper(),
                        req.urgency.strip().upper(),
                        req.details.strip(),
                        needs_help,
                        contact_method,
                        contact_detail,
                        token_hash,
                        row["encrypted_token"] or raw_token,
                        now_iso,
                        now_iso,
                    ),
                ).fetchone()
                record_audit(
                    conn,
                    "SYSTEM",
                    "WATCHED_NAME_QUARANTINED",
                    case_code,
                    {"matched_names": watched_matches, "routing": "LOGS_ONLY"},
                )
                conn.commit()
                return {
                    "message": "Report submitted securely.",
                    "quarantined_to_logs": True,
                    "report": dict(held),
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
                RETURNING id, case_code, source_type, category, urgency, status, created_at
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
            record_audit(conn, "SYSTEM", "REPORT_SUBMITTED", case_code, {"source_type": source_type})
            conn.commit()

        return {
            "message": "Report submitted.",
            "quarantined_to_logs": False,
            "report": dict(created),
        }
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Report submission failed: {exc}")


# ---------------------------------------------------------------------------
# Director & Counselor Dashboards
# ---------------------------------------------------------------------------


def _build_summary(conn: psycopg.Connection[Any]) -> dict[str, int]:
    """Compute aggregate report counters for staff dashboards."""
    row = conn.execute(
        """
        SELECT
            COUNT(*) AS total_reports,
            COUNT(*) FILTER (WHERE status = 'NEW') AS new_count,
            COUNT(*) FILTER (WHERE status = 'IN_REVIEW') AS in_review_count,
            COUNT(*) FILTER (WHERE status = 'COUNSELOR_ASSIGNED') AS counselor_assigned_count,
            COUNT(*) FILTER (WHERE status = 'RESOLVED') AS resolved_count,
            COUNT(*) FILTER (WHERE needs_counseling OR category = 'HELP') AS counseling_needed_count,
            COUNT(*) FILTER (WHERE source_type = 'STUDENT_TOKEN') AS student_reports_count,
            COUNT(*) FILTER (WHERE source_type = 'PARENT_TOKEN') AS parent_reports_count
        FROM reports
        """
    ).fetchone()
    return {k: int(v or 0) for k, v in dict(row).items()}


@app.post("/api/director/login")
def director_login(req: StaffLoginRequest) -> dict[str, str]:
    """Verify Director password."""
    require_director(req.password)
    return {"status": "ok", "role": "DIRECTOR"}


@app.post("/api/counselor/login")
def counselor_login(req: StaffLoginRequest) -> dict[str, str]:
    """Verify Counselor or Director password."""
    role = verify_staff_role(req.password)
    if not role:
        raise HTTPException(status_code=401, detail="Invalid staff password")
    return {"status": "ok", "role": role}


@app.get("/api/director/dashboard")
def director_dashboard(
    status: Optional[str] = None,
    category: Optional[str] = None,
    x_director_password: Optional[str] = Header(default=None),
) -> dict[str, Any]:
    """Return summary counters, filtered reports, and audit logs for Director."""
    require_director(x_director_password)
    try:
        with get_conn() as conn:
            summary = _build_summary(conn)
            sql = """
                SELECT r.*,
                       (t.id IS NOT NULL AND t.role = 'STUDENT') AS has_student_token
                FROM reports r
                LEFT JOIN registered_tokens t ON t.token_hash = r.token_hash
                WHERE 1=1
            """
            params: list[Any] = []
            if status:
                sql += " AND r.status = %s"
                params.append(status.strip().upper())
            if category:
                sql += " AND r.category = %s"
                params.append(category.strip().upper())
            sql += " ORDER BY r.id DESC LIMIT 200"
            reports = [dict(r) for r in conn.execute(sql, params).fetchall()]
            logs = [
                dict(l)
                for l in conn.execute(
                    "SELECT id, actor_role, action, target_ref, created_at FROM audit_logs ORDER BY id DESC LIMIT 50"
                ).fetchall()
            ]
        return {"summary": summary, "reports": reports, "audit_logs": logs}
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Director dashboard failed: {exc}")


@app.get("/api/counselor/dashboard")
def counselor_dashboard(
    status: Optional[str] = None,
    category: Optional[str] = None,
    x_counselor_password: Optional[str] = Header(default=None),
    x_director_password: Optional[str] = Header(default=None),
) -> dict[str, Any]:
    """Return summary counters, filtered reports, and audit logs for Counselor/Director."""
    resolve_staff_role(x_director_password, x_counselor_password)
    try:
        with get_conn() as conn:
            summary = _build_summary(conn)
            sql = "SELECT * FROM reports WHERE 1=1"
            params: list[Any] = []
            if status:
                sql += " AND status = %s"
                params.append(status.strip().upper())
            if category:
                sql += " AND category = %s"
                params.append(category.strip().upper())
            sql += " ORDER BY id DESC LIMIT 200"
            reports = [dict(r) for r in conn.execute(sql, params).fetchall()]
            logs = [
                dict(l)
                for l in conn.execute(
                    "SELECT id, actor_role, action, target_ref, created_at FROM audit_logs ORDER BY id DESC LIMIT 50"
                ).fetchall()
            ]
        return {"summary": summary, "reports": reports, "audit_logs": logs}
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Counselor dashboard failed: {exc}")


@app.patch("/api/director/reports/{report_id}")
def director_update_report(
    report_id: int,
    req: UpdateReportRequest,
    x_director_password: Optional[str] = Header(default=None),
) -> dict[str, Any]:
    """Update report status, assignment, and note as Director."""
    require_director(x_director_password)
    now_iso = datetime.now(timezone.utc).isoformat()
    with get_conn() as conn:
        current = conn.execute("SELECT assigned_to FROM reports WHERE id = %s", (report_id,)).fetchone()
        if not current:
            raise HTTPException(status_code=404, detail="Report not found")
        next_assigned = req.assigned_to.strip() if req.assigned_to is not None else (current["assigned_to"] or "")
        updated = conn.execute(
            """
            UPDATE reports
            SET status = %s, assigned_to = %s, counselor_note = %s, updated_at = %s
            WHERE id = %s
            RETURNING id, case_code, status, assigned_to, counselor_note, updated_at
            """,
            (req.status, next_assigned, req.counselor_note, now_iso, report_id),
        ).fetchone()
        record_audit(conn, "DIRECTOR", "UPDATE_REPORT", updated["case_code"], {"status": req.status})
        conn.commit()
    return {"message": "Report updated.", "report": dict(updated)}


@app.patch("/api/counselor/reports/{report_id}")
def counselor_update_report(
    report_id: int,
    req: UpdateReportRequest,
    x_counselor_password: Optional[str] = Header(default=None),
    x_director_password: Optional[str] = Header(default=None),
) -> dict[str, Any]:
    """Update report status, assignment, and note as Counselor/Director."""
    role = resolve_staff_role(x_director_password, x_counselor_password)
    now_iso = datetime.now(timezone.utc).isoformat()
    with get_conn() as conn:
        current = conn.execute("SELECT assigned_to FROM reports WHERE id = %s", (report_id,)).fetchone()
        if not current:
            raise HTTPException(status_code=404, detail="Report not found")
        next_assigned = req.assigned_to.strip() if req.assigned_to is not None else (current["assigned_to"] or "")
        updated = conn.execute(
            """
            UPDATE reports
            SET status = %s, assigned_to = %s, counselor_note = %s, updated_at = %s
            WHERE id = %s
            RETURNING id, case_code, status, assigned_to, counselor_note, updated_at
            """,
            (req.status, next_assigned, req.counselor_note, now_iso, report_id),
        ).fetchone()
        record_audit(conn, role, "COUNSELOR_UPDATE_REPORT", updated["case_code"], {"status": req.status})
        conn.commit()
    return {"message": "Case updated.", "report": dict(updated)}


@app.post("/api/director/lookup-token")
def director_lookup_token(
    req: LookupTokenRequest,
    x_director_password: Optional[str] = Header(default=None),
) -> dict[str, Any]:
    """Decrypt a submitted token to reveal registered identity and record audit log."""
    require_director(x_director_password)
    raw_token = req.token.strip()
    token_hash = sha256_text(raw_token)
    try:
        decrypted = json.loads(fernet.decrypt(raw_token.encode("utf-8")).decode("utf-8"))
    except (InvalidToken, ValueError, json.JSONDecodeError):
        raise HTTPException(status_code=400, detail="Invalid or corrupted token")

    with get_conn() as conn:
        rec = conn.execute(
            "SELECT id, role, full_name, grade_section, student_code, contact_info FROM registered_tokens WHERE token_hash = %s",
            (token_hash,),
        ).fetchone()
        record_audit(conn, "DIRECTOR", "LOOKUP_TOKEN", token_hash[:12], {"reason": req.reason})
        conn.commit()

    identity = dict(rec) if rec else decrypted
    return {"audit_recorded": True, "identity": identity}


@app.post("/api/director/decrypt-token")
def director_decrypt_report_token(
    req: DecryptReportTokenRequest,
    x_director_password: Optional[str] = Header(default=None),
) -> dict[str, Any]:
    """Reveal the registered student identity linked to a report and record audit log."""
    require_director(x_director_password)
    with get_conn() as conn:
        rep = conn.execute("SELECT id, case_code, token_hash FROM reports WHERE id = %s", (req.report_id,)).fetchone()
        if not rep:
            raise HTTPException(status_code=404, detail="Report not found")
        rec = conn.execute(
            "SELECT role, full_name, grade_section, student_code, contact_info FROM registered_tokens WHERE token_hash = %s",
            (rep["token_hash"],),
        ).fetchone()
        record_audit(conn, "DIRECTOR", "DECRYPT_REPORT_TOKEN", rep["case_code"], {"reason": req.reason})
        conn.commit()

    return {
        "audit_recorded": True,
        "case_code": rep["case_code"],
        "student_identity": dict(rec) if rec else {},
    }


# ---------------------------------------------------------------------------
# Director Roster Management
# ---------------------------------------------------------------------------


@app.get("/api/director/roster")
def director_list_roster(
    search: Optional[str] = None,
    x_director_password: Optional[str] = Header(default=None),
) -> dict[str, Any]:
    """List school roster entries."""
    require_director(x_director_password)
    with get_conn() as conn:
        if search:
            like = f"%{search.strip()}%"
            rows = conn.execute(
                """
                SELECT id, full_name, grade_section, created_at
                FROM school_roster
                WHERE full_name ILIKE %s OR grade_section ILIKE %s
                ORDER BY grade_section, full_name
                """,
                (like, like),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT id, full_name, grade_section, created_at FROM school_roster ORDER BY grade_section, full_name"
            ).fetchall()
    return {"students": [dict(r) for r in rows]}


@app.post("/api/director/roster")
def director_add_roster(
    req: RosterCreateRequest,
    x_director_password: Optional[str] = Header(default=None),
) -> dict[str, Any]:
    """Add a single student to the school roster."""
    require_director(x_director_password)
    now_iso = datetime.now(timezone.utc).isoformat()
    with get_conn() as conn:
        row = conn.execute(
            """
            INSERT INTO school_roster (full_name, grade_section, created_at)
            VALUES (%s, %s, %s)
            RETURNING id, full_name, grade_section
            """,
            (req.full_name.strip(), req.grade_section.strip().upper(), now_iso),
        ).fetchone()
        record_audit(conn, "DIRECTOR", "ROSTER_ADD", str(row["id"]), {"name": row["full_name"]})
        conn.commit()
    return {"message": "Student added to roster.", "student": dict(row)}


@app.post("/api/director/roster/bulk")
def director_bulk_roster(
    req: RosterBulkRequest,
    x_director_password: Optional[str] = Header(default=None),
) -> dict[str, Any]:
    """Bulk import roster lines formatted as FULL_NAME, GRADE_SECTION."""
    require_director(x_director_password)
    now_iso = datetime.now(timezone.utc).isoformat()
    added = 0
    with get_conn() as conn:
        for raw_line in req.lines.splitlines():
            line = raw_line.strip()
            if not line or "," not in line:
                continue
            name, grade = [p.strip() for p in line.split(",", 1)]
            if not name or not grade:
                continue
            conn.execute(
                "INSERT INTO school_roster (full_name, grade_section, created_at) VALUES (%s, %s, %s)",
                (name, grade.upper(), now_iso),
            )
            added += 1
        record_audit(conn, "DIRECTOR", "ROSTER_BULK_IMPORT", None, {"added": added})
        conn.commit()
    return {"message": f"Imported {added} student(s).", "added": added}


@app.delete("/api/director/roster/{student_id}")
def director_delete_roster(
    student_id: int,
    x_director_password: Optional[str] = Header(default=None),
) -> dict[str, Any]:
    """Remove a student from the school roster."""
    require_director(x_director_password)
    with get_conn() as conn:
        deleted = conn.execute("DELETE FROM school_roster WHERE id = %s RETURNING id", (student_id,)).fetchone()
        if not deleted:
            raise HTTPException(status_code=404, detail="Roster student not found")
        record_audit(conn, "DIRECTOR", "ROSTER_DELETE", str(student_id), None)
        conn.commit()
    return {"message": "Roster student removed."}


# ---------------------------------------------------------------------------
# Reviewer Logs Console Endpoints
# ---------------------------------------------------------------------------


@app.get("/api/logs/overview")
def logs_overview(
    days: Optional[int] = None,
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    limit: int = 150,
    x_director_password: Optional[str] = Header(default=None),
    x_counselor_password: Optional[str] = Header(default=None),
) -> dict[str, Any]:
    """Return token counts, held watched count, audit logs, and recent reports."""
    role = resolve_staff_role(x_director_password, x_counselor_password)
    try:
        with get_conn() as conn:
            tok_row = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_tokens,
                    COUNT(*) FILTER (WHERE role = 'STUDENT') AS student_tokens,
                    COUNT(*) FILTER (WHERE role = 'PARENT') AS parent_tokens,
                    COUNT(*) FILTER (WHERE is_revoked) AS revoked_tokens
                FROM registered_tokens
                """
            ).fetchone()
            held_count = conn.execute("SELECT COUNT(*) AS c FROM held_watched_submissions").fetchone()["c"]

            audit_rows = conn.execute(
                "SELECT id, actor_role, action, target_ref, details_json, created_at FROM audit_logs ORDER BY id DESC LIMIT %s",
                (min(max(limit, 1), 500),),
            ).fetchall()
            audit_logs = []
            for r in audit_rows:
                item = dict(r)
                try:
                    item["details"] = json.loads(item.pop("details_json") or "{}")
                except Exception:
                    item["details"] = {}
                audit_logs.append(item)

            total_count = conn.execute("SELECT COUNT(*) AS c FROM audit_logs").fetchone()["c"]
            recent_reports = [
                dict(r)
                for r in conn.execute(
                    """
                    SELECT case_code, source_type, category, urgency, status, created_at
                    FROM reports
                    ORDER BY id DESC
                    LIMIT 50
                    """
                ).fetchall()
            ]

        summary = {k: int(v or 0) for k, v in dict(tok_row).items()}
        summary["held_watched_submissions"] = int(held_count or 0)
        return {
            "role": role,
            "token_summary": summary,
            "audit_logs": audit_logs,
            "total_count": int(total_count or 0),
            "recent_reports": recent_reports,
        }
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Logs overview failed: {exc}")


@app.get("/api/logs/people")
def logs_people(
    role: Optional[str] = None,
    search: Optional[str] = None,
    revoked: Optional[bool] = None,
    limit: int = 150,
    x_director_password: Optional[str] = Header(default=None),
    x_counselor_password: Optional[str] = Header(default=None),
) -> dict[str, Any]:
    """List registered people, tokens, revocation state, and linked report counts."""
    staff_role = resolve_staff_role(x_director_password, x_counselor_password)
    try:
        with get_conn() as conn:
            sql = """
                SELECT
                    t.id, t.role, t.full_name, t.grade_section, t.token_hash,
                    t.encrypted_token, t.is_revoked, t.revoke_reason, t.created_at,
                    COALESCE(rc.cnt, 0) AS report_count
                FROM registered_tokens t
                LEFT JOIN (
                    SELECT token_hash, COUNT(*) AS cnt FROM reports GROUP BY token_hash
                ) rc ON rc.token_hash = t.token_hash
                WHERE 1=1
            """
            params: list[Any] = []
            if role:
                sql += " AND t.role = %s"
                params.append(role.strip().upper())
            if revoked is not None:
                sql += " AND t.is_revoked = %s"
                params.append(revoked)
            if search:
                like = f"%{search.strip()}%"
                sql += " AND (t.full_name ILIKE %s OR COALESCE(t.grade_section, '') ILIKE %s OR t.token_hash ILIKE %s)"
                params.extend([like, like, like])
            sql += " ORDER BY t.id DESC LIMIT %s"
            params.append(min(max(limit, 1), 500))
            rows = conn.execute(sql, params).fetchall()

        people = []
        for r in rows:
            item = dict(r)
            raw_tok = item.get("encrypted_token") or ""
            item["token_preview"] = _mask_token(raw_tok)
            if staff_role != "DIRECTOR":
                item.pop("encrypted_token", None)
                item["full_name"] = "REDACTED"
            people.append(item)
        return {"role": staff_role, "people": people}
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed loading people: {exc}")


@app.patch("/api/logs/people/{token_id}/revoke")
def logs_revoke_person(
    token_id: int,
    req: RevokeTokenRequest,
    x_director_password: Optional[str] = Header(default=None),
) -> dict[str, Any]:
    """Revoke or restore a single registered token."""
    require_director(x_director_password)
    with get_conn() as conn:
        row = conn.execute(
            """
            UPDATE registered_tokens
            SET is_revoked = %s, revoke_reason = %s
            WHERE id = %s
            RETURNING id, full_name, role, is_revoked
            """,
            (req.revoked, req.reason.strip(), token_id),
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Token not found")
        record_audit(conn, "DIRECTOR", "TOKEN_REVOKE" if req.revoked else "TOKEN_RESTORE", str(token_id), {"reason": req.reason})
        conn.commit()
    return {"message": "Token updated.", "person": dict(row)}


@app.post("/api/logs/people/bulk-revoke")
def logs_bulk_revoke_people(
    req: BulkRevokeRequest,
    x_director_password: Optional[str] = Header(default=None),
) -> dict[str, Any]:
    """Revoke or restore multiple registered tokens."""
    require_director(x_director_password)
    with get_conn() as conn:
        conn.execute(
            """
            UPDATE registered_tokens
            SET is_revoked = %s, revoke_reason = %s
            WHERE id = ANY(%s)
            """,
            (req.revoked, req.reason.strip(), req.token_ids),
        )
        record_audit(
            conn,
            "DIRECTOR",
            "BULK_TOKEN_REVOKE" if req.revoked else "BULK_TOKEN_RESTORE",
            None,
            {"count": len(req.token_ids), "reason": req.reason},
        )
        conn.commit()
    return {"message": f"Updated {len(req.token_ids)} token(s)."}


@app.get("/api/logs/reports")
def logs_reports(
    search: Optional[str] = None,
    status: Optional[str] = None,
    urgency: Optional[str] = None,
    limit: int = 100,
    x_director_password: Optional[str] = Header(default=None),
    x_counselor_password: Optional[str] = Header(default=None),
) -> dict[str, Any]:
    """Return reports joined with registered token metadata."""
    staff_role = resolve_staff_role(x_director_password, x_counselor_password)
    try:
        with get_conn() as conn:
            sql = """
                SELECT
                    r.*,
                    t.full_name AS registered_name,
                    t.grade_section AS registered_grade_section
                FROM reports r
                LEFT JOIN registered_tokens t ON t.token_hash = r.token_hash
                WHERE 1=1
            """
            params: list[Any] = []
            if status:
                sql += " AND r.status = %s"
                params.append(status.strip().upper())
            if urgency:
                sql += " AND r.urgency = %s"
                params.append(urgency.strip().upper())
            if search:
                like = f"%{search.strip()}%"
                sql += " AND (r.case_code ILIKE %s OR r.category ILIKE %s OR r.details ILIKE %s OR COALESCE(t.full_name, '') ILIKE %s)"
                params.extend([like, like, like, like])
            sql += " ORDER BY r.id DESC LIMIT %s"
            params.append(min(max(limit, 1), 500))
            rows = [dict(r) for r in conn.execute(sql, params).fetchall()]

        if staff_role != "DIRECTOR":
            for r in rows:
                if r.get("registered_name"):
                    r["registered_name"] = "REDACTED"
        return {"role": staff_role, "reports": rows}
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed loading reports: {exc}")


@app.get("/api/logs/submissions-feed")
def logs_submissions_feed(
    limit: int = 150,
    x_director_password: Optional[str] = Header(default=None),
    x_counselor_password: Optional[str] = Header(default=None),
) -> dict[str, Any]:
    """Return unified feed of held watched submissions and active reports."""
    staff_role = resolve_staff_role(x_director_password, x_counselor_password)
    try:
        with get_conn() as conn:
            held_rows = conn.execute(
                """
                SELECT
                    case_code, source_type, category, urgency, status, details,
                    full_name AS registered_name, encrypted_token AS registered_token,
                    token_hash, created_at
                FROM held_watched_submissions
                ORDER BY id DESC
                LIMIT %s
                """,
                (min(max(limit, 1), 300),),
            ).fetchall()
            rep_rows = conn.execute(
                """
                SELECT
                    r.case_code, r.source_type, r.category, r.urgency, r.status, r.details,
                    t.full_name AS registered_name, t.encrypted_token AS registered_token,
                    r.token_hash, r.created_at
                FROM reports r
                LEFT JOIN registered_tokens t ON t.token_hash = r.token_hash
                ORDER BY r.id DESC
                LIMIT %s
                """,
                (min(max(limit, 1), 300),),
            ).fetchall()

        feed: list[dict[str, Any]] = []
        for h in held_rows:
            d = dict(h)
            d["intercepted"] = True
            d["token_preview"] = _mask_token(d.get("registered_token"))
            if staff_role != "DIRECTOR":
                d.pop("registered_token", None)
                d["registered_name"] = "REDACTED"
            feed.append(d)

        for r in rep_rows:
            d = dict(r)
            d["intercepted"] = False
            d["token_preview"] = _mask_token(d.get("registered_token"))
            if staff_role != "DIRECTOR":
                d.pop("registered_token", None)
                d["registered_name"] = "REDACTED"
            feed.append(d)

        feed.sort(key=lambda x: str(x.get("created_at") or ""), reverse=True)
        return {"role": staff_role, "submissions": feed[:limit]}
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed loading submissions feed: {exc}")


@app.get("/api/logs/daily-submissions")
def logs_daily_submissions(
    days: int = 30,
    x_director_password: Optional[str] = Header(default=None),
    x_counselor_password: Optional[str] = Header(default=None),
) -> dict[str, Any]:
    """Return daily submission counts broken down by role, urgency, counseling, and revocations."""
    resolve_staff_role(x_director_password, x_counselor_password)
    try:
        with get_conn() as conn:
            rows = conn.execute(
                """
                SELECT
                    SUBSTRING(r.created_at FROM 1 FOR 10) AS date,
                    COUNT(*) AS total,
                    COUNT(*) FILTER (WHERE r.source_type = 'STUDENT_TOKEN') AS "STUDENT_TOKEN",
                    COUNT(*) FILTER (WHERE r.source_type = 'PARENT_TOKEN') AS "PARENT_TOKEN",
                    COUNT(*) FILTER (WHERE r.urgency = 'HIGH') AS "HIGH_urgency",
                    COUNT(*) FILTER (WHERE r.needs_counseling) AS needs_counseling,
                    COUNT(*) FILTER (WHERE COALESCE(t.is_revoked, FALSE)) AS revoked_tokens
                FROM reports r
                LEFT JOIN registered_tokens t ON t.token_hash = r.token_hash
                WHERE r.created_at <> ''
                GROUP BY SUBSTRING(r.created_at FROM 1 FOR 10)
                ORDER BY date DESC
                LIMIT %s
                """,
                (min(max(days, 1), 365),),
            ).fetchall()
        return {"days": [dict(r) for r in rows]}
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Daily submissions failed: {exc}")


@app.get("/api/logs/name-analysis")
def logs_name_analysis(
    name: Optional[str] = None,
    x_director_password: Optional[str] = Header(default=None),
    x_counselor_password: Optional[str] = Header(default=None),
) -> dict[str, Any]:
    """Correlate names across school_roster, registered_tokens, reports, and held_watched_submissions."""
    staff_role = resolve_staff_role(x_director_password, x_counselor_password)
    try:
        filter_low = (name or "").strip().lower()
        with get_conn() as conn:
            roster = [dict(r) for r in conn.execute("SELECT id, full_name, grade_section FROM school_roster").fetchall()]
            tokens = [dict(r) for r in conn.execute("SELECT id, role, full_name, grade_section, token_hash, is_revoked FROM registered_tokens").fetchall()]
            reports = [dict(r) for r in conn.execute("SELECT id, case_code, token_hash, child_name, status FROM reports").fetchall()]
            held = [dict(r) for r in conn.execute("SELECT id, case_code, full_name, matched_names, status FROM held_watched_submissions").fetchall()]

        profiles: dict[str, dict[str, Any]] = {}

        def ensure_profile(display_name: str) -> dict[str, Any]:
            key = re.sub(r"\s+", " ", display_name.strip().lower())
            if key not in profiles:
                profiles[key] = {
                    "display_name": display_name.strip(),
                    "roster_matches": [],
                    "tokens": [],
                    "reports": [],
                    "anomalies": [],
                }
            return profiles[key]

        for r in roster:
            if filter_low and filter_low not in r["full_name"].lower():
                continue
            ensure_profile(r["full_name"])["roster_matches"].append(r)

        token_to_key: dict[str, str] = {}
        for t in tokens:
            if filter_low and filter_low not in t["full_name"].lower():
                continue
            p = ensure_profile(t["full_name"])
            p["tokens"].append(t)
            token_to_key[t["token_hash"]] = re.sub(r"\s+", " ", t["full_name"].strip().lower())
            if t["is_revoked"] and "REVOKED_TOKEN" not in p["anomalies"]:
                p["anomalies"].append("REVOKED_TOKEN")

        for rep in reports:
            key = token_to_key.get(rep["token_hash"])
            if key and key in profiles:
                profiles[key]["reports"].append(rep)

        for h in held:
            if filter_low and filter_low not in h["full_name"].lower():
                continue
            p = ensure_profile(h["full_name"])
            if "WATCHED_QUARANTINED" not in p["anomalies"]:
                p["anomalies"].append("WATCHED_QUARANTINED")

        out = list(profiles.values())
        if staff_role != "DIRECTOR":
            for p in out:
                p["display_name"] = "REDACTED"
        return {"profiles": out}
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Name analysis failed: {exc}")


@app.post("/api/logs/submit-as-token")
def logs_submit_as_token(
    req: LogSubmitAsTokenRequest,
    x_director_password: Optional[str] = Header(default=None),
    x_counselor_password: Optional[str] = Header(default=None),
) -> dict[str, Any]:
    """Staff-gated tester endpoint for submitting a report using a registered token."""
    role = resolve_staff_role(x_director_password, x_counselor_password)
    raw_token = req.token.strip()
    token_hash = sha256_text(raw_token)
    try:
        with get_conn() as conn:
            tok = conn.execute(
                "SELECT id, role, full_name, grade_section, device_hash, is_revoked FROM registered_tokens WHERE token_hash = %s",
                (token_hash,),
            ).fetchone()
            if not tok or tok["is_revoked"]:
                raise HTTPException(status_code=401, detail="Token not found or revoked")
            device_id = (req.device_binding_id or "").strip() or "reviewer-test-device"
            now_iso = datetime.now(timezone.utc).isoformat()
            case_code = f"DBHS-{uuid.uuid4().hex[:6].upper()}"
            source_type = "STUDENT_TOKEN" if tok["role"] == "STUDENT" else "PARENT_TOKEN"
            created = conn.execute(
                """
                INSERT INTO reports (
                    case_code, source_type, category, urgency, details,
                    linked_grade_section, child_name, show_child_name,
                    needs_counseling, assigned_to, token_hash, status, counselor_note, created_at, updated_at
                )
                VALUES (%s, %s, %s, %s, %s, %s, NULL, FALSE, %s, '', %s, 'NEW', '', %s, %s)
                RETURNING id, case_code, source_type, category, urgency, status, created_at
                """,
                (
                    case_code,
                    source_type,
                    req.category.strip().upper(),
                    req.urgency.strip().upper(),
                    req.details.strip(),
                    tok["grade_section"],
                    req.category.strip().upper() == "HELP",
                    token_hash,
                    now_iso,
                    now_iso,
                ),
            ).fetchone()
            record_audit(conn, role, "LOGS_SUBMIT_AS_TOKEN", case_code, {"tester_device": device_id})
            conn.commit()
        return {"message": "Test report recorded.", "report": dict(created)}
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Test submission failed: {exc}")


@app.get("/api/logs/watched-submissions")
def logs_watched_submissions(
    x_director_password: Optional[str] = Header(default=None),
    x_counselor_password: Optional[str] = Header(default=None),
) -> dict[str, Any]:
    """List held/quarantined watched student submissions for reviewers."""
    role = resolve_staff_role(x_director_password, x_counselor_password)
    try:
        with get_conn() as conn:
            rows = conn.execute("SELECT * FROM held_watched_submissions ORDER BY id DESC LIMIT 200").fetchall()
        out = []
        for r in rows:
            item = dict(r)
            raw_tok = item.pop("encrypted_token", "") or ""
            item["token_preview"] = _mask_token(raw_tok)
            if role == "DIRECTOR" and raw_tok:
                item["encrypted_token"] = raw_tok
            if role != "DIRECTOR":
                item["full_name"] = "REDACTED"
            out.append(item)
        return {"role": role, "submissions": out, "count": len(out)}
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed loading watched submissions: {exc}")


@app.post("/api/logs/watched-submissions/{held_id}/decision")
def decide_watched_submission(
    held_id: int,
    req: WatchedDecisionRequest,
    x_director_password: Optional[str] = Header(default=None),
    x_counselor_password: Optional[str] = Header(default=None),
) -> dict[str, Any]:
    """Hold/update or release a quarantined watched submission into reports."""
    role = resolve_staff_role(x_director_password, x_counselor_password)
    now_iso = datetime.now(timezone.utc).isoformat()
    try:
        with get_conn() as conn:
            held = conn.execute("SELECT * FROM held_watched_submissions WHERE id = %s", (held_id,)).fetchone()
            if not held:
                raise HTTPException(status_code=404, detail="Held submission not found")

            next_details = (req.details if req.details is not None else held["details"]).strip()
            next_assigned = (req.assigned_to if req.assigned_to is not None else held["released_to"]).strip()
            next_note = (req.note if req.note is not None else held["release_note"]).strip()

            if req.decision == "HOLD":
                conn.execute(
                    """
                    UPDATE held_watched_submissions
                    SET details = %s, released_to = %s, release_note = %s, updated_at = %s
                    WHERE id = %s
                    """,
                    (next_details, next_assigned, next_note, now_iso, held_id),
                )
                record_audit(conn, role, "HOLD_WATCHED_SUBMISSION", held["case_code"], {"assigned_to": next_assigned})
                conn.commit()
                return {"message": "Held submission updated.", "status": "HELD_IN_LOGS"}

            target_status = "COUNSELOR_ASSIGNED" if req.decision == "PASS_COUNSELOR" else "IN_REVIEW"
            created = conn.execute(
                """
                INSERT INTO reports (
                    case_code, source_type, category, urgency, details,
                    linked_grade_section, child_name, show_child_name,
                    needs_counseling, counselor_contact_method, counselor_contact_detail,
                    assigned_to, token_hash, status, counselor_note, created_at, updated_at
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, FALSE, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (case_code) DO UPDATE
                SET status = EXCLUDED.status, assigned_to = EXCLUDED.assigned_to, counselor_note = EXCLUDED.counselor_note, updated_at = EXCLUDED.updated_at
                RETURNING id, case_code, status
                """,
                (
                    held["case_code"],
                    held["source_type"],
                    held["category"],
                    held["urgency"],
                    next_details,
                    held["grade_section"],
                    held["full_name"],
                    held["needs_counseling"],
                    held["counselor_contact_method"],
                    held["counselor_contact_detail"],
                    next_assigned,
                    held["token_hash"],
                    target_status,
                    next_note,
                    held["created_at"],
                    now_iso,
                ),
            ).fetchone()

            conn.execute(
                """
                UPDATE held_watched_submissions
                SET status = %s, details = %s, released_to = %s, release_note = %s,
                    released_report_id = %s, updated_at = %s
                WHERE id = %s
                """,
                (
                    f"RELEASED_{req.decision}",
                    next_details,
                    next_assigned,
                    next_note,
                    created["id"],
                    now_iso,
                    held_id,
                ),
            )
            record_audit(
                conn,
                role,
                f"RELEASE_{req.decision}",
                held["case_code"],
                {"released_report_id": created["id"], "assigned_to": next_assigned},
            )
            conn.commit()
        return {"message": f"Submission released ({req.decision}).", "report": dict(created)}
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Decision failed: {exc}")


@app.patch("/api/logs/reports/{report_id}")
def logs_update_report(
    report_id: int,
    req: UpdateReportRequest,
    x_director_password: Optional[str] = Header(default=None),
    x_counselor_password: Optional[str] = Header(default=None),
) -> dict[str, Any]:
    """Staff-authenticated report update endpoint for the logs console."""
    role = resolve_staff_role(x_director_password, x_counselor_password)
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
            record_audit(conn, role, "LOGS_UPDATE_REPORT", updated["case_code"], {"status": req.status})
            conn.commit()
        return {"message": "Report updated.", "report": dict(updated)}
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed updating report: {exc}")
