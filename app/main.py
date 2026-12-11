import csv
import hashlib
import hmac
import io
import os
import secrets
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote
from zoneinfo import ZoneInfo

import qrcode
from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.responses import FileResponse, RedirectResponse, Response, StreamingResponse
from pydantic import BaseModel, Field

from app.db import get_connection, init_db
from app.tickets import generate_ticket_token, verify_ticket_token

app = FastAPI(title="Event Registration & Check-In System")
TEMPLATES_DIR = Path(__file__).resolve().parent.parent / "templates"
IST = ZoneInfo("Asia/Kolkata")
UTC = ZoneInfo("UTC")

ADMIN_USER = os.getenv("ADMIN_USER") or os.getenv("ORGANIZER_USER", "admin")
ADMIN_PASS = os.getenv("ADMIN_PASS") or os.getenv("ORGANIZER_PASS", "change-me-in-env")

VOLUNTEER_USER = os.getenv("VOLUNTEER_USER", "volunteer")
VOLUNTEER_PASS = os.getenv("VOLUNTEER_PASS", "volunteer-change-me")

SESSION_SECRET = os.getenv("SESSION_SECRET", "change-this-session-secret").encode("utf-8")
COOKIE_NAME = "staff_session"
SESSION_MAX_AGE = 60 * 60 * 8  # 8 hours


class LoginRequest(BaseModel):
    username: str
    password: str


class SessionInfo(BaseModel):
    username: str
    role: str


def create_session_cookie(username: str, role: str) -> str:
    expires = int(time.time()) + SESSION_MAX_AGE
    payload = f"{role}|{username}|{expires}"
    sig = hmac.new(SESSION_SECRET, payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{payload}|{sig}"


def verify_session_cookie(token: str | None) -> SessionInfo | None:
    if not token:
        return None
    parts = token.split("|")
    if len(parts) != 4:
        return None
    role, username, expires_str, sig = parts
    if role not in {"volunteer", "admin"}:
        return None
    try:
        if int(expires_str) < int(time.time()):
            return None
    except ValueError:
        return None
    payload = f"{role}|{username}|{expires_str}"
    expected_sig = hmac.new(
        SESSION_SECRET, payload.encode("utf-8"), hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(sig, expected_sig):
        return None
    return SessionInfo(username=username, role=role)


def authenticate_staff(username: str, password: str) -> SessionInfo | None:
    u_bytes = username.strip().encode("utf-8")
    p_bytes = password.encode("utf-8")

    admin_u_ok = secrets.compare_digest(u_bytes, ADMIN_USER.encode("utf-8"))
    admin_p_ok = secrets.compare_digest(p_bytes, ADMIN_PASS.encode("utf-8"))
    if admin_u_ok and admin_p_ok:
        return SessionInfo(username=ADMIN_USER, role="admin")

    vol_u_ok = secrets.compare_digest(u_bytes, VOLUNTEER_USER.encode("utf-8"))
    vol_p_ok = secrets.compare_digest(p_bytes, VOLUNTEER_PASS.encode("utf-8"))
    if vol_u_ok and vol_p_ok:
        return SessionInfo(username=VOLUNTEER_USER, role="volunteer")

    return None


def require_staff_api(request: Request) -> SessionInfo:
    session = verify_session_cookie(request.cookies.get(COOKIE_NAME))
    if not session:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Staff login required",
        )
    return session


def require_admin_api(request: Request) -> SessionInfo:
    session = verify_session_cookie(request.cookies.get(COOKIE_NAME))
    if not session:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Admin login required",
        )
    if session.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin privileges required",
        )
    return session


def require_staff_page(request: Request) -> SessionInfo | RedirectResponse:
    session = verify_session_cookie(request.cookies.get(COOKIE_NAME))
    if not session:
        next_path = quote(request.url.path, safe="/")
        return RedirectResponse(url=f"/login?next={next_path}", status_code=303)
    return session


def require_admin_page(request: Request) -> SessionInfo | RedirectResponse:
    session = verify_session_cookie(request.cookies.get(COOKIE_NAME))
    if not session:
        next_path = quote(request.url.path, safe="/")
        return RedirectResponse(url=f"/login?next={next_path}", status_code=303)
    if session.role != "admin":
        return RedirectResponse(url="/login?next=/admin", status_code=303)
    return session


@app.on_event("startup")
def on_startup() -> None:
    init_db()


class EventCreate(BaseModel):
    title: str = Field(..., min_length=2, max_length=120)
    capacity: int = Field(..., gt=0, le=10000)


class RegistrationCreate(BaseModel):
    full_name: str = Field(..., min_length=2, max_length=100)
    email: str = Field(..., min_length=5, max_length=120)
    phone: str = Field(..., min_length=7, max_length=25)
    college: str = Field(..., min_length=2, max_length=140)
    reg_no: str = Field(..., min_length=2, max_length=40)


class CheckInRequest(BaseModel):
    ticket_token: str = Field(..., min_length=10)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def format_csv_timestamp(iso_str: str | None) -> str:
    if not iso_str:
        return ""
    try:
        dt = datetime.fromisoformat(iso_str)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        return dt.astimezone(IST).strftime("%d %b %Y, %I:%M %p")
    except ValueError:
        return iso_str


@app.get("/health")
def health_check() -> dict:
    return {"status": "ok"}


@app.get("/auth/me")
def get_current_staff(session: SessionInfo = Depends(require_staff_api)) -> dict:
    return {"username": session.username, "role": session.role}


@app.get("/login")
def login_page() -> FileResponse:
    return FileResponse(TEMPLATES_DIR / "login.html")


@app.post("/login")
def login_submit(payload: LoginRequest, response: Response) -> dict:
    session = authenticate_staff(payload.username, payload.password)
    if not session:
        raise HTTPException(status_code=401, detail="Invalid username or password.")

    response.set_cookie(
        key=COOKIE_NAME,
        value=create_session_cookie(session.username, session.role),
        max_age=SESSION_MAX_AGE,
        httponly=True,
        samesite="lax",
    )
    return {"status": "ok", "role": session.role}


@app.get("/logout")
def logout() -> RedirectResponse:
    res = RedirectResponse(url="/login", status_code=303)
    res.delete_cookie(COOKIE_NAME)
    return res


@app.post("/events", status_code=status.HTTP_201_CREATED)
def create_event(
    payload: EventCreate, _session: SessionInfo = Depends(require_admin_api)
) -> dict:
    now = utc_now_iso()
    title = payload.title.strip()
    try:
        with get_connection() as conn:
            cur = conn.execute(
                "INSERT INTO events (title, capacity, is_open, created_at) VALUES (?, ?, 1, ?)",
                (title, payload.capacity, now),
            )
            conn.commit()
            event_id = cur.lastrowid
    except sqlite3.Error as exc:
        raise HTTPException(status_code=500, detail=f"Database error: {exc}")

    return {
        "id": event_id,
        "title": title,
        "capacity": payload.capacity,
        "is_open": True,
        "created_at": now,
    }


@app.post("/events/{event_id}/toggle-registration")
def toggle_event_registration(
    event_id: int, _session: SessionInfo = Depends(require_admin_api)
) -> dict:
    with get_connection() as conn:
        event = conn.execute(
            "SELECT id, title, is_open FROM events WHERE id = ?",
            (event_id,),
        ).fetchone()
        if not event:
            raise HTTPException(status_code=404, detail="Event not found")

        next_open = 0 if event["is_open"] == 1 else 1
        conn.execute(
            "UPDATE events SET is_open = ? WHERE id = ?",
            (next_open, event_id),
        )
        conn.commit()

    return {
        "id": event["id"],
        "title": event["title"],
        "is_open": bool(next_open),
    }


@app.delete("/events/{event_id}")
def delete_event(
    event_id: int, _session: SessionInfo = Depends(require_admin_api)
) -> dict:
    with get_connection() as conn:
        cur = conn.execute("DELETE FROM events WHERE id = ?", (event_id,))
        conn.commit()
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Event not found")

    return {"status": "deleted", "id": event_id}


@app.get("/events/{event_id}/registrations")
def list_event_registrations(
    event_id: int, _session: SessionInfo = Depends(require_admin_api)
) -> dict:
    with get_connection() as conn:
        event = conn.execute(
            "SELECT id, title, capacity FROM events WHERE id = ?",
            (event_id,),
        ).fetchone()
        if not event:
            raise HTTPException(status_code=404, detail="Event not found")

        rows = conn.execute(
            """
            SELECT id, full_name, reg_no, email, phone, college, checked_in, checked_in_at, created_at
            FROM registrations
            WHERE event_id = ?
            ORDER BY id ASC
            """,
            (event_id,),
        ).fetchall()

    attendees = [
        {
            "id": r["id"],
            "full_name": r["full_name"],
            "participant_id": r["reg_no"],
            "email": r["email"],
            "phone": r["phone"] or "",
            "college": r["college"] or "",
            "checked_in": r["checked_in"] == 1,
            "checked_in_at": r["checked_in_at"],
            "checked_in_at_ist": format_csv_timestamp(r["checked_in_at"]),
            "registered_at": r["created_at"],
            "registered_at_ist": format_csv_timestamp(r["created_at"]),
        }
        for r in rows
    ]

    return {
        "event_id": event["id"],
        "event_title": event["title"],
        "capacity": event["capacity"],
        "registered_count": len(attendees),
        "checked_in_count": sum(1 for a in attendees if a["checked_in"]),
        "attendees": attendees,
    }


@app.post("/events/{event_id}/register", status_code=201)
def register_for_event(event_id: int, payload: RegistrationCreate) -> dict:
    full_name = payload.full_name.strip()
    email = payload.email.strip().lower()
    phone = payload.phone.strip()
    college = payload.college.strip()
    reg_no = payload.reg_no.strip().upper()

    missing = [
        label
        for label, val in [
            ("Full name", full_name),
            ("Email address", email),
            ("Phone number", phone),
            ("College / Organization", college),
            ("College / Participant ID", reg_no),
        ]
        if not val
    ]
    if missing:
        raise HTTPException(
            status_code=400,
            detail=f"Missing required: {', '.join(missing)}",
        )

    now = utc_now_iso()

    try:
        with get_connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            event = conn.execute(
                "SELECT id, title, capacity, is_open FROM events WHERE id = ?",
                (event_id,),
            ).fetchone()
            if not event:
                conn.rollback()
                raise HTTPException(status_code=404, detail="Event not found.")

            if event["is_open"] != 1:
                conn.rollback()
                raise HTTPException(
                    status_code=409, detail="Registration is closed for this event."
                )

            existing_by_email = conn.execute(
                """
                SELECT id, full_name, reg_no, email, phone, college, ticket_token
                FROM registrations
                WHERE event_id = ? AND LOWER(email) = ?
                """,
                (event_id, email),
            ).fetchone()

            if existing_by_email:
                conn.commit()
                return {
                    "registration_id": existing_by_email["id"],
                    "event_id": event_id,
                    "event_title": event["title"],
                    "full_name": existing_by_email["full_name"],
                    "reg_no": existing_by_email["reg_no"],
                    "college": existing_by_email["college"],
                    "ticket_token": existing_by_email["ticket_token"],
                    "qr_url": f"/tickets/{existing_by_email['ticket_token']}/qr.png",
                }

            same_college_id = conn.execute(
                """
                SELECT id FROM registrations
                WHERE event_id = ? AND reg_no = ? AND LOWER(college) = ?
                """,
                (event_id, reg_no, college.lower()),
            ).fetchone()
            if same_college_id:
                conn.rollback()
                raise HTTPException(
                    status_code=409,
                    detail="This College ID is already registered under this college.",
                )

            count = conn.execute(
                "SELECT COUNT(*) AS cnt FROM registrations WHERE event_id = ?",
                (event_id,),
            ).fetchone()["cnt"]

            if count >= event["capacity"]:
                conn.rollback()
                raise HTTPException(status_code=409, detail="Event capacity reached.")

            db_reg_no = reg_no
            collision = conn.execute(
                "SELECT id FROM registrations WHERE event_id = ? AND reg_no = ?",
                (event_id, db_reg_no),
            ).fetchone()
            if collision:
                db_reg_no = f"{reg_no}-{secrets.token_hex(2).upper()}"

            ticket_token = generate_ticket_token(event_id=event_id, reg_no=db_reg_no)
            cur = conn.execute(
                """
                INSERT INTO registrations (
                    event_id, full_name, reg_no, email, phone, college, ticket_token, checked_in, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)
                """,
                (event_id, full_name, db_reg_no, email, phone, college, ticket_token, now),
            )
            conn.commit()

            return {
                "registration_id": cur.lastrowid,
                "event_id": event_id,
                "event_title": event["title"],
                "full_name": full_name,
                "reg_no": db_reg_no,
                "college": college,
                "ticket_token": ticket_token,
                "qr_url": f"/tickets/{ticket_token}/qr.png",
            }
    except HTTPException:
        raise
    except sqlite3.Error as exc:
        raise HTTPException(status_code=500, detail=f"Database error: {exc}")
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Unexpected error: {exc}")


@app.get("/tickets/{ticket_token}/qr.png")
def get_ticket_qr(ticket_token: str) -> StreamingResponse:
    verified = verify_ticket_token(ticket_token)
    if not verified:
        raise HTTPException(status_code=400, detail="Invalid or tampered ticket token")

    qr = qrcode.QRCode(box_size=8, border=2)
    qr.add_data(ticket_token)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white")

    buf = io.BytesIO()
    img.save(buf, format="PNG")
    buf.seek(0)

    return StreamingResponse(buf, media_type="image/png")


@app.post("/checkin")
def check_in_attendee(
    payload: CheckInRequest, _session: SessionInfo = Depends(require_staff_api)
) -> dict:
    token = payload.ticket_token.strip()
    verified = verify_ticket_token(token)
    if not verified:
        raise HTTPException(status_code=400, detail="Invalid or forged ticket signature")

    now = utc_now_iso()
    conn = get_connection()
    try:
        conn.execute("BEGIN IMMEDIATE;")

        row = conn.execute(
            """
            SELECT r.id, r.event_id, r.full_name, r.reg_no, r.college, r.checked_in, r.checked_in_at, e.title AS event_title
            FROM registrations r
            JOIN events e ON e.id = r.event_id
            WHERE r.ticket_token = ?
            """,
            (token,),
        ).fetchone()

        if not row:
            conn.rollback()
            raise HTTPException(status_code=404, detail="Ticket not found")

        if row["checked_in"] == 1:
            conn.rollback()
            return {
                "status": "already_checked_in",
                "message": "Ticket already used for check-in",
                "full_name": row["full_name"],
                "reg_no": row["reg_no"],
                "college": row["college"] or "",
                "event_title": row["event_title"],
                "checked_in_at": row["checked_in_at"],
            }

        conn.execute(
            "UPDATE registrations SET checked_in = 1, checked_in_at = ? WHERE id = ?",
            (now, row["id"]),
        )
        conn.commit()

        return {
            "status": "checked_in",
            "message": "Check-in successful",
            "full_name": row["full_name"],
            "reg_no": row["reg_no"],
            "college": row["college"] or "",
            "event_title": row["event_title"],
            "checked_in_at": now,
        }
    except HTTPException:
        raise
    except sqlite3.Error as exc:
        conn.rollback()
        raise HTTPException(status_code=500, detail=f"Database error: {exc}")
    except Exception as exc:
        conn.rollback()
        raise HTTPException(status_code=500, detail=f"Check-in failed: {exc}")
    finally:
        conn.close()


@app.get("/events/{event_id}/export.csv")
def export_attendance_csv(
    event_id: int, _session: SessionInfo = Depends(require_admin_api)
) -> Response:
    with get_connection() as conn:
        event = conn.execute(
            "SELECT id, title FROM events WHERE id = ?",
            (event_id,),
        ).fetchone()
        if not event:
            raise HTTPException(status_code=404, detail="Event not found")

        rows = conn.execute(
            """
            SELECT full_name, college, reg_no, email, phone, checked_in, checked_in_at, created_at
            FROM registrations
            WHERE event_id = ?
            ORDER BY id ASC
            """,
            (event_id,),
        ).fetchall()

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        [
            "full_name",
            "college",
            "participant_id",
            "email",
            "phone",
            "checked_in",
            "checked_in_at",
            "registered_at",
        ]
    )

    for r in rows:
        writer.writerow(
            [
                r["full_name"],
                r["college"] or "",
                r["reg_no"],
                r["email"],
                r["phone"] or "",
                "yes" if r["checked_in"] == 1 else "no",
                format_csv_timestamp(r["checked_in_at"]),
                format_csv_timestamp(r["created_at"]),
            ]
        )

    filename = f"event_{event_id}_attendance.csv"
    return Response(
        content=output.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.get("/")
def home_page() -> FileResponse:
    return FileResponse(TEMPLATES_DIR / "register.html")


@app.get("/events")
def list_events() -> list[dict]:
    with get_connection() as conn:
        rows = conn.execute(
            """
            SELECT
                e.id,
                e.title,
                e.capacity,
                e.is_open,
                e.created_at,
                COUNT(r.id) AS registered_count,
                COALESCE(SUM(CASE WHEN r.checked_in = 1 THEN 1 ELSE 0 END), 0) AS checked_in_count
            FROM events e
            LEFT JOIN registrations r ON r.event_id = e.id
            GROUP BY e.id, e.title, e.capacity, e.is_open, e.created_at
            ORDER BY e.id DESC
            """
        ).fetchall()

    return [
        {
            "id": r["id"],
            "title": r["title"],
            "capacity": r["capacity"],
            "is_open": r["is_open"] == 1,
            "created_at": r["created_at"],
            "registered_count": r["registered_count"],
            "checked_in_count": r["checked_in_count"],
        }
        for r in rows
    ]


@app.get("/scan")
def scan_page(auth: SessionInfo | RedirectResponse = Depends(require_staff_page)):
    if isinstance(auth, RedirectResponse):
        return auth
    return FileResponse(TEMPLATES_DIR / "scan.html")


@app.get("/admin")
def admin_page(auth: SessionInfo | RedirectResponse = Depends(require_admin_page)):
    if isinstance(auth, RedirectResponse):
        return auth
    return FileResponse(TEMPLATES_DIR / "admin.html")