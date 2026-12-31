import base64
import binascii
import hashlib
import hmac
import html
import json
import re
import secrets
import threading
import time
import urllib.parse
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional

import requests
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError
from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel

from config import (
    ADDON_WINDOW_MINUTES,
    ADMIN_COOKIE_NAME,
    ADMIN_PASSWORD,
    ADMIN_SESSION_IDLE_MINUTES,
    BASE_URL,
    BRAND_NAME,
    BREVO_API_KEY,
    CANCEL_WINDOW_MINUTES,
    CITY_COOKIE_NAME,
    CUSTOMER_COOKIE_NAME,
    CUSTOMER_OTP_COOLDOWN_SECONDS,
    CUSTOMER_OTP_DAILY_LIMIT,
    CUSTOMER_OTP_EXPIRY_MINUTES,
    CUSTOMER_OTP_MAX_ATTEMPTS,
    CUSTOMER_SESSION_IDLE_MINUTES,
    CUSTOMER_SESSION_MAX_HOURS,
    DATABASE_URL,
    MAX_AD_IMAGE_BYTES,
    MAX_CAT_IMAGE_BYTES,
    MAX_OTP_ATTEMPTS,
    MAX_PRODUCT_IMAGE_BYTES,
    MAX_STORE_IMAGE_BYTES,
    OTP_EXPIRY_MINUTES,
    OWNER_COOKIE_NAME,
    OWNER_SESSION_IDLE_MINUTES,
    RESERVED_SLUGS,
    SENDER_EMAIL,
    SENDER_NAME,
    SESSION_MAX_HOURS,
    SESSION_TOUCH_INTERVAL_SECONDS,
    TELEGRAM_BOT_TOKEN,
    TELEGRAM_CHAT_ID,
)
from database import get_db, init_db


# ==========================================
# APP STARTUP, STATIC FILES & TEMPLATES
# ==========================================
@asynccontextmanager
async def lifespan(app: FastAPI):
    if DATABASE_URL:
        init_db()
    yield


app = FastAPI(title=f"{BRAND_NAME} API", lifespan=lifespan)
app.mount("/static", StaticFiles(directory="static"), name="static")
templates = Jinja2Templates(directory="templates")

ALLOWED_IMAGE_MIMES = {"image/jpeg", "image/png", "image/webp"}
VALID_BLOOD_GROUPS = {"O+", "O-", "A+", "A-", "B+", "B-", "AB+", "AB-"}
EDITABLE_SETTINGS_KEYS = {
    "brand_name",
    "brand_logo_url",
    "hero_bg_style",
    "hero_bg_image_url",
    "support_email",
    "support_mobile",
    "show_support_mobile",
    "admin_order_email",
    "admin_order_whatsapp",
    "blood_expiry_hours",
    "ad_slider_interval_sec",
    "cancel_window_minutes",
    "addon_window_minutes",
    "customer_cart_caption",
    "shopkeeper_caption",
    "admin_support_text",
}

DEFAULT_HERO_BG_STYLE = "linear-gradient(135deg, #4C0519 0%, #881337 45%, #B45309 100%)"

# Lightweight in-memory rate limiter (pruned automatically)
_rate_buckets: Dict[str, deque] = defaultdict(deque)
_rate_lock = threading.Lock()
_last_rate_prune = 0.0


# ==========================================
# SECURITY HEADERS & CSRF PROTECTION
# ==========================================
def _is_https_request(request: Request) -> bool:
    proto = (request.headers.get("x-forwarded-proto") or "").split(",")[0].strip().lower()
    return proto == "https" or request.url.scheme == "https" or BASE_URL.startswith("https://")


def _allowed_hosts(request: Request) -> set:
    hosts = set()
    for h in (
        request.headers.get("host", ""),
        request.headers.get("x-forwarded-host", "").split(",")[0].strip(),
        urllib.parse.urlparse(BASE_URL).netloc,
    ):
        if h:
            hosts.add(h.lower())
    return hosts


@app.middleware("http")
async def security_middleware(request: Request, call_next):
    # CSRF origin check for browser state-changing API requests
    if request.method in ("POST", "PUT", "PATCH", "DELETE") and request.url.path.startswith("/api/"):
        origin = request.headers.get("origin") or ""
        referer = request.headers.get("referer") or ""
        check_url = origin or referer
        if check_url:
            src_host = urllib.parse.urlparse(check_url).netloc.lower()
            if src_host and src_host not in _allowed_hosts(request):
                return PlainTextResponse("Cross-origin request blocked.", status_code=403)

    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; img-src 'self' data: blob: https:; "
        "style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; "
        "connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
    )
    return response


def _client_ip(request: Request) -> str:
    xff = request.headers.get("x-forwarded-for", "")
    if xff:
        return xff.split(",")[0].strip()[:64]
    return (request.client.host if request.client else "unknown")[:64]


def check_rate_limit(request: Request, bucket: str, max_hits: int, window_seconds: int):
    global _last_rate_prune
    now = time.monotonic()
    key = f"{bucket}:{_client_ip(request)}"
    with _rate_lock:
        if now - _last_rate_prune > 300:
            stale_keys = [k for k, dq in _rate_buckets.items() if not dq or now - dq[-1] > 3600]
            for k in stale_keys:
                del _rate_buckets[k]
            _last_rate_prune = now

        dq = _rate_buckets[key]
        while dq and now - dq[0] > window_seconds:
            dq.popleft()
        if len(dq) >= max_hits:
            raise HTTPException(
                status_code=429,
                detail="Too many attempts. Please wait a moment and try again.",
            )
        dq.append(now)


# ==========================================
# HASHING, SESSIONS & VALIDATORS
# ==========================================
def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def sha256_hex(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def hash_secret(secret_text: str) -> str:
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", secret_text.encode("utf-8"), salt.encode("utf-8"), 150000)
    return f"{salt}${dk.hex()}"


def verify_secret(secret_text: str, stored_hash: str) -> bool:
    if not stored_hash or "$" not in stored_hash:
        return False
    try:
        salt, hex_hash = stored_hash.split("$", 1)
        dk = hashlib.pbkdf2_hmac("sha256", secret_text.encode("utf-8"), salt.encode("utf-8"), 150000)
        return hmac.compare_digest(dk.hex(), hex_hash)
    except Exception:
        return False


_argon2_hasher = PasswordHasher()


def hash_argon2(raw: str) -> str:
    return _argon2_hasher.hash(raw)


def verify_argon2(raw: str, stored_hash: str) -> bool:
    if not stored_hash or not raw:
        return False
    try:
        return _argon2_hasher.verify(stored_hash, raw)
    except (VerifyMismatchError, InvalidHashError, Exception):
        return False


_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _normalize_email(raw: Optional[str]) -> str:
    email = (raw or "").strip().lower()
    if not email or len(email) > 254 or not _EMAIL_RE.match(email):
        raise HTTPException(status_code=400, detail="Please enter a valid email address.")
    return email


def _validate_strong_password(password: str):
    if not password or len(password) < 8:
        raise HTTPException(status_code=400, detail="Password must be at least 8 characters.")
    if not re.search(r"[A-Z]", password):
        raise HTTPException(status_code=400, detail="Password must contain at least one uppercase letter.")
    if not re.search(r"[a-z]", password):
        raise HTTPException(status_code=400, detail="Password must contain at least one lowercase letter.")
    if not re.search(r"\d", password):
        raise HTTPException(status_code=400, detail="Password must contain at least one number.")


def _extract_first_name(full_name: str) -> str:
    parts = (full_name or "").strip().split()
    return parts[0] if parts else "Customer"


def _parse_saved_addresses(raw) -> List[str]:
    if isinstance(raw, list):
        return [str(x).strip() for x in raw if str(x).strip()]
    if isinstance(raw, str) and raw.strip():
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, list):
                return [str(x).strip() for x in parsed if str(x).strip()]
        except Exception:
            pass
    return []


def _serialize_user(user: dict) -> dict:
    return {
        "id": user["id"],
        "full_name": user["full_name"],
        "first_name": _extract_first_name(user["full_name"]),
        "mobile": user["mobile"],
        "email": user["email"],
        "email_verified": bool(user.get("email_verified", False)),
        "saved_addresses": _parse_saved_addresses(user.get("saved_addresses")),
    }


def _append_saved_address(cur, user_id: int, address: str):
    addr = (address or "").strip()
    if len(addr) < 4:
        return
    cur.execute("SELECT saved_addresses FROM users WHERE id = %s;", (user_id,))
    row = cur.fetchone()
    if not row:
        return
    addrs = _parse_saved_addresses(row.get("saved_addresses"))
    lowered = {a.lower() for a in addrs}
    if addr.lower() not in lowered:
        addrs.insert(0, addr)
        addrs = addrs[:5]
        cur.execute(
            "UPDATE users SET saved_addresses = %s::jsonb, updated_at = NOW() WHERE id = %s;",
            (json.dumps(addrs), user_id),
        )


def _create_customer_session(cur, user_id: int) -> str:
    cur.execute("DELETE FROM user_sessions WHERE expires_at <= NOW();")
    raw_token = secrets.token_urlsafe(32)
    token_hash = sha256_hex(raw_token)
    expires_at = utcnow() + timedelta(hours=CUSTOMER_SESSION_MAX_HOURS)
    cur.execute(
        """
        INSERT INTO user_sessions (token_hash, role, user_id, last_active_at, expires_at)
        VALUES (%s, 'customer', %s, NOW(), %s);
        """,
        (token_hash, user_id, expires_at),
    )
    return raw_token


def _set_customer_session_cookie(response: Response, request: Request, raw_token: str):
    response.set_cookie(
        key=CUSTOMER_COOKIE_NAME,
        value=raw_token,
        httponly=True,
        secure=_is_https_request(request),
        samesite="lax",
        max_age=CUSTOMER_SESSION_MAX_HOURS * 3600,
        path="/",
    )


def _get_optional_customer(request: Request, cur, conn=None) -> Optional[dict]:
    raw_token = request.cookies.get(CUSTOMER_COOKIE_NAME, "").strip()
    if not raw_token:
        return None
    token_hash = sha256_hex(raw_token)
    cur.execute(
        """
        SELECT s.token_hash, s.user_id, s.expires_at,
               EXTRACT(EPOCH FROM (NOW() - s.last_active_at)) AS idle_secs,
               u.id, u.full_name, u.mobile, u.email, u.email_verified, u.saved_addresses
        FROM user_sessions s
        JOIN users u ON u.id = s.user_id
        WHERE s.token_hash = %s AND s.role = 'customer';
        """,
        (token_hash,),
    )
    row = cur.fetchone()
    if not row:
        return None
    if row["expires_at"] <= utcnow() or float(row["idle_secs"] or 0) >= CUSTOMER_SESSION_IDLE_MINUTES * 60:
        cur.execute("DELETE FROM user_sessions WHERE token_hash = %s;", (token_hash,))
        if conn:
            conn.commit()
        return None
    if float(row["idle_secs"] or 0) >= SESSION_TOUCH_INTERVAL_SECONDS:
        cur.execute("UPDATE user_sessions SET last_active_at = NOW() WHERE token_hash = %s;", (token_hash,))
        if conn:
            conn.commit()
    return row


def _require_customer(request: Request, cur, conn=None) -> dict:
    user = _get_optional_customer(request, cur, conn)
    if not user:
        raise HTTPException(status_code=401, detail="Please sign in to continue.")
    return user


def _create_customer_otp(
    cur,
    user_id: Optional[int],
    email: str,
    purpose: str,
    pending_order_id: Optional[int] = None,
) -> tuple:
    # Enforce cooldown (30s)
    cur.execute(
        """
        SELECT EXTRACT(EPOCH FROM (NOW() - created_at)) AS age_secs
        FROM email_otps
        WHERE LOWER(email) = %s AND purpose = %s
        ORDER BY created_at DESC
        LIMIT 1;
        """,
        (email, purpose),
    )
    latest = cur.fetchone()
    if latest is not None:
        age = float(latest["age_secs"] or 0)
        if age < CUSTOMER_OTP_COOLDOWN_SECONDS:
            wait = max(1, int(CUSTOMER_OTP_COOLDOWN_SECONDS - age))
            raise HTTPException(
                status_code=429,
                detail=f"Please wait {wait}s before requesting another OTP.",
            )

    # Enforce 3-per-24h cap
    cur.execute(
        """
        SELECT COUNT(*) AS cnt
        FROM email_otps
        WHERE LOWER(email) = %s AND purpose = %s
          AND created_at > NOW() - INTERVAL '24 hours';
        """,
        (email, purpose),
    )
    if int(cur.fetchone()["cnt"] or 0) >= CUSTOMER_OTP_DAILY_LIMIT:
        raise HTTPException(
            status_code=429,
            detail="Daily OTP limit reached (3 per 24 hours). Please try again later.",
        )

    # Expire prior unconsumed OTPs for this email & purpose
    cur.execute(
        """
        UPDATE email_otps
        SET consumed_at = NOW()
        WHERE LOWER(email) = %s AND purpose = %s AND consumed_at IS NULL;
        """,
        (email, purpose),
    )

    otp = f"{secrets.randbelow(900000) + 100000}"
    expires_at = utcnow() + timedelta(minutes=CUSTOMER_OTP_EXPIRY_MINUTES)
    cur.execute(
        """
        INSERT INTO email_otps (user_id, email, purpose, otp_hash, pending_order_id, attempts, expires_at)
        VALUES (%s, %s, %s, %s, %s, 0, %s);
        """,
        (user_id, email, purpose, hash_argon2(otp), pending_order_id, expires_at),
    )
    return otp, expires_at


def _send_customer_otp_email(email: str, otp: str, purpose: str, brand: str, order_id: Optional[int] = None) -> bool:
    if purpose == "forgot_password":
        subject = f"[{brand}] Password Reset OTP: {otp}"
        heading = "Password Reset Verification"
        desc = "Use this 6-digit code to reset your password."
    else:
        subject = f"[{brand}] Verify Your Account OTP: {otp}"
        heading = "Verify Your Email Address"
        desc = (
            f"Your Order #{order_id} is placed! Enter this 6-digit code to verify your email and link Order #{order_id} to your account."
            if order_id
            else "Enter this 6-digit code to verify your email address."
        )
    html_body = (
        f"<h2>{html.escape(brand)} — {html.escape(heading)}</h2>"
        f"<p>{html.escape(desc)}</p>"
        f"<p style='font-size:28px;font-weight:800;letter-spacing:6px;margin:16px 0;'>{otp}</p>"
        f"<p style='color:#666;font-size:13px;'>This code expires in {CUSTOMER_OTP_EXPIRY_MINUTES} minutes. If you didn't request this, you can safely ignore this email.</p>"
    )
    return send_email(email, subject, html_body, sender_name=brand)


def _link_single_order_if_valid(
    cur,
    user_id: int,
    order_id: Optional[int],
    order_token: Optional[str],
    required_pending_order_id: Optional[int] = None,
) -> Optional[int]:
    if not order_id or not order_token:
        return None
    if required_pending_order_id is not None and int(order_id) != int(required_pending_order_id):
        return None
    cur.execute(
        "SELECT id, user_id, order_token_hash, customer_address FROM orders WHERE id = %s;",
        (int(order_id),),
    )
    ord_row = cur.fetchone()
    if not ord_row or not ord_row["order_token_hash"]:
        return None
    if not hmac.compare_digest(sha256_hex(order_token.strip()), ord_row["order_token_hash"]):
        return None
    if ord_row["user_id"] is not None:
        return int(ord_row["id"]) if int(ord_row["user_id"]) == int(user_id) else None
    cur.execute("UPDATE orders SET user_id = %s WHERE id = %s AND user_id IS NULL;", (user_id, ord_row["id"]))
    _append_saved_address(cur, user_id, ord_row.get("customer_address") or "")
    return int(ord_row["id"])


def create_db_session(cur, role: str, store_id: Optional[int] = None) -> str:
    cur.execute("DELETE FROM user_sessions WHERE expires_at <= NOW();")
    raw_token = secrets.token_urlsafe(32)
    token_hash = sha256_hex(raw_token)
    expires_at = utcnow() + timedelta(hours=SESSION_MAX_HOURS)
    cur.execute(
        """
        INSERT INTO user_sessions (token_hash, role, store_id, last_active_at, expires_at)
        VALUES (%s, %s, %s, NOW(), %s);
        """,
        (token_hash, role, store_id, expires_at),
    )
    return raw_token


def _set_session_cookie(response: Response, request: Request, name: str, raw_token: str):
    response.set_cookie(
        key=name,
        value=raw_token,
        httponly=True,
        secure=_is_https_request(request),
        samesite="lax",
        max_age=SESSION_MAX_HOURS * 3600,
        path="/",
    )


def _clear_session_cookie(response: Response, request: Request, name: str):
    response.delete_cookie(
        key=name,
        httponly=True,
        secure=_is_https_request(request),
        samesite="lax",
        path="/",
    )


def _validate_cookie_session(request: Request, cookie_name: str, expected_role: str, idle_minutes: int) -> dict:
    raw_token = request.cookies.get(cookie_name, "").strip()
    if not raw_token:
        raise HTTPException(status_code=401, detail="Login required.")

    token_hash = sha256_hex(raw_token)
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            """
            SELECT token_hash, role, store_id, last_active_at, expires_at,
                   EXTRACT(EPOCH FROM (NOW() - last_active_at)) AS idle_secs
            FROM user_sessions
            WHERE token_hash = %s AND role = %s;
            """,
            (token_hash, expected_role),
        )
        sess = cur.fetchone()
        if not sess:
            raise HTTPException(status_code=401, detail="Invalid or expired session. Please log in again.")

        now = utcnow()
        if sess["expires_at"] <= now or float(sess["idle_secs"] or 0) >= idle_minutes * 60:
            cur.execute("DELETE FROM user_sessions WHERE token_hash = %s;", (token_hash,))
            conn.commit()
            raise HTTPException(
                status_code=401,
                detail=f"Logged out after {idle_minutes} minutes of inactivity. Please log in again.",
            )

        if expected_role == "owner":
            cur.execute(
                "SELECT status, is_hidden FROM stores WHERE id = %s;",
                (sess["store_id"],),
            )
            st = cur.fetchone()
            if not st or st["status"] != "approved" or st["is_hidden"]:
                cur.execute("DELETE FROM user_sessions WHERE token_hash = %s;", (token_hash,))
                conn.commit()
                raise HTTPException(status_code=403, detail="Store is not active. Please contact Admin.")

        # Throttled touch to reduce Neon DB writes
        if float(sess["idle_secs"] or 0) >= SESSION_TOUCH_INTERVAL_SECONDS:
            cur.execute("UPDATE user_sessions SET last_active_at = NOW() WHERE token_hash = %s;", (token_hash,))
            conn.commit()

        return sess
    finally:
        cur.close()
        conn.close()


def require_admin(request: Request) -> bool:
    _validate_cookie_session(request, ADMIN_COOKIE_NAME, "admin", ADMIN_SESSION_IDLE_MINUTES)
    return True


def require_owner(request: Request) -> int:
    sess = _validate_cookie_session(request, OWNER_COOKIE_NAME, "owner", OWNER_SESSION_IDLE_MINUTES)
    return int(sess["store_id"])


def _clean_slug(raw: str) -> str:
    slug = re.sub(r"[^a-z0-9-]+", "", (raw or "").strip().lower().replace(" ", "-"))
    slug = re.sub(r"-{2,}", "-", slug).strip("-")
    if len(slug) < 2 or len(slug) > 40:
        raise HTTPException(status_code=400, detail="URL slug must be 2 to 40 letters/numbers (e.g. nammapnr).")
    if slug in RESERVED_SLUGS:
        raise HTTPException(status_code=400, detail=f"'{slug}' is a reserved word. Choose a different slug.")
    return slug


def _clean_mobile(raw: str, label: str = "Mobile number") -> str:
    digits = re.sub(r"\D+", "", raw or "")
    if len(digits) == 12 and digits.startswith("91"):
        digits = digits[2:]
    elif len(digits) == 11 and digits.startswith("0"):
        digits = digits[1:]
    if len(digits) < 10 or len(digits) > 15:
        raise HTTPException(status_code=400, detail=f"Enter a valid {label}.")
    return digits


def _wa_digits(raw: str) -> str:
    digits = re.sub(r"\D+", "", raw or "")
    if not digits:
        return ""
    if len(digits) == 10:
        return "91" + digits
    if len(digits) == 11 and digits.startswith("0"):
        return "91" + digits[1:]
    return digits


def _wa_link(mobile: str, message: str) -> str:
    phone = _wa_digits(mobile)
    if not phone:
        return ""
    return f"https://wa.me/{phone}?text={urllib.parse.quote(message, safe='')}"


def _clean_optional_url(raw: Optional[str]) -> str:
    val = (raw or "").strip()
    if not val:
        return ""
    if not val.startswith(("https://", "http://", "/")):
        raise HTTPException(status_code=400, detail="Image URL must start with https:// or http://")
    return val


def _clean_brand_logo(raw: Optional[str]) -> str:
    value = (raw or "").strip()
    if not value:
        return ""
    if not value.startswith("data:"):
        return _clean_optional_url(value)

    match = re.fullmatch(r"data:(image/(?:jpeg|png|webp|gif));base64,([A-Za-z0-9+/]+={0,2})", value)
    if not match:
        raise HTTPException(status_code=400, detail="Brand logo must be a JPEG, PNG, WebP, or GIF image.")
    mime, encoded = match.groups()
    try:
        image_bytes = base64.b64decode(encoded, validate=True)
    except (ValueError, binascii.Error):
        raise HTTPException(status_code=400, detail="Brand logo image data is invalid.")
    if not image_bytes or len(image_bytes) > 500 * 1024:
        raise HTTPException(status_code=400, detail="Brand logo image must be under 500 KB.")

    signatures = {
        "image/jpeg": image_bytes.startswith(b"\xff\xd8\xff"),
        "image/png": image_bytes.startswith(b"\x89PNG\r\n\x1a\n"),
        "image/webp": len(image_bytes) >= 12 and image_bytes[:4] == b"RIFF" and image_bytes[8:12] == b"WEBP",
        "image/gif": image_bytes.startswith((b"GIF87a", b"GIF89a")),
    }
    if not signatures[mime]:
        raise HTTPException(status_code=400, detail="Brand logo data does not match its image format.")
    return value


def _clean_color_or_gradient(raw: Optional[str], default: str = "#FDE68A", label: str = "Color / gradient") -> str:
    value = (raw or "").strip()
    if not value:
        return default
    if len(value) > 240:
        raise HTTPException(status_code=400, detail=f"{label} is too long.")
    if re.fullmatch(r"#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{4}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})", value):
        return value
    if re.fullmatch(r"rgba?\(\s*\d{1,3}\s*,\s*\d{1,3}\s*,\s*\d{1,3}(?:\s*,\s*(?:0|1|0?\.\d+))?\s*\)", value, re.I):
        return value
    lower = value.lower()
    if lower.startswith("linear-gradient(") and value.endswith(")"):
        if any(bad in lower for bad in ("url(", "expression(", "javascript:", ";", "{", "}", "<", ">", '"', "'", "\\")):
            raise HTTPException(status_code=400, detail=f"{label} contains unsupported syntax.")
        if not re.fullmatch(r"[a-zA-Z0-9\s,#%.()\-+]+", value):
            raise HTTPException(status_code=400, detail=f"{label} must be a valid hex color, rgb/rgba, or CSS linear-gradient.")
        depth = 0
        for ch in value:
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth < 0:
                    raise HTTPException(status_code=400, detail=f"{label} has invalid parentheses.")
        if depth != 0:
            raise HTTPException(status_code=400, detail=f"{label} has invalid parentheses.")
        return value
    raise HTTPException(status_code=400, detail=f"{label} must be a hex color (e.g. #FDE68A), rgb/rgba, or linear-gradient(...).")


MAX_HERO_BG_BYTES = 500 * 1024


def _decode_media_with_gif(image_base64: str, image_mime: Optional[str], max_bytes: int, label: str):
    raw_input = (image_base64 or "").strip()
    mime = (image_mime or "").strip().lower()
    if raw_input.startswith("data:") and ";base64," in raw_input:
        header, b64_part = raw_input.split(";base64,", 1)
        mime = header[5:].split(";", 1)[0].strip().lower()
    else:
        b64_part = raw_input

    allowed = {"image/jpeg", "image/png", "image/webp", "image/gif"}
    if mime not in allowed:
        raise HTTPException(status_code=400, detail=f"{label}: only JPEG, PNG, WebP, or GIF images are allowed.")
    if len(b64_part) > int(max_bytes * 1.45) + 1000:
        raise HTTPException(status_code=400, detail=f"{label} is too large (max {max_bytes // 1024} KB).")
    try:
        img_bytes = base64.b64decode(b64_part, validate=True)
    except Exception:
        raise HTTPException(status_code=400, detail=f"{label}: invalid image data.")
    if not img_bytes or len(img_bytes) > max_bytes:
        raise HTTPException(status_code=400, detail=f"{label} must be under {max_bytes // 1024} KB.")

    valid_sig = (
        (mime == "image/jpeg" and img_bytes.startswith(b"\xff\xd8\xff"))
        or (mime == "image/png" and img_bytes.startswith(b"\x89PNG\r\n\x1a\n"))
        or (mime == "image/webp" and len(img_bytes) >= 12 and img_bytes[:4] == b"RIFF" and img_bytes[8:12] == b"WEBP")
        or (mime == "image/gif" and img_bytes.startswith((b"GIF87a", b"GIF89a")))
    )
    if not valid_sig:
        raise HTTPException(status_code=400, detail=f"{label}: file does not match a valid JPEG, PNG, WebP, or GIF image.")
    return img_bytes, mime


def _resolve_hero_bg_info(cur, settings: Dict[str, str]):
    cur.execute(
        "SELECT (image_data IS NOT NULL) AS has_image, image_version FROM site_media WHERE key = 'hero_bg' LIMIT 1;"
    )
    row = cur.fetchone()
    if row and row["has_image"]:
        return f"/api/public/media/hero_bg?v={row['image_version'] or 1}", True
    return (settings.get("hero_bg_image_url") or "").strip(), False


def _decode_image(image_base64: str, image_mime: Optional[str], max_bytes: int, label: str):
    raw_input = (image_base64 or "").strip()
    mime = (image_mime or "").strip().lower()

    if raw_input.startswith("data:") and ";base64," in raw_input:
        header, b64_part = raw_input.split(";base64,", 1)
        mime = header[5:].split(";", 1)[0].strip().lower()
    else:
        b64_part = raw_input

    if mime not in ALLOWED_IMAGE_MIMES:
        raise HTTPException(status_code=400, detail=f"{label}: only JPEG, PNG, or WebP images are allowed.")

    if len(b64_part) > int(max_bytes * 1.45) + 1000:
        raise HTTPException(status_code=400, detail=f"{label} is too large (max {max_bytes // 1024} KB).")

    try:
        img_bytes = base64.b64decode(b64_part, validate=True)
    except Exception:
        raise HTTPException(status_code=400, detail=f"{label}: invalid image data.")

    if not img_bytes or len(img_bytes) > max_bytes:
        raise HTTPException(status_code=400, detail=f"{label} must be under {max_bytes // 1024} KB after compression.")

    valid_sig = (
        (mime == "image/jpeg" and img_bytes.startswith(b"\xff\xd8\xff"))
        or (mime == "image/png" and img_bytes.startswith(b"\x89PNG\r\n\x1a\n"))
        or (mime == "image/webp" and len(img_bytes) >= 12 and img_bytes[:4] == b"RIFF" and img_bytes[8:12] == b"WEBP")
    )
    if not valid_sig:
        raise HTTPException(status_code=400, detail=f"{label}: file does not match a valid JPEG, PNG, or WebP image.")

    return img_bytes, mime


def _get_settings(cur) -> Dict[str, str]:
    cur.execute("SELECT key, value FROM site_settings;")
    return {row["key"]: row["value"] for row in cur.fetchall()}


def _brand_name(settings: Dict[str, str]) -> str:
    return (settings.get("brand_name") or BRAND_NAME).strip() or BRAND_NAME


def _public_settings(settings: Dict[str, str], hero_bg_image_url: str = "") -> Dict[str, str]:
    show_mob = str(settings.get("show_support_mobile", "true")).lower() == "true"
    return {
        "brand_name": _brand_name(settings),
        "brand_logo_url": settings.get("brand_logo_url", ""),
        "hero_bg_style": settings.get("hero_bg_style", DEFAULT_HERO_BG_STYLE) or DEFAULT_HERO_BG_STYLE,
        "hero_bg_image_url": hero_bg_image_url,
        "support_email": settings.get("support_email", ""),
        "support_mobile": settings.get("support_mobile", "") if show_mob else "",
        "show_support_mobile": "true" if show_mob else "false",
        "ad_slider_interval_sec": settings.get("ad_slider_interval_sec", "6"),
        "cancel_window_minutes": settings.get("cancel_window_minutes", str(CANCEL_WINDOW_MINUTES)),
        "addon_window_minutes": settings.get("addon_window_minutes", str(ADDON_WINDOW_MINUTES)),
        "customer_cart_caption": settings.get("customer_cart_caption", ""),
    }


def _int_setting(settings: Dict[str, str], key: str, default: int, min_val: int = 1, max_val: int = 9999) -> int:
    try:
        v = int(settings.get(key, str(default)))
        return max(min_val, min(max_val, v))
    except Exception:
        return default


def _img_ver_url(kind: str, row_id: int, version: int) -> str:
    return f"/api/public/{kind}/{row_id}/image?v={version or 1}"


def _fmt_price(val: float) -> str:
    return f"{val:.0f}" if abs(val - round(val)) < 0.005 else f"{val:.2f}"


# ==========================================
# EMAIL (BREVO) & MINIMAL TELEGRAM HELPERS
# ==========================================
def send_email(to_email: str, subject: str, html_content: str, sender_name: Optional[str] = None) -> bool:
    if not to_email:
        return False
    display_name = (sender_name or SENDER_NAME or BRAND_NAME).strip()

    if not BREVO_API_KEY:
        print("\n" + "=" * 55)
        print(f"[TEST EMAIL] FROM: {display_name} <{SENDER_EMAIL or 'test'}> -> TO: {to_email}")
        print(f"SUBJECT: {subject}")
        print("=" * 55 + "\n")
        return True

    try:
        res = requests.post(
            "https://api.brevo.com/v3/smtp/email",
            headers={"api-key": BREVO_API_KEY, "Content-Type": "application/json"},
            json={
                "sender": {"name": display_name, "email": SENDER_EMAIL},
                "to": [{"email": to_email}],
                "subject": subject,
                "htmlContent": html_content,
            },
            timeout=10,
        )
        if res.status_code not in (200, 201, 202):
            print(f"[BREVO ERROR] {res.status_code}: {res.text}")
            return False
        return True
    except Exception as e:
        print(f"[EMAIL EXCEPTION] {e}")
        return False


def send_telegram_ping(text: str):
    """Outbound-only minimal notification. Never sends customer mobile, address, or secret codes."""
    if not TELEGRAM_BOT_TOKEN or not TELEGRAM_CHAT_ID:
        return
    try:
        requests.post(
            f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage",
            json={"chat_id": TELEGRAM_CHAT_ID, "text": text, "disable_web_page_preview": True},
            timeout=5,
        )
    except Exception as e:
        print(f"[TELEGRAM EXCEPTION] {e}")


def _bilingual_item(item: dict) -> str:
    en = (item.get("name_en") or "").strip()
    ta = (item.get("name_ta") or "").strip()
    return f"{en} / {ta}" if ta else en


def _build_order_wa_drafts(order: dict, items: List[dict], owner_mobile: str, admin_wa: str) -> dict:
    oid = order["id"]
    store_name = order.get("store_name") or order.get("store_name_snapshot") or "Store"
    city_name = order.get("location_name") or order.get("location_name_snapshot") or ""
    cust_name = order.get("customer_name") or ""
    cust_mobile = order.get("customer_mobile") or ""
    cust_addr = order.get("customer_address") or ""
    subtotal = float(order.get("subtotal") or 0)
    fee = float(order.get("delivery_fee") or 0)
    total = float(order.get("total_amount") or 0)

    item_lines = [
        f"☐ {_bilingual_item(i)} ({i.get('unit', '')}) x {i['qty']} = ₹{_fmt_price(float(i['line_total']))}"
        for i in items
    ]
    owner_order_msg = (
        f"New Order #{oid} — {store_name}" + (f" ({city_name})" if city_name else "") + "\n"
        f"Customer: {cust_name}\n"
        f"Mobile: {cust_mobile}\n"
        f"Address: {cust_addr}\n\n"
        f"Items:\n" + "\n".join(item_lines) + "\n\n"
        f"Subtotal: ₹{_fmt_price(subtotal)}\n"
        f"Delivery Fee: ₹{_fmt_price(fee)}\n"
        f"Total Cash to Collect: ₹{_fmt_price(total)}"
    )

    cust_delivered_msg = (
        f"Hello {cust_name}, your Order #{oid} from {store_name}"
        + (f" ({city_name})" if city_name else "")
        + f" has been delivered! / டெலிவரி செய்யப்பட்டது.\n"
        + f"Total: ₹{_fmt_price(total)}\nThank you for ordering with {BRAND_NAME}. / நன்றி."
    )

    owner_notify_admin_msg = (
        f"Order #{oid} from {store_name}"
        + (f" ({city_name})" if city_name else "")
        + f" — Delivered ✓\nTotal: ₹{_fmt_price(total)}"
    )

    owner_cancel_msg = (
        f"ORDER CANCELED / ரத்து — #{oid}\n"
        f"Store: {store_name}" + (f" ({city_name})" if city_name else "") + "\n"
        f"Please DO NOT prepare or deliver this order. / இந்த ஆர்டரை தயார் செய்யவோ டெலிவரி செய்யவோ வேண்டாம்.\n"
        f"Customer: {cust_name}\n"
        f"Status: CANCELED / ரத்து by customer"
    )

    cust_cancel_msg = (
        f"Hello {cust_name}, your Order #{oid} from {store_name}"
        + (f" ({city_name})" if city_name else "")
        + f" has been CANCELED / ரத்து செய்யப்பட்டது.\n"
        + f"Thank you for ordering with {BRAND_NAME}. / ஆர்டர் செய்ததற்கு நன்றி."
    )

    return {
        "wa_owner_url": _wa_link(owner_mobile, owner_order_msg),
        "wa_customer_delivered_url": _wa_link(cust_mobile, cust_delivered_msg),
        "wa_owner_notify_admin_url": _wa_link(admin_wa, owner_notify_admin_msg),
        "wa_owner_cancel_url": _wa_link(owner_mobile, owner_cancel_msg),
        "wa_customer_cancel_url": _wa_link(cust_mobile, cust_cancel_msg),
    }


def _build_addon_wa_owner_url(order: dict, new_items: List[dict], batch_no: int, extra_subtotal: float, new_total: float, owner_mobile: str) -> str:
    store_name = order.get("store_name") or order.get("store_name_snapshot") or "Store"
    city_name = order.get("location_name") or order.get("location_name_snapshot") or ""
    lines = [
        f"☐ {_bilingual_item(i)} ({i.get('unit', '')}) x {i['qty']} = ₹{_fmt_price(float(i['line_total']))}"
        for i in new_items
    ]
    msg = (
        f"EXTRA ITEMS ADDED — Order #{order['id']} (Add-on #{batch_no})\n"
        f"Store: {store_name}" + (f" ({city_name})" if city_name else "") + "\n"
        f"Please ADD only these items to Order #{order['id']}:\n"
        + "\n".join(lines)
        + f"\n\nExtra Amount: ₹{_fmt_price(extra_subtotal)} (No extra delivery fee)\n"
        f"NEW Total Cash to Collect: ₹{_fmt_price(new_total)}"
    )
    return _wa_link(owner_mobile, msg)


def _fetch_order_items_map(cur, order_ids: List[int]) -> Dict[int, List[dict]]:
    if not order_ids:
        return {}
    cur.execute(
        """
        SELECT id, order_id, batch_no, name_en, name_ta, unit, qty, unit_price, line_total
        FROM order_items
        WHERE order_id = ANY(%s)
        ORDER BY batch_no ASC, id ASC;
        """,
        (order_ids,),
    )
    grouped: Dict[int, List[dict]] = defaultdict(list)
    for row in cur.fetchall():
        grouped[row["order_id"]].append(
            {
                "id": row["id"],
                "batch_no": row["batch_no"],
                "name_en": row["name_en"],
                "name_ta": row["name_ta"] or "",
                "unit": row["unit"] or "",
                "qty": row["qty"],
                "unit_price": float(row["unit_price"]),
                "line_total": float(row["line_total"]),
            }
        )
    return grouped


def _send_new_order_notifications(settings: dict, store: dict, city_name: str, order: dict, items: List[dict]):
    brand = _brand_name(settings)
    admin_email = (settings.get("admin_order_email") or SENDER_EMAIL).strip()
    admin_wa = (settings.get("admin_order_whatsapp") or settings.get("support_mobile") or "").strip()
    drafts = _build_order_wa_drafts(order, items, store["mobile"], admin_wa)

    rows_html = "".join(
        f"<tr><td style='padding:7px;border-bottom:1px solid #eee;'>{html.escape(_bilingual_item(i))} ({html.escape(i['unit'])})</td>"
        f"<td style='padding:7px;border-bottom:1px solid #eee;text-align:center;'>{i['qty']}</td>"
        f"<td style='padding:7px;border-bottom:1px solid #eee;text-align:right;'>₹{_fmt_price(float(i['line_total']))}</td></tr>"
        for i in items
    )
    esc = html.escape
    subject = f"[{brand} • {city_name}] New Order #{order['id']} — {store['store_name']} (₹{_fmt_price(float(order['total_amount']))})"

    discount_val = float(order.get("delivery_discount") or 0)
    discount_line = (
        f"<p style='text-align:right;margin:3px 0;color:#15803d;'>Delivery Fee Discount: <b>-₹{_fmt_price(discount_val)}</b></p>"
        if discount_val > 0
        else ""
    )

    common_details = f"""
        <p style="line-height:1.6;">
            <b>City:</b> {esc(city_name)}<br>
            <b>Store:</b> {esc(store['store_name'])}<br>
            <b>Customer:</b> {esc(order['customer_name'])}<br>
            <b>Mobile:</b> {esc(order['customer_mobile'])}<br>
            <b>Address:</b> {esc(order['customer_address'])}
        </p>
        <table style="width:100%;border-collapse:collapse;margin:12px 0;">
            <thead><tr style="background:#f3f4f6;">
                <th style="padding:7px;text-align:left;">Item</th>
                <th style="padding:7px;text-align:center;">Qty</th>
                <th style="padding:7px;text-align:right;">Price</th>
            </tr></thead>
            <tbody>{rows_html}</tbody>
        </table>
        <p style="text-align:right;margin:3px 0;">Subtotal: <b>₹{_fmt_price(float(order['subtotal']))}</b></p>
        <p style="text-align:right;margin:3px 0;">Delivery Fee: <b>₹{_fmt_price(float(order['delivery_fee']))}</b></p>
        {discount_line}
        <p style="text-align:right;font-size:17px;margin:6px 0;">Total Cash to Collect: <b style="color:#15803d;">₹{_fmt_price(float(order['total_amount']))}</b></p>
    """

    # 1. Admin Email (Send to Owner + Send Delivered to Customer)
    admin_html = f"""
    <div style="font-family:Arial,sans-serif;max-width:580px;margin:auto;padding:20px;border:1px solid #e5e7eb;border-radius:10px;">
        <h2 style="color:#15803d;margin-top:0;">New Order #{order['id']} • {esc(city_name)}</h2>
        {common_details}
        <div style="text-align:center;margin-top:20px;">
            <a href="{esc(drafts['wa_owner_url'])}" style="background:#16a34a;color:#fff;padding:12px 18px;text-decoration:none;border-radius:8px;font-weight:bold;display:inline-block;margin:5px;">
                📲 Send Order to Owner (WhatsApp)
            </a>
            <a href="{esc(drafts['wa_customer_delivered_url'])}" style="background:#2563eb;color:#fff;padding:12px 18px;text-decoration:none;border-radius:8px;font-weight:bold;display:inline-block;margin:5px;">
                ✅ Send Delivered to Customer (WhatsApp)
            </a>
        </div>
        <p style="font-size:12px;color:#6b7280;text-align:center;margin-top:12px;">
            Same buttons & Mark Delivered available inside <a href="{esc(BASE_URL)}/admin">/admin</a>.
        </p>
    </div>
    """
    send_email(admin_email, subject, admin_html, sender_name=brand)

    # 2. Shop Owner Email (NO customer-delivery button; ONLY notify Admin button)
    owner_notify_btn = (
        f'<a href="{esc(drafts["wa_owner_notify_admin_url"])}" '
        'style="background:#15803d;color:#fff;padding:12px 20px;text-decoration:none;border-radius:8px;font-weight:bold;display:inline-block;">'
        '✅ Notify Admin: Order Delivered (WhatsApp)</a>'
        if drafts["wa_owner_notify_admin_url"]
        else ""
    )
    owner_html = f"""
    <div style="font-family:Arial,sans-serif;max-width:580px;margin:auto;padding:20px;border:1px solid #e5e7eb;border-radius:10px;">
        <h2 style="color:#15803d;margin-top:0;">New Order #{order['id']} — {esc(store['store_name'])}</h2>
        {common_details}
        <div style="text-align:center;margin-top:20px;">{owner_notify_btn}</div>
        <p style="font-size:12px;color:#6b7280;text-align:center;margin-top:12px;">
            After delivering the order, tap the button above to inform Admin.
        </p>
    </div>
    """
    send_email(store["email"], subject, owner_html, sender_name=brand)

    # 3. Minimal one-way Telegram ping
    send_telegram_ping(
        f"🔔 New Order #{order['id']} • {city_name} • {store['store_name']} • ₹{_fmt_price(float(order['total_amount']))}\n"
        f"Open /admin or Email to dispatch."
    )


def _send_cancel_notifications(settings: dict, store: dict, city_name: str, order: dict):
    brand = _brand_name(settings)
    admin_email = (settings.get("admin_order_email") or SENDER_EMAIL).strip()
    admin_wa = (settings.get("admin_order_whatsapp") or settings.get("support_mobile") or "").strip()
    drafts = _build_order_wa_drafts(order, [], store["mobile"], admin_wa)
    esc = html.escape
    subject = f"[{brand} • {city_name}] ❌ ORDER CANCELED / ரத்து — #{order['id']}"

    admin_html = f"""
    <div style="font-family:Arial,sans-serif;max-width:560px;margin:auto;padding:20px;border:2px solid #dc2626;border-radius:10px;">
        <h2 style="color:#dc2626;margin-top:0;">ORDER CANCELED / ரத்து — #{order['id']}</h2>
        <p><b>City:</b> {esc(city_name)}<br>
           <b>Store:</b> {esc(store['store_name'])}<br>
           <b>Customer:</b> {esc(order['customer_name'])}</p>
        <p style="background:#fee2e2;color:#991b1b;padding:10px;border-radius:8px;font-weight:bold;">
            Customer canceled this order within the cancel window. Stop preparation immediately.
        </p>
        <div style="text-align:center;margin-top:18px;">
            <a href="{esc(drafts['wa_owner_cancel_url'])}" style="background:#dc2626;color:#fff;padding:12px 18px;text-decoration:none;border-radius:8px;font-weight:bold;display:inline-block;margin:5px;">
                📲 Send Cancel / ரத்து to Owner (WhatsApp)
            </a>
            <a href="{esc(drafts['wa_customer_cancel_url'])}" style="background:#4b5563;color:#fff;padding:10px 16px;text-decoration:none;border-radius:8px;font-weight:bold;display:inline-block;margin:5px;font-size:13px;">
                Confirm Cancel to Customer (WhatsApp)
            </a>
        </div>
    </div>
    """
    send_email(admin_email, subject, admin_html, sender_name=brand)

    owner_html = f"""
    <div style="font-family:Arial,sans-serif;max-width:560px;margin:auto;padding:20px;border:2px solid #dc2626;border-radius:10px;">
        <h2 style="color:#dc2626;margin-top:0;">ORDER CANCELED / ரத்து — #{order['id']}</h2>
        <p><b>Store:</b> {esc(store['store_name'])} ({esc(city_name)})<br>
           <b>Customer:</b> {esc(order['customer_name'])}</p>
        <p style="background:#fee2e2;color:#991b1b;padding:12px;border-radius:8px;font-weight:bold;">
            Please DO NOT prepare or deliver Order #{order['id']}.
        </p>
    </div>
    """
    send_email(store["email"], subject, owner_html, sender_name=brand)

    send_telegram_ping(
        f"❌ CANCELED (ரத்து) • Order #{order['id']} • {city_name} • {store['store_name']}"
    )


def _send_addon_notifications(
    settings: dict,
    store: dict,
    city_name: str,
    order: dict,
    new_items: List[dict],
    batch_no: int,
    extra_subtotal: float,
    new_total: float,
):
    brand = _brand_name(settings)
    admin_email = (settings.get("admin_order_email") or SENDER_EMAIL).strip()
    wa_url = _build_addon_wa_owner_url(order, new_items, batch_no, extra_subtotal, new_total, store["mobile"])
    esc = html.escape
    subject = f"[{brand} • {city_name}] ➕ Extra Items Added — #{order['id']} (+₹{_fmt_price(extra_subtotal)})"

    rows_html = "".join(
        f"<tr><td style='padding:7px;border-bottom:1px solid #eee;'>{esc(_bilingual_item(i))} ({esc(i['unit'])})</td>"
        f"<td style='padding:7px;border-bottom:1px solid #eee;text-align:center;'>{i['qty']}</td>"
        f"<td style='padding:7px;border-bottom:1px solid #eee;text-align:right;'>₹{_fmt_price(float(i['line_total']))}</td></tr>"
        for i in new_items
    )
    body_block = f"""
        <p style="background:#eff6ff;color:#1e40af;padding:10px;border-radius:8px;font-weight:bold;">
            ADD ONLY THESE EXTRA ITEMS to Order #{order['id']} (Add-on #{batch_no}). Do NOT re-pack earlier items.
        </p>
        <p><b>City:</b> {esc(city_name)} • <b>Store:</b> {esc(store['store_name'])}<br>
           <b>Customer:</b> {esc(order['customer_name'])}</p>
        <table style="width:100%;border-collapse:collapse;margin:12px 0;">
            <thead><tr style="background:#eff6ff;">
                <th style="padding:7px;text-align:left;">Extra Item</th>
                <th style="padding:7px;text-align:center;">Qty</th>
                <th style="padding:7px;text-align:right;">Price</th>
            </tr></thead>
            <tbody>{rows_html}</tbody>
        </table>
        <p style="text-align:right;margin:4px 0;">Extra Amount (No extra delivery fee): <b>₹{_fmt_price(extra_subtotal)}</b></p>
        <p style="text-align:right;font-size:17px;margin:6px 0;">NEW Total Cash to Collect: <b style="color:#15803d;">₹{_fmt_price(new_total)}</b></p>
    """

    admin_html = f"""
    <div style="font-family:Arial,sans-serif;max-width:580px;margin:auto;padding:20px;border:2px solid #2563eb;border-radius:10px;">
        <h2 style="color:#1d4ed8;margin-top:0;">Extra Items Added — Order #{order['id']}</h2>
        {body_block}
        <div style="text-align:center;margin-top:18px;">
            <a href="{esc(wa_url)}" style="background:#16a34a;color:#fff;padding:12px 18px;text-decoration:none;border-radius:8px;font-weight:bold;display:inline-block;">
                📲 Send Extra Items to Owner (WhatsApp)
            </a>
        </div>
    </div>
    """
    send_email(admin_email, subject, admin_html, sender_name=brand)

    owner_html = f"""
    <div style="font-family:Arial,sans-serif;max-width:580px;margin:auto;padding:20px;border:2px solid #2563eb;border-radius:10px;">
        <h2 style="color:#1d4ed8;margin-top:0;">Extra Items Added — Order #{order['id']}</h2>
        {body_block}
    </div>
    """
    send_email(store["email"], subject, owner_html, sender_name=brand)

    send_telegram_ping(
        f"➕ EXTRA ITEMS • Order #{order['id']} • {city_name} • {store['store_name']} • +₹{_fmt_price(extra_subtotal)}"
    )


# ==========================================
# HTML PAGES & CITY SLUG ROUTES
# ==========================================
def _resolve_active_location(cur, slug: Optional[str] = None, location_id: Optional[int] = None) -> Optional[dict]:
    if slug:
        cur.execute(
            """
            SELECT id, name_en, name_ta, slug, delivery_fee,
                   COALESCE(free_delivery_above, 0) AS free_delivery_above, display_order
            FROM locations
            WHERE LOWER(slug) = LOWER(%s) AND is_active = TRUE
            LIMIT 1;
            """,
            (slug.strip(),),
        )
        loc = cur.fetchone()
        if loc:
            loc["delivery_fee"] = float(loc["delivery_fee"])
            loc["free_delivery_above"] = float(loc["free_delivery_above"] or 0)
            return loc
        return None
    if location_id is not None:
        cur.execute(
            """
            SELECT id, name_en, name_ta, slug, delivery_fee,
                   COALESCE(free_delivery_above, 0) AS free_delivery_above, display_order
            FROM locations
            WHERE id = %s AND is_active = TRUE
            LIMIT 1;
            """,
            (location_id,),
        )
        loc = cur.fetchone()
        if loc:
            loc["delivery_fee"] = float(loc["delivery_fee"])
            loc["free_delivery_above"] = float(loc["free_delivery_above"] or 0)
            return loc
        return None
    cur.execute(
        """
        SELECT id, name_en, name_ta, slug, delivery_fee,
               COALESCE(free_delivery_above, 0) AS free_delivery_above, display_order
        FROM locations
        WHERE is_active = TRUE
        ORDER BY display_order ASC, id ASC
        LIMIT 1;
        """
    )
    loc = cur.fetchone()
    if loc:
        loc["delivery_fee"] = float(loc["delivery_fee"])
        loc["free_delivery_above"] = float(loc["free_delivery_above"] or 0)
    return loc
from fastapi.responses import Response

@app.get("/sitemap.xml", include_in_schema=False)
def sitemap_xml():
    base = "https://vaigaihub.onrender.com"
    urls = [
        f"{base}/",
        f"{base}/nammapnr",
        f"{base}/nammapmk",
    ]
    items = "".join(f"<url><loc>{u}</loc></url>" for u in urls)
    xml = f'<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">{items}</urlset>'
    return Response(content=xml, media_type="application/xml")

@app.get("/ping")
def ping():
    # Intentionally DB-free so Neon PostgreSQL stays asleep between real visits
    return {"status": "ok"}


@app.get("/robots.txt", response_class=PlainTextResponse)
def robots_txt():
    return "User-agent: *\nDisallow: /admin\nDisallow: /api/admin\n"


@app.get("/favicon.ico")
def favicon():
    return Response(status_code=204)


@app.get("/owner", response_class=HTMLResponse)
def page_owner(request: Request):
    return templates.TemplateResponse(
        request=request,
        name="owner.html",
        context={"brand_name": BRAND_NAME},
    )


@app.get("/admin", response_class=HTMLResponse)
def page_admin(request: Request):
    return templates.TemplateResponse(
        request=request,
        name="admin.html",
        context={"brand_name": BRAND_NAME},
    )


@app.get("/", response_class=HTMLResponse)
def page_customer_home(request: Request):
    cookie_slug = request.cookies.get(CITY_COOKIE_NAME, "").strip()
    conn = get_db()
    cur = conn.cursor()
    try:
        settings = _get_settings(cur)
        brand = _brand_name(settings)
        logo_url = (settings.get("brand_logo_url") or "").strip()
        hero_bg_style = (settings.get("hero_bg_style") or DEFAULT_HERO_BG_STYLE).strip()
        hero_bg_image_url, _ = _resolve_hero_bg_info(cur, settings)
        loc = _resolve_active_location(cur, slug=cookie_slug) if cookie_slug else None
        if not loc:
            loc = _resolve_active_location(cur)
        return templates.TemplateResponse(
            request=request,
            name="index.html",
            context={
                "brand_name": brand,
                "brand_logo_url": logo_url,
                "hero_bg_style": hero_bg_style,
                "hero_bg_image_url": hero_bg_image_url,
                "initial_slug": loc["slug"] if loc else "",
                "page_title": f"{brand} — {loc['name_en']}" if loc else brand,
                "is_root_route": True,
            },
        )
        
    finally:
        cur.close()
        conn.close()


# ==========================================
# IMAGE SERVING ROUTES (WITH ?v= CACHE BUSTING)
# ==========================================
def _serve_blob(table: str, row_id: int, request: Request):
    if table not in ("ads", "stores", "categories", "master_products"):
        raise HTTPException(status_code=404)
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(f"SELECT image_data, image_mime FROM {table} WHERE id = %s;", (row_id,))
        row = cur.fetchone()
        if not row or not row["image_data"]:
            raise HTTPException(status_code=404, detail="Image not found.")
        cache_hdr = (
            "public, max-age=31536000, immutable"
            if request.query_params.get("v")
            else "public, max-age=86400"
        )
        return Response(
            content=bytes(row["image_data"]),
            media_type=row["image_mime"] or "image/jpeg",
            headers={"Cache-Control": cache_hdr},
        )
    finally:
        cur.close()
        conn.close()


@app.get("/api/public/ads/{ad_id}/image")
def public_ad_image(ad_id: int, request: Request):
    return _serve_blob("ads", ad_id, request)


@app.get("/api/public/stores/{store_id}/image")
def public_store_image(store_id: int, request: Request):
    return _serve_blob("stores", store_id, request)


@app.get("/api/public/categories/{cat_id}/image")
def public_category_image(cat_id: int, request: Request):
    return _serve_blob("categories", cat_id, request)


@app.get("/api/public/products/{prod_id}/image")
def public_product_image(prod_id: int, request: Request):
    return _serve_blob("master_products", prod_id, request)


@app.get("/api/public/media/{media_key}")
def public_site_media(media_key: str, request: Request):
    if media_key not in ("hero_bg",):
        raise HTTPException(status_code=404, detail="Media not found.")
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT image_data, image_mime FROM site_media WHERE key = %s;", (media_key,))
        row = cur.fetchone()
        if not row or not row["image_data"]:
            raise HTTPException(status_code=404, detail="Image not found.")
        cache_hdr = (
            "public, max-age=31536000, immutable"
            if request.query_params.get("v")
            else "public, max-age=3600"
        )
        return Response(
            content=bytes(row["image_data"]),
            media_type=row["image_mime"] or "image/jpeg",
            headers={"Cache-Control": cache_hdr},
        )
    finally:
        cur.close()
        conn.close()


# ==========================================
# PUBLIC / CUSTOMER APIs
# ==========================================
def _public_notifications(cur, location_id: int):
    cur.execute(
        """
        SELECT id, title, message, created_at
        FROM notifications
        WHERE is_active = TRUE
          AND (location_id IS NULL OR location_id = %s)
        ORDER BY created_at DESC, id DESC
        LIMIT 30;
        """,
        (location_id,),
    )
    notifications = cur.fetchall()
    for notification in notifications:
        created_at = notification["created_at"]
        notification["created_at_iso"] = created_at.isoformat()
        notification["created_at"] = created_at.strftime("%b %d, %Y · %I:%M %p")
    return notifications


def _public_quotes(cur, location_id: int):
    cur.execute(
        """
        SELECT DISTINCT q.id, q.quote_text, q.text_style, q.display_order
        FROM greeting_quotes q
        LEFT JOIN greeting_quote_locations ql ON ql.quote_id = q.id
        WHERE q.is_active = TRUE
          AND (q.all_locations = TRUE OR ql.location_id = %s)
        ORDER BY q.display_order ASC, q.id DESC
        LIMIT 10;
        """,
        (location_id,),
    )
    return [
        {
            "id": r["id"],
            "quote_text": r["quote_text"],
            "text_style": r["text_style"] or "#FDE68A",
            "display_order": r["display_order"],
        }
        for r in cur.fetchall()
    ]


@app.get("/api/public/bootstrap")
def public_bootstrap(
    request: Request,
    response: Response,
    location_id: Optional[int] = Query(None),
    slug: Optional[str] = Query(None),
):
    conn = get_db()
    cur = conn.cursor()
    try:
        settings = _get_settings(cur)
        cur.execute(
            """
            SELECT id, name_en, name_ta, slug, delivery_fee,
                   COALESCE(free_delivery_above, 0) AS free_delivery_above, display_order
            FROM locations
            WHERE is_active = TRUE
            ORDER BY display_order ASC, id ASC;
            """
        )
        locations = cur.fetchall()
        for l in locations:
            l["delivery_fee"] = float(l["delivery_fee"])
            l["free_delivery_above"] = float(l["free_delivery_above"] or 0)

        current_loc = None
        if slug:
            current_loc = next((l for l in locations if l["slug"].lower() == slug.strip().lower()), None)
        if not current_loc and location_id is not None:
            current_loc = next((l for l in locations if l["id"] == location_id), None)
        if not current_loc and locations:
            current_loc = locations[0]

        if current_loc:
            response.set_cookie(
                key=CITY_COOKIE_NAME,
                value=current_loc["slug"],
                httponly=False,
                secure=_is_https_request(request),
                samesite="lax",
                max_age=90 * 86400,
                path="/",
            )

        categories = []
        total_stores_in_city = 0
        ads = []
        emergency_numbers = []
        notifications = []
        greeting_quotes = []

        if current_loc:
            cid = current_loc["id"]
            cur.execute(
                """
                SELECT COUNT(*) AS c
                FROM stores
                WHERE location_id = %s AND status = 'approved' AND is_hidden = FALSE;
                """,
                (cid,),
            )
            total_stores_in_city = cur.fetchone()["c"]

            # Hybrid empty-city rule: return only active categories with >= 1 live store in THIS city
            cur.execute(
                """
                SELECT c.id, c.name_en, c.name_ta, c.image_url,
                       (c.image_data IS NOT NULL) AS has_image, c.image_version,
                       COUNT(s.id) AS store_count
                FROM categories c
                INNER JOIN stores s
                    ON s.category_id = c.id
                   AND s.location_id = %s
                   AND s.status = 'approved'
                   AND s.is_hidden = FALSE
                WHERE c.is_active = TRUE
                GROUP BY c.id
                ORDER BY c.display_order ASC, c.id ASC;
                """,
                (cid,),
            )
            for c in cur.fetchall():
                img = _img_ver_url("categories", c["id"], c["image_version"]) if c["has_image"] else (c["image_url"] or "")
                categories.append(
                    {
                        "id": c["id"],
                        "name_en": c["name_en"],
                        "name_ta": c["name_ta"] or "",
                        "image_url": img,
                        "store_count": c["store_count"],
                    }
                )

            # Multi-city Home Ad Banners (NO blood alerts, NO default text ad)
            cur.execute(
                """
                SELECT DISTINCT a.id, a.title, a.image_url,
                       (a.image_data IS NOT NULL) AS has_image, a.image_version,
                       a.display_order,
                       COALESCE(a.promo_headline, '') AS promo_headline,
                       COALESCE(a.promo_subtext, '') AS promo_subtext,
                       COALESCE(a.cta_label, '') AS cta_label,
                       rs.id AS redirect_store_id,
                       COALESCE(rs.is_open, FALSE) AS redirect_store_open
                FROM ads a
                LEFT JOIN ad_locations al ON al.ad_id = a.id
                LEFT JOIN stores rs
                    ON rs.id = a.redirect_store_id
                   AND rs.location_id = %s
                   AND rs.status = 'approved'
                   AND rs.is_hidden = FALSE
                WHERE a.is_active = TRUE
                  AND (a.all_locations = TRUE OR al.location_id = %s)
                ORDER BY a.display_order ASC, a.id DESC;
                """,
                (cid, cid),
            )
            for a in cur.fetchall():
                img = _img_ver_url("ads", a["id"], a["image_version"]) if a["has_image"] else (a["image_url"] or "")
                if img:
                    ads.append(
                        {
                            "id": a["id"],
                            "title": a["title"] or "",
                            "image_url": img,
                            "display_order": a["display_order"],
                            "redirect_store_id": a["redirect_store_id"],
                            "redirect_store_open": bool(a["redirect_store_open"]),
                            "promo_headline": a["promo_headline"] or "",
                            "promo_subtext": a["promo_subtext"] or "",
                            "cta_label": a["cta_label"] or "",
                        }
                    )

            # Emergency Numbers (All Towns + selected city)
            cur.execute(
                """
                SELECT id, label_en, label_ta, phone, icon, all_locations, location_id
                FROM emergency_numbers
                WHERE is_active = TRUE
                  AND (all_locations = TRUE OR location_id = %s)
                ORDER BY display_order ASC, id ASC;
                """,
                (cid,),
            )
            emergency_numbers = cur.fetchall()

            notifications = _public_notifications(cur, cid)
            greeting_quotes = _public_quotes(cur, cid)

        # Active blood requests remain available across the SOS view.
        cur.execute(
            """
            SELECT br.id, br.patient_name, br.blood_group, br.units,
                   br.location_id, l.name_en AS location_name,
                   br.hospital_city_text, br.hospital_address, br.mobile, br.notes, br.created_at
            FROM blood_requests br
            LEFT JOIN locations l ON l.id = br.location_id
            WHERE br.is_active = TRUE AND br.expires_at > NOW()
            ORDER BY br.created_at DESC;
            """
        )
        blood_requests = []
        for r in cur.fetchall():
            r["created_at"] = r["created_at"].isoformat() if r["created_at"] else ""
            r["city_display"] = (r["hospital_city_text"] or r["location_name"] or "").strip()
            blood_requests.append(r)

        hero_bg_image_url, _ = _resolve_hero_bg_info(cur, settings)
        return {
            "settings": _public_settings(settings, hero_bg_image_url=hero_bg_image_url),
            "locations": locations,
            "current_location": current_loc,
            "total_stores_in_city": total_stores_in_city,
            "categories": categories,
            "ads": ads,
            "emergency_numbers": emergency_numbers,
            "blood_requests": blood_requests,
            "notifications": notifications,
            "greeting_quotes": greeting_quotes,
            "greeting_quote": greeting_quotes[0] if greeting_quotes else None,
        }
    finally:
        cur.close()
        conn.close()


@app.get("/api/public/notifications")
def public_notifications(response: Response, location_id: int = Query(..., gt=0)):
    response.headers["Cache-Control"] = "no-store"
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            "SELECT id FROM locations WHERE id = %s AND is_active = TRUE;",
            (location_id,),
        )
        if not cur.fetchone():
            raise HTTPException(status_code=404, detail="Location not found.")
        return {"notifications": _public_notifications(cur, location_id)}
    finally:
        cur.close()
        conn.close()


@app.get("/api/public/quotes")
def public_quotes(response: Response, location_id: int = Query(..., gt=0)):
    response.headers["Cache-Control"] = "no-store"
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            "SELECT id FROM locations WHERE id = %s AND is_active = TRUE;",
            (location_id,),
        )
        if not cur.fetchone():
            raise HTTPException(status_code=404, detail="Location not found.")
        quotes = _public_quotes(cur, location_id)
        return {
            "greeting_quotes": quotes,
            "greeting_quote": quotes[0] if quotes else None,
        }
    finally:
        cur.close()
        conn.close()


@app.get("/api/public/stores/search")
def public_search_stores(location_id: int = Query(...), q: str = Query(..., min_length=2, max_length=80)):
    """Search approved store names only, scoped to one active location."""
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            """
            SELECT s.id, s.store_name, s.address, s.image_url,
                   (s.image_data IS NOT NULL) AS has_image, s.image_version,
                   s.is_open, COALESCE(s.fssai_number, '') AS fssai_number,
                   c.name_en AS category_name
            FROM stores s
            JOIN locations l ON l.id = s.location_id
            LEFT JOIN categories c ON c.id = s.category_id
            WHERE s.location_id = %s
              AND l.is_active = TRUE
              AND s.status = 'approved'
              AND s.is_hidden = FALSE
              AND s.store_name ILIKE %s
            ORDER BY s.is_open DESC, s.store_name ASC
            LIMIT 30;
            """,
            (location_id, f"%{q.strip()}%"),
        )
        stores = []
        for store in cur.fetchall():
            image_url = _img_ver_url("stores", store["id"], store["image_version"]) if store["has_image"] else (store["image_url"] or "")
            stores.append(
                {
                    "id": store["id"],
                    "store_name": store["store_name"],
                    "address": store["address"],
                    "image_url": image_url,
                    "is_open": store["is_open"],
                    "fssai_number": (store["fssai_number"] or "").strip(),
                    "category_name": store["category_name"] or "Local store",
                }
            )
        return {"stores": stores}
    finally:
        cur.close()
        conn.close()


@app.get("/api/public/categories/{category_id}/stores")
def public_stores_by_category(category_id: int, location_id: int = Query(...)):
    """STRICT city isolation: location_id is mandatory with zero fallback."""
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            """
            SELECT s.id, s.store_name, s.address, s.image_url,
                   (s.image_data IS NOT NULL) AS has_image, s.image_version,
                   s.is_open, COALESCE(s.fssai_number, '') AS fssai_number,
                   s.location_id, l.name_en AS location_name, l.delivery_fee,
                   COALESCE(l.free_delivery_above, 0) AS free_delivery_above
            FROM stores s
            JOIN locations l ON l.id = s.location_id
            WHERE s.category_id = %s
              AND s.location_id = %s
              AND s.status = 'approved'
              AND s.is_hidden = FALSE
              AND l.is_active = TRUE
            ORDER BY s.is_open DESC, s.store_name ASC;
            """,
            (category_id, location_id),
        )
        stores = []
        for s in cur.fetchall():
            img = _img_ver_url("stores", s["id"], s["image_version"]) if s["has_image"] else (s["image_url"] or "")
            stores.append(
                {
                    "id": s["id"],
                    "store_name": s["store_name"],
                    "address": s["address"],
                    "image_url": img,
                    "is_open": s["is_open"],
                    "fssai_number": (s["fssai_number"] or "").strip(),
                    "location_id": s["location_id"],
                    "location_name": s["location_name"],
                    "delivery_fee": float(s["delivery_fee"]),
                    "free_delivery_above": float(s["free_delivery_above"] or 0),
                }
            )
        return {"stores": stores}
    finally:
        cur.close()
        conn.close()


@app.get("/api/public/stores/{store_id}/products")
def public_store_products(store_id: int, location_id: Optional[int] = Query(None)):
    """Strictly returns ONLY in-stock, approved, non-hidden products belonging to this store_id."""
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            """
            SELECT s.id, s.store_name, s.address, s.image_url,
                   (s.image_data IS NOT NULL) AS has_image, s.image_version,
                   s.is_open, s.status, s.is_hidden, COALESCE(s.fssai_number, '') AS fssai_number,
                   s.location_id, l.name_en AS location_name, l.delivery_fee,
                   COALESCE(l.free_delivery_above, 0) AS free_delivery_above, l.is_active AS loc_active
            FROM stores s
            JOIN locations l ON l.id = s.location_id
            WHERE s.id = %s;
            """,
            (store_id,),
        )
        store = cur.fetchone()
        if not store or store["status"] != "approved" or store["is_hidden"] or not store["loc_active"]:
            raise HTTPException(status_code=404, detail="Store not found.")
        if location_id is not None and store["location_id"] != location_id:
            raise HTTPException(status_code=404, detail="Store does not belong to the selected city.")

        cur.execute(
            """
            SELECT
                si.id AS inventory_id,
                si.master_product_id,
                COALESCE(mp.name_en, si.custom_name_en) AS name_en,
                COALESCE(mp.name_ta, si.custom_name_ta) AS name_ta,
                si.unit,
                si.price,
                (mp.image_data IS NOT NULL) AS has_image,
                COALESCE(mp.image_version, 1) AS image_version
            FROM store_inventory si
            LEFT JOIN master_products mp ON si.master_product_id = mp.id
            WHERE si.store_id = %s
              AND si.in_stock = TRUE
              AND si.is_approved = TRUE
              AND si.is_hidden = FALSE
              AND si.price IS NOT NULL
              AND (mp.id IS NULL OR (mp.is_approved = TRUE AND mp.is_hidden = FALSE))
            ORDER BY name_en ASC, si.id ASC;
            """,
            (store_id,),
        )
        products = []
        for p in cur.fetchall():
            img = _img_ver_url("products", p["master_product_id"], p["image_version"]) if p["has_image"] and p["master_product_id"] else ""
            products.append(
                {
                    "inventory_id": p["inventory_id"],
                    "name_en": p["name_en"],
                    "name_ta": p["name_ta"] or "",
                    "unit": p["unit"],
                    "price": float(p["price"]),
                    "image_url": img,
                }
            )

        store_img = _img_ver_url("stores", store["id"], store["image_version"]) if store["has_image"] else (store["image_url"] or "")
        return {
            "store": {
                "id": store["id"],
                "store_name": store["store_name"],
                "address": store["address"],
                "image_url": store_img,
                "is_open": store["is_open"],
                "fssai_number": (store["fssai_number"] or "").strip(),
                "location_id": store["location_id"],
                "location_name": store["location_name"],
                "delivery_fee": float(store["delivery_fee"]),
                "free_delivery_above": float(store["free_delivery_above"] or 0),
            },
            "products": products,
        }
    finally:
        cur.close()
        conn.close()


# --- Customer Orders, Lookup, 7-Min Cancel & 10-Min Missing Items ---
class CartItemIn(BaseModel):
    inventory_id: int
    qty: int


class OrderCreateIn(BaseModel):
    store_id: int
    customer_name: str
    customer_mobile: str
    customer_address: str
    items: List[CartItemIn]
    create_account: bool = False
    email: Optional[str] = None
    password: Optional[str] = None
    confirm_password: Optional[str] = None


class OrderLookupIn(BaseModel):
    order_id: int
    order_token: Optional[str] = None


class OrderCancelIn(OrderLookupIn):
    pass


class OrderAddonIn(OrderLookupIn):
    items: List[CartItemIn]


@app.post("/api/public/orders")
def create_order(payload: OrderCreateIn, request: Request):
    check_rate_limit(request, "create_order", 15, 600)
    if not payload.items:
        raise HTTPException(status_code=400, detail="Your cart is empty.")

    cust_name = payload.customer_name.strip()
    cust_mobile = _clean_mobile(payload.customer_mobile, "mobile number")
    cust_addr = payload.customer_address.strip()
    if len(cust_name) < 2 or len(cust_addr) < 4:
        raise HTTPException(status_code=400, detail="Please enter your full name and delivery address.")

    conn = get_db()
    cur = conn.cursor()
    try:
        current_user = _get_optional_customer(request, cur, conn)
        signup_mode = False
        signup_email = ""
        signup_password_hash = ""
        existing_account_collision = False
        unverified_user_ids = []

        if not current_user and payload.create_account:
            signup_email = _normalize_email(payload.email)
            pwd = payload.password or ""
            confirm_pwd = payload.confirm_password or ""
            if pwd != confirm_pwd:
                raise HTTPException(status_code=400, detail="Passwords do not match.")
            _validate_strong_password(pwd)
            signup_password_hash = hash_argon2(pwd)

            cur.execute(
                "SELECT id, email_verified FROM users WHERE LOWER(TRIM(email)) = %s OR mobile = %s;",
                (signup_email, cust_mobile),
            )
            matching_users = cur.fetchall()
            if any(u["email_verified"] for u in matching_users):
                # Do NOT overwrite a verified account; still place order as guest and prompt sign-in to link
                existing_account_collision = True
            else:
                # Never block users who started signup earlier without completing OTP verification
                unverified_user_ids = [int(u["id"]) for u in matching_users]
                signup_mode = True

        # Always trust DB store + location + delivery_fee (never trust browser fee or city)
        cur.execute(
            """
            SELECT s.id, s.store_name, s.mobile, s.email, s.is_open, s.status, s.is_hidden,
                   s.location_id, l.name_en AS location_name, l.delivery_fee,
                   COALESCE(l.free_delivery_above, 0) AS free_delivery_above, l.is_active AS loc_active
            FROM stores s
            JOIN locations l ON l.id = s.location_id
            WHERE s.id = %s;
            """,
            (payload.store_id,),
        )
        store = cur.fetchone()
        if not store or store["status"] != "approved" or store["is_hidden"] or not store["loc_active"]:
            raise HTTPException(status_code=404, detail="Store not available.")
        if not store["is_open"]:
            raise HTTPException(status_code=400, detail="This store is currently closed.")

        settings = _get_settings(cur)
        delivery_fee = float(store["delivery_fee"])
        free_above = float(store["free_delivery_above"] or 0)
        cancel_mins = _int_setting(settings, "cancel_window_minutes", CANCEL_WINDOW_MINUTES, 1, 60)
        addon_mins = _int_setting(settings, "addon_window_minutes", ADDON_WINDOW_MINUTES, 1, 60)

        verified_items = []
        subtotal = 0.0
        seen_inv = set()

        for item in payload.items:
            if item.qty <= 0 or item.qty > 99 or item.inventory_id in seen_inv:
                continue
            seen_inv.add(item.inventory_id)
            cur.execute(
                """
                SELECT
                    si.id, si.master_product_id,
                    COALESCE(mp.name_en, si.custom_name_en) AS name_en,
                    COALESCE(mp.name_ta, si.custom_name_ta) AS name_ta,
                    si.unit, si.price, si.in_stock
                FROM store_inventory si
                LEFT JOIN master_products mp ON si.master_product_id = mp.id
                WHERE si.id = %s
                  AND si.store_id = %s
                  AND si.is_approved = TRUE
                  AND si.is_hidden = FALSE
                  AND (mp.id IS NULL OR (mp.is_approved = TRUE AND mp.is_hidden = FALSE));
                """,
                (item.inventory_id, payload.store_id),
            )
            row = cur.fetchone()
            if not row or not row["in_stock"] or row["price"] is None:
                raise HTTPException(status_code=400, detail="One of the items in your cart is no longer available.")

            price = float(row["price"])
            line_total = round(price * item.qty, 2)
            subtotal = round(subtotal + line_total, 2)
            verified_items.append(
                {
                    "store_inventory_id": row["id"],
                    "master_product_id": row["master_product_id"],
                    "name_en": row["name_en"],
                    "name_ta": row["name_ta"] or "",
                    "unit": row["unit"],
                    "qty": item.qty,
                    "unit_price": price,
                    "line_total": line_total,
                }
            )

        if not verified_items:
            raise HTTPException(status_code=400, detail="No valid items in cart.")

        delivery_discount = delivery_fee if (free_above > 0 and subtotal >= free_above) else 0.0
        total_amount = round(subtotal + delivery_fee - delivery_discount, 2)
        order_token = secrets.token_urlsafe(24)
        order_user_id = int(current_user["id"]) if current_user else None

        cur.execute(
            """
            INSERT INTO orders (
                user_id, store_id, store_name_snapshot, location_id, location_name_snapshot,
                customer_name, customer_mobile, customer_address,
                subtotal, delivery_fee, delivery_discount, total_amount, status,
                order_token_hash
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, 'placed', %s)
            RETURNING id, created_at;
            """,
            (
                order_user_id,
                store["id"],
                store["store_name"],
                store["location_id"],
                store["location_name"],
                cust_name,
                cust_mobile,
                cust_addr,
                subtotal,
                delivery_fee,
                delivery_discount,
                total_amount,
                sha256_hex(order_token),
            ),
        )
        new_order = cur.fetchone()
        order_id = new_order["id"]

        if current_user:
            _append_saved_address(cur, int(current_user["id"]), cust_addr)

        for vi in verified_items:
            cur.execute(
                """
                INSERT INTO order_items (
                    order_id, batch_no, store_inventory_id, master_product_id,
                    name_en, name_ta, unit, qty, unit_price, line_total
                )
                VALUES (%s, 0, %s, %s, %s, %s, %s, %s, %s, %s);
                """,
                (
                    order_id,
                    vi["store_inventory_id"],
                    vi["master_product_id"],
                    vi["name_en"],
                    vi["name_ta"],
                    vi["unit"],
                    vi["qty"],
                    vi["unit_price"],
                    vi["line_total"],
                ),
            )

        account_status = "logged_in" if current_user else "guest"
        account_message = ""
        otp_to_send = None
        if signup_mode:
            if unverified_user_ids:
                new_user_id = unverified_user_ids[0]
                if len(unverified_user_ids) > 1:
                    cur.execute("DELETE FROM users WHERE id = ANY(%s) AND email_verified = FALSE;", (unverified_user_ids[1:],))
                cur.execute(
                    """
                    UPDATE users
                    SET full_name = %s, mobile = %s, email = %s, password_hash = %s,
                        saved_addresses = %s::jsonb, updated_at = NOW()
                    WHERE id = %s AND email_verified = FALSE;
                    """,
                    (cust_name, cust_mobile, signup_email, signup_password_hash, json.dumps([cust_addr]), new_user_id),
                )
            else:
                cur.execute(
                    """
                    INSERT INTO users (full_name, mobile, email, password_hash, email_verified, saved_addresses)
                    VALUES (%s, %s, %s, %s, FALSE, %s::jsonb)
                    RETURNING id;
                    """,
                    (cust_name, cust_mobile, signup_email, signup_password_hash, json.dumps([cust_addr])),
                )
                new_user_id = int(cur.fetchone()["id"])
            try:
                otp_to_send, _ = _create_customer_otp(
                    cur,
                    user_id=new_user_id,
                    email=signup_email,
                    purpose="signup",
                    pending_order_id=order_id,
                )
                account_status = "pending_otp"
                account_message = f"We sent a 6-digit verification code to {signup_email}. Verify to activate your account and link Order #{order_id}."
            except HTTPException as otp_err:
                account_status = "pending_otp_rate_limited"
                account_message = otp_err.detail
        elif existing_account_collision:
            account_status = "exists"
            account_message = "An account with this email or mobile already exists. Sign in to link this order."

        conn.commit()

        brand = _brand_name(settings)
        if otp_to_send:
            _send_customer_otp_email(signup_email, otp_to_send, "signup", brand, order_id=order_id)

        order_obj = {
            "id": order_id,
            "store_name": store["store_name"],
            "location_name": store["location_name"],
            "customer_name": cust_name,
            "customer_mobile": cust_mobile,
            "customer_address": cust_addr,
            "subtotal": subtotal,
            "delivery_fee": delivery_fee,
            "delivery_discount": delivery_discount,
            "total_amount": total_amount,
        }
        _send_new_order_notifications(settings, store, store["location_name"], order_obj, verified_items)

        return {
            "message": "Order placed successfully!",
            "order_id": order_id,
            "order_token": order_token,
            "store_id": store["id"],
            "store_name": store["store_name"],
            "location_id": store["location_id"],
            "location_name": store["location_name"],
            "subtotal": subtotal,
            "delivery_fee": delivery_fee,
            "delivery_discount": delivery_discount,
            "total_amount": total_amount,
            "cancel_window_minutes": cancel_mins,
            "addon_window_minutes": addon_mins,
            "account_status": account_status,
            "account_message": account_message,
            "signup_email": signup_email if (signup_mode or existing_account_collision) else "",
            "otp_expires_minutes": CUSTOMER_OTP_EXPIRY_MINUTES if signup_mode else 0,
            "otp_cooldown_seconds": CUSTOMER_OTP_COOLDOWN_SECONDS if signup_mode else 0,
        }
    finally:
        cur.close()
        conn.close()


def _verify_customer_order_access(cur, conn, request: Request, payload: OrderLookupIn) -> tuple:
    cur.execute(
        """
        SELECT o.id, o.user_id, o.store_id, o.store_name_snapshot, o.location_id, o.location_name_snapshot,
               o.customer_name, o.customer_mobile, o.subtotal, o.delivery_fee, o.total_amount,
               o.status, o.order_token_hash, o.addon_count, o.created_at,
               EXTRACT(EPOCH FROM (NOW() - o.created_at)) AS elapsed_secs
        FROM orders o
        WHERE o.id = %s;
        """,
        (payload.order_id,),
    )
    order = cur.fetchone()
    if not order:
        raise HTTPException(status_code=404, detail="Order not found. Please check your Order ID.")

    current_user = _get_optional_customer(request, cur, conn)

    # Mode 1: Authenticated account owner (works after login with zero token/code)
    if current_user and order["user_id"] is not None and int(order["user_id"]) == int(current_user["id"]):
        return order, current_user

    # If signed in as a different user and the order belongs to someone else, deny explicitly
    if current_user and order["user_id"] is not None and int(order["user_id"]) != int(current_user["id"]):
        raise HTTPException(status_code=403, detail="This order belongs to a different account.")

    # Mode 2: Same-phone silent order_token from single-slot localStorage hint
    if payload.order_token:
        if order["order_token_hash"] and hmac.compare_digest(sha256_hex(payload.order_token.strip()), order["order_token_hash"]):
            if order["user_id"] is not None and (not current_user or int(current_user["id"]) != int(order["user_id"])):
                raise HTTPException(status_code=403, detail="This order is linked to an account. Please sign in to view it.")
            return order, current_user
        raise HTTPException(status_code=403, detail="Saved order hint is invalid or expired.")

    raise HTTPException(status_code=403, detail="Sign in or use the device that placed this order.")


def _serialize_customer_order(order: dict, items_map: Dict[int, List[dict]], cancel_mins: int, addon_mins: int) -> dict:
    elapsed = float(order["elapsed_secs"] or 0)
    return {
        "order_id": order["id"],
        "user_id": order.get("user_id"),
        "store_id": order["store_id"],
        "store_name": order["store_name_snapshot"],
        "location_id": order["location_id"],
        "location_name": order["location_name_snapshot"],
        "customer_name": order["customer_name"],
        "status": order["status"],
        "subtotal": float(order["subtotal"]),
        "delivery_fee": float(order["delivery_fee"]),
        "total_amount": float(order["total_amount"]),
        "addon_count": order["addon_count"],
        "created_at": order["created_at"].isoformat() if order["created_at"] else "",
        "items": items_map.get(order["id"], []),
        "cancel_window_minutes": cancel_mins,
        "addon_window_minutes": addon_mins,
        "can_cancel": order["status"] == "placed" and elapsed <= cancel_mins * 60,
        "cancel_expired": order["status"] == "placed" and elapsed > cancel_mins * 60,
        "can_addon": order["status"] == "placed" and elapsed <= addon_mins * 60,
        "addon_expired": order["status"] == "placed" and elapsed > addon_mins * 60,
    }


@app.post("/api/public/orders/lookup")
def public_order_lookup(payload: OrderLookupIn, request: Request):
    check_rate_limit(request, "order_lookup", 30, 600)
    conn = get_db()
    cur = conn.cursor()
    try:
        order, _ = _verify_customer_order_access(cur, conn, request, payload)
        settings = _get_settings(cur)
        cancel_mins = _int_setting(settings, "cancel_window_minutes", CANCEL_WINDOW_MINUTES, 1, 60)
        addon_mins = _int_setting(settings, "addon_window_minutes", ADDON_WINDOW_MINUTES, 1, 60)
        items_map = _fetch_order_items_map(cur, [order["id"]])
        return _serialize_customer_order(order, items_map, cancel_mins, addon_mins)
    finally:
        cur.close()
        conn.close()


@app.post("/api/public/orders/{order_id}/cancel")
def public_order_cancel(order_id: int, payload: OrderCancelIn, request: Request):
    check_rate_limit(request, "order_cancel", 20, 600)
    payload.order_id = order_id
    conn = get_db()
    cur = conn.cursor()
    try:
        order, _ = _verify_customer_order_access(cur, conn, request, payload)
        settings = _get_settings(cur)
        cancel_mins = _int_setting(settings, "cancel_window_minutes", CANCEL_WINDOW_MINUTES, 1, 60)

        if order["status"] == "canceled":
            raise HTTPException(status_code=400, detail="This order is already canceled.")
        if order["status"] == "delivered":
            raise HTTPException(status_code=400, detail="This order has already been delivered.")
        if float(order["elapsed_secs"] or 0) > cancel_mins * 60:
            raise HTTPException(
                status_code=400,
                detail=f"Cancel is valid only for {cancel_mins} minutes after placing the order.",
            )

        cur.execute(
            "UPDATE orders SET status = 'canceled', canceled_by = 'customer', canceled_at = NOW() WHERE id = %s;",
            (order_id,),
        )
        cur.execute("SELECT store_name, mobile, email FROM stores WHERE id = %s;", (order["store_id"],))
        store = cur.fetchone() or {"store_name": order["store_name_snapshot"], "mobile": "", "email": ""}
        conn.commit()

        _send_cancel_notifications(settings, store, order["location_name_snapshot"], order)
        return {"message": "Order canceled / ரத்து successfully."}
    finally:
        cur.close()
        conn.close()


@app.post("/api/public/orders/{order_id}/addon")
def public_order_addon(order_id: int, payload: OrderAddonIn, request: Request):
    check_rate_limit(request, "order_addon", 20, 600)
    payload.order_id = order_id
    if not payload.items:
        raise HTTPException(status_code=400, detail="Please select at least one extra item.")

    conn = get_db()
    cur = conn.cursor()
    try:
        order, _ = _verify_customer_order_access(cur, conn, request, payload)
        settings = _get_settings(cur)
        addon_mins = _int_setting(settings, "addon_window_minutes", ADDON_WINDOW_MINUTES, 1, 60)

        if order["status"] == "canceled":
            raise HTTPException(status_code=400, detail="Cannot add items to a canceled order.")
        if order["status"] == "delivered":
            raise HTTPException(status_code=400, detail="This order has already been delivered.")
        if float(order["elapsed_secs"] or 0) > addon_mins * 60:
            raise HTTPException(
                status_code=400,
                detail=f"Adding missing products is valid only for {addon_mins} minutes after placing the order.",
            )

        cur.execute("SELECT id, store_name, mobile, email, is_open, status, is_hidden FROM stores WHERE id = %s;", (order["store_id"],))
        store = cur.fetchone()
        if not store or store["status"] != "approved" or store["is_hidden"]:
            raise HTTPException(status_code=400, detail="Store is not accepting updates right now.")

        new_items = []
        extra_subtotal = 0.0
        seen_inv = set()
        for item in payload.items:
            if item.qty <= 0 or item.qty > 99 or item.inventory_id in seen_inv:
                continue
            seen_inv.add(item.inventory_id)
            cur.execute(
                """
                SELECT si.id, si.master_product_id,
                       COALESCE(mp.name_en, si.custom_name_en) AS name_en,
                       COALESCE(mp.name_ta, si.custom_name_ta) AS name_ta,
                       si.unit, si.price, si.in_stock
                FROM store_inventory si
                LEFT JOIN master_products mp ON si.master_product_id = mp.id
                WHERE si.id = %s
                  AND si.store_id = %s
                  AND si.is_approved = TRUE
                  AND si.is_hidden = FALSE
                  AND (mp.id IS NULL OR (mp.is_approved = TRUE AND mp.is_hidden = FALSE));
                """,
                (item.inventory_id, order["store_id"]),
            )
            row = cur.fetchone()
            if not row or not row["in_stock"] or row["price"] is None:
                raise HTTPException(status_code=400, detail="One of the extra items is currently unavailable.")

            price = float(row["price"])
            line_total = round(price * item.qty, 2)
            extra_subtotal = round(extra_subtotal + line_total, 2)
            new_items.append(
                {
                    "store_inventory_id": row["id"],
                    "master_product_id": row["master_product_id"],
                    "name_en": row["name_en"],
                    "name_ta": row["name_ta"] or "",
                    "unit": row["unit"],
                    "qty": item.qty,
                    "unit_price": price,
                    "line_total": line_total,
                }
            )

        if not new_items:
            raise HTTPException(status_code=400, detail="No valid extra items selected.")

        batch_no = (order["addon_count"] or 0) + 1
        new_subtotal = round(float(order["subtotal"]) + extra_subtotal, 2)
        new_total = round(float(order["total_amount"]) + extra_subtotal, 2)

        for vi in new_items:
            cur.execute(
                """
                INSERT INTO order_items (
                    order_id, batch_no, store_inventory_id, master_product_id,
                    name_en, name_ta, unit, qty, unit_price, line_total
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s);
                """,
                (
                    order_id,
                    batch_no,
                    vi["store_inventory_id"],
                    vi["master_product_id"],
                    vi["name_en"],
                    vi["name_ta"],
                    vi["unit"],
                    vi["qty"],
                    vi["unit_price"],
                    vi["line_total"],
                ),
            )
        cur.execute(
            "UPDATE orders SET subtotal = %s, total_amount = %s, addon_count = %s WHERE id = %s;",
            (new_subtotal, new_total, batch_no, order_id),
        )
        conn.commit()

        _send_addon_notifications(
            settings,
            store,
            order["location_name_snapshot"],
            order,
            new_items,
            batch_no,
            extra_subtotal,
            new_total,
        )
        return {
            "message": f"Added {len(new_items)} extra item(s) to Order #{order_id}!",
            "extra_subtotal": extra_subtotal,
            "new_total_amount": new_total,
            "batch_no": batch_no,
        }
    finally:
        cur.close()
        conn.close()


# ==========================================
# CUSTOMER ACCOUNTS, OTP & AUTH ENDPOINTS
# ==========================================
class CustomerSignupIn(BaseModel):
    full_name: str
    mobile: str
    email: str
    password: str
    confirm_password: str


class CustomerVerifyOtpIn(BaseModel):
    email: str
    otp: str
    order_id: Optional[int] = None
    order_token: Optional[str] = None


class CustomerResendOtpIn(BaseModel):
    email: str
    order_id: Optional[int] = None
    order_token: Optional[str] = None


class CustomerLoginIn(BaseModel):
    identifier: str
    password: str
    link_order_id: Optional[int] = None
    link_order_token: Optional[str] = None


class CustomerForgotPasswordIn(BaseModel):
    email: str


class CustomerResetPasswordIn(BaseModel):
    email: str
    otp: str
    new_password: str
    confirm_password: str


class CustomerLastOrderIn(BaseModel):
    order_id: Optional[int] = None
    order_token: Optional[str] = None


@app.post("/api/auth/signup")
def customer_signup(payload: CustomerSignupIn, request: Request):
    check_rate_limit(request, "cust_signup", 12, 900)
    full_name = (payload.full_name or "").strip()
    if len(full_name) < 2:
        raise HTTPException(status_code=400, detail="Please enter your full name.")
    mobile = _clean_mobile(payload.mobile, "mobile number")
    email = _normalize_email(payload.email)
    if payload.password != payload.confirm_password:
        raise HTTPException(status_code=400, detail="Passwords do not match.")
    _validate_strong_password(payload.password)

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            "SELECT id, email_verified FROM users WHERE LOWER(TRIM(email)) = %s OR mobile = %s;",
            (email, mobile),
        )
        matching_users = cur.fetchall()
        if any(u["email_verified"] for u in matching_users):
            raise HTTPException(
                status_code=409,
                detail="An account with this email or mobile already exists. Please sign in.",
            )
        if matching_users:
            # Allow user who never verified OTP to retry signup with a fresh password & OTP
            user_id = int(matching_users[0]["id"])
            if len(matching_users) > 1:
                extra_ids = [int(u["id"]) for u in matching_users[1:]]
                cur.execute("DELETE FROM users WHERE id = ANY(%s) AND email_verified = FALSE;", (extra_ids,))
            cur.execute(
                """
                UPDATE users
                SET full_name = %s, mobile = %s, email = %s, password_hash = %s, updated_at = NOW()
                WHERE id = %s AND email_verified = FALSE;
                """,
                (full_name, mobile, email, hash_argon2(payload.password), user_id),
            )
        else:
            cur.execute(
                """
                INSERT INTO users (full_name, mobile, email, password_hash, email_verified, saved_addresses)
                VALUES (%s, %s, %s, %s, FALSE, '[]'::jsonb)
                RETURNING id;
                """,
                (full_name, mobile, email, hash_argon2(payload.password)),
            )
            user_id = int(cur.fetchone()["id"])
        otp, _ = _create_customer_otp(cur, user_id=user_id, email=email, purpose="signup")
        settings = _get_settings(cur)
        brand = _brand_name(settings)
        conn.commit()
        _send_customer_otp_email(email, otp, "signup", brand)
        return {
            "ok": True,
            "email": email,
            "otp_expires_minutes": CUSTOMER_OTP_EXPIRY_MINUTES,
            "otp_cooldown_seconds": CUSTOMER_OTP_COOLDOWN_SECONDS,
            "message": f"We sent a 6-digit verification code to {email}.",
        }
    finally:
        cur.close()
        conn.close()


@app.post("/api/auth/verify-otp")
def customer_verify_otp(payload: CustomerVerifyOtpIn, request: Request, response: Response):
    check_rate_limit(request, "cust_verify_otp", 20, 900)
    email = _normalize_email(payload.email)
    otp_in = (payload.otp or "").strip()
    if not re.fullmatch(r"\d{6}", otp_in):
        raise HTTPException(status_code=400, detail="Enter the 6-digit OTP code.")

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            """
            SELECT id, user_id, otp_hash, pending_order_id, attempts, expires_at, consumed_at
            FROM email_otps
            WHERE LOWER(email) = %s AND purpose = 'signup' AND consumed_at IS NULL
            ORDER BY created_at DESC
            LIMIT 1;
            """,
            (email,),
        )
        otp_row = cur.fetchone()
        if not otp_row or otp_row["expires_at"] <= utcnow():
            raise HTTPException(status_code=400, detail="OTP expired or not found. Please request a new code.")
        if int(otp_row["attempts"] or 0) >= CUSTOMER_OTP_MAX_ATTEMPTS:
            raise HTTPException(status_code=429, detail="Too many wrong OTP attempts. Please request a new code.")

        if not verify_argon2(otp_in, otp_row["otp_hash"]):
            cur.execute("UPDATE email_otps SET attempts = attempts + 1 WHERE id = %s;", (otp_row["id"],))
            conn.commit()
            remaining = max(0, CUSTOMER_OTP_MAX_ATTEMPTS - (int(otp_row["attempts"] or 0) + 1))
            if remaining == 0:
                raise HTTPException(status_code=429, detail="Too many wrong OTP attempts. Please request a new code.")
            raise HTTPException(status_code=400, detail=f"Invalid OTP code. {remaining} attempt(s) left.")

        cur.execute("UPDATE email_otps SET consumed_at = NOW() WHERE id = %s;", (otp_row["id"],))

        cur.execute(
            """
            UPDATE users
            SET email_verified = TRUE, updated_at = NOW()
            WHERE LOWER(TRIM(email)) = %s
            RETURNING id, full_name, mobile, email, email_verified, saved_addresses;
            """,
            (email,),
        )
        user = cur.fetchone()
        if not user:
            raise HTTPException(status_code=404, detail="Account not found.")

        # Strict SINGLE-ORDER linking: only the order placed during that checkout
        linked_order_id = _link_single_order_if_valid(
            cur,
            user_id=int(user["id"]),
            order_id=payload.order_id,
            order_token=payload.order_token,
            required_pending_order_id=otp_row["pending_order_id"],
        )

        raw_token = _create_customer_session(cur, int(user["id"]))
        conn.commit()
        _set_customer_session_cookie(response, request, raw_token)
        return {
            "ok": True,
            "user": _serialize_user(user),
            "linked_order_id": linked_order_id,
            "message": (
                f"Account verified! Order #{linked_order_id} is linked to your account."
                if linked_order_id
                else "Account verified and signed in!"
            ),
        }
    finally:
        cur.close()
        conn.close()


@app.post("/api/auth/resend-otp")
def customer_resend_otp(payload: CustomerResendOtpIn, request: Request):
    check_rate_limit(request, "cust_resend_otp", 10, 900)
    email = _normalize_email(payload.email)

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            "SELECT id, email_verified FROM users WHERE LOWER(TRIM(email)) = %s LIMIT 1;",
            (email,),
        )
        user = cur.fetchone()
        generic_msg = "If your email is pending verification, a new 6-digit OTP has been sent."
        if not user or user["email_verified"]:
            return {"ok": True, "message": generic_msg}

        pending_order_id = None
        if payload.order_id and payload.order_token:
            cur.execute(
                "SELECT id, user_id, order_token_hash FROM orders WHERE id = %s;",
                (int(payload.order_id),),
            )
            ord_row = cur.fetchone()
            if (
                ord_row
                and ord_row["user_id"] is None
                and ord_row["order_token_hash"]
                and hmac.compare_digest(sha256_hex(payload.order_token.strip()), ord_row["order_token_hash"])
            ):
                pending_order_id = int(ord_row["id"])

        otp, _ = _create_customer_otp(
            cur,
            user_id=int(user["id"]),
            email=email,
            purpose="signup",
            pending_order_id=pending_order_id,
        )
        settings = _get_settings(cur)
        brand = _brand_name(settings)
        conn.commit()
        _send_customer_otp_email(email, otp, "signup", brand, order_id=pending_order_id)
        return {
            "ok": True,
            "otp_cooldown_seconds": CUSTOMER_OTP_COOLDOWN_SECONDS,
            "otp_expires_minutes": CUSTOMER_OTP_EXPIRY_MINUTES,
            "message": generic_msg,
        }
    finally:
        cur.close()
        conn.close()


@app.post("/api/auth/login")
def customer_login(payload: CustomerLoginIn, request: Request, response: Response):
    check_rate_limit(request, "cust_login", 20, 300)
    identifier = (payload.identifier or "").strip()
    if not identifier or not payload.password:
        raise HTTPException(status_code=400, detail="Enter your email or mobile number and password.")

    conn = get_db()
    cur = conn.cursor()
    try:
        if "@" in identifier:
            cur.execute(
                "SELECT * FROM users WHERE LOWER(TRIM(email)) = %s LIMIT 1;",
                (identifier.lower(),),
            )
        else:
            mobile_digits = re.sub(r"\D+", "", identifier)
            if len(mobile_digits) == 12 and mobile_digits.startswith("91"):
                mobile_digits = mobile_digits[2:]
            elif len(mobile_digits) == 11 and mobile_digits.startswith("0"):
                mobile_digits = mobile_digits[1:]
            cur.execute("SELECT * FROM users WHERE mobile = %s LIMIT 1;", (mobile_digits,))

        user = cur.fetchone()
        if not user or not verify_argon2(payload.password, user["password_hash"]):
            raise HTTPException(status_code=401, detail="Invalid email/mobile or password.")

        if not user["email_verified"]:
            return Response(
                content=json.dumps({
                    "detail": "Please verify your email OTP before signing in.",
                    "code": "email_unverified",
                    "email": user["email"],
                }),
                status_code=403,
                media_type="application/json",
            )

        linked_order_id = _link_single_order_if_valid(
            cur,
            user_id=int(user["id"]),
            order_id=payload.link_order_id,
            order_token=payload.link_order_token,
        )

        raw_token = _create_customer_session(cur, int(user["id"]))
        conn.commit()
        _set_customer_session_cookie(response, request, raw_token)
        return {
            "ok": True,
            "user": _serialize_user(user),
            "linked_order_id": linked_order_id,
            "message": (
                f"Signed in! Order #{linked_order_id} linked to your account."
                if linked_order_id
                else "Signed in successfully!"
            ),
        }
    finally:
        cur.close()
        conn.close()


@app.post("/api/auth/logout")
def customer_logout(request: Request, response: Response):
    raw_token = request.cookies.get(CUSTOMER_COOKIE_NAME, "").strip()
    if raw_token:
        conn = get_db()
        cur = conn.cursor()
        try:
            cur.execute("DELETE FROM user_sessions WHERE token_hash = %s;", (sha256_hex(raw_token),))
            conn.commit()
        finally:
            cur.close()
            conn.close()
    _clear_session_cookie(response, request, CUSTOMER_COOKIE_NAME)
    return {"ok": True}


@app.post("/api/auth/forgot-password")
def customer_forgot_password(payload: CustomerForgotPasswordIn, request: Request):
    check_rate_limit(request, "cust_forgot_pwd", 10, 900)
    email = _normalize_email(payload.email)
    generic_msg = "If an account exists for that email, a 6-digit reset code has been sent."

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT id FROM users WHERE LOWER(TRIM(email)) = %s LIMIT 1;", (email,))
        user = cur.fetchone()
        if not user:
            return {"ok": True, "message": generic_msg}

        try:
            otp, _ = _create_customer_otp(cur, user_id=int(user["id"]), email=email, purpose="forgot_password")
        except HTTPException:
            # Always return generic response to prevent account enumeration
            return {"ok": True, "message": generic_msg, "otp_cooldown_seconds": CUSTOMER_OTP_COOLDOWN_SECONDS}

        settings = _get_settings(cur)
        brand = _brand_name(settings)
        conn.commit()
        _send_customer_otp_email(email, otp, "forgot_password", brand)
        return {
            "ok": True,
            "message": generic_msg,
            "otp_cooldown_seconds": CUSTOMER_OTP_COOLDOWN_SECONDS,
            "otp_expires_minutes": CUSTOMER_OTP_EXPIRY_MINUTES,
        }
    finally:
        cur.close()
        conn.close()


@app.post("/api/auth/reset-password")
def customer_reset_password(payload: CustomerResetPasswordIn, request: Request):
    check_rate_limit(request, "cust_reset_pwd", 15, 900)
    email = _normalize_email(payload.email)
    otp_in = (payload.otp or "").strip()
    if not re.fullmatch(r"\d{6}", otp_in):
        raise HTTPException(status_code=400, detail="Enter the 6-digit OTP code.")
    if payload.new_password != payload.confirm_password:
        raise HTTPException(status_code=400, detail="Passwords do not match.")
    _validate_strong_password(payload.new_password)

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            """
            SELECT id, user_id, otp_hash, attempts, expires_at
            FROM email_otps
            WHERE LOWER(email) = %s AND purpose = 'forgot_password' AND consumed_at IS NULL
            ORDER BY created_at DESC
            LIMIT 1;
            """,
            (email,),
        )
        otp_row = cur.fetchone()
        if not otp_row or otp_row["expires_at"] <= utcnow():
            raise HTTPException(status_code=400, detail="OTP expired or invalid. Please request a new code.")
        if int(otp_row["attempts"] or 0) >= CUSTOMER_OTP_MAX_ATTEMPTS:
            raise HTTPException(status_code=429, detail="Too many wrong OTP attempts. Please request a new code.")
        if not verify_argon2(otp_in, otp_row["otp_hash"]):
            cur.execute("UPDATE email_otps SET attempts = attempts + 1 WHERE id = %s;", (otp_row["id"],))
            conn.commit()
            raise HTTPException(status_code=400, detail="Invalid OTP code.")

        cur.execute("UPDATE email_otps SET consumed_at = NOW() WHERE id = %s;", (otp_row["id"],))
        cur.execute(
            """
            UPDATE users
            SET password_hash = %s, email_verified = TRUE, updated_at = NOW()
            WHERE LOWER(TRIM(email)) = %s
            RETURNING id;
            """,
            (hash_argon2(payload.new_password), email),
        )
        user_row = cur.fetchone()
        if user_row:
            cur.execute("DELETE FROM user_sessions WHERE user_id = %s;", (user_row["id"],))
        conn.commit()
        return {"ok": True, "message": "Password updated successfully! You can now sign in."}
    finally:
        cur.close()
        conn.close()


@app.get("/api/me")
def customer_me(request: Request):
    conn = get_db()
    cur = conn.cursor()
    try:
        user = _require_customer(request, cur, conn)
        settings = _get_settings(cur)
        cancel_mins = _int_setting(settings, "cancel_window_minutes", CANCEL_WINDOW_MINUTES, 1, 60)
        addon_mins = _int_setting(settings, "addon_window_minutes", ADDON_WINDOW_MINUTES, 1, 60)

        cur.execute(
            """
            SELECT o.id, o.user_id, o.store_id, o.store_name_snapshot, o.location_id, o.location_name_snapshot,
                   o.customer_name, o.customer_mobile, o.subtotal, o.delivery_fee, o.total_amount,
                   o.status, o.addon_count, o.created_at,
                   EXTRACT(EPOCH FROM (NOW() - o.created_at)) AS elapsed_secs
            FROM orders o
            WHERE o.user_id = %s
            ORDER BY o.created_at DESC
            LIMIT 25;
            """,
            (user["id"],),
        )
        rows = cur.fetchall()
        order_ids = [r["id"] for r in rows]
        items_map = _fetch_order_items_map(cur, order_ids) if order_ids else {}
        orders = [_serialize_customer_order(r, items_map, cancel_mins, addon_mins) for r in rows]
        return {
            "user": _serialize_user(user),
            "orders": orders,
        }
    finally:
        cur.close()
        conn.close()


def _resolve_last_order(cur, conn, request: Request, order_id: Optional[int], order_token: Optional[str]) -> dict:
    current_user = _get_optional_customer(request, cur, conn)
    settings = _get_settings(cur)
    cancel_mins = _int_setting(settings, "cancel_window_minutes", CANCEL_WINDOW_MINUTES, 1, 60)
    addon_mins = _int_setting(settings, "addon_window_minutes", ADDON_WINDOW_MINUTES, 1, 60)

    if current_user:
        if order_id:
            cur.execute(
                """
                SELECT o.id, o.user_id, o.store_id, o.store_name_snapshot, o.location_id, o.location_name_snapshot,
                       o.customer_name, o.subtotal, o.delivery_fee, o.total_amount,
                       o.status, o.addon_count, o.created_at,
                       EXTRACT(EPOCH FROM (NOW() - o.created_at)) AS elapsed_secs
                FROM orders o
                WHERE o.id = %s;
                """,
                (int(order_id),),
            )
            row = cur.fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="Order not found.")
            if row["user_id"] is None or int(row["user_id"]) != int(current_user["id"]):
                raise HTTPException(status_code=403, detail="Saved order does not belong to the signed-in account.")
        else:
            cur.execute(
                """
                SELECT o.id, o.user_id, o.store_id, o.store_name_snapshot, o.location_id, o.location_name_snapshot,
                       o.customer_name, o.subtotal, o.delivery_fee, o.total_amount,
                       o.status, o.addon_count, o.created_at,
                       EXTRACT(EPOCH FROM (NOW() - o.created_at)) AS elapsed_secs
                FROM orders o
                WHERE o.user_id = %s
                ORDER BY o.created_at DESC
                LIMIT 1;
                """,
                (current_user["id"],),
            )
            row = cur.fetchone()
            if not row:
                return {"order": None}
        items_map = _fetch_order_items_map(cur, [row["id"]])
        return {"order": _serialize_customer_order(row, items_map, cancel_mins, addon_mins)}

    # Guest path: strict order_id + silent order_token verification
    if not order_id or not order_token:
        raise HTTPException(status_code=401, detail="Sign in or provide a valid order token.")

    cur.execute(
        """
        SELECT o.id, o.user_id, o.store_id, o.store_name_snapshot, o.location_id, o.location_name_snapshot,
               o.customer_name, o.subtotal, o.delivery_fee, o.total_amount,
               o.status, o.order_token_hash, o.addon_count, o.created_at,
               EXTRACT(EPOCH FROM (NOW() - o.created_at)) AS elapsed_secs
        FROM orders o
        WHERE o.id = %s;
        """,
        (int(order_id),),
    )
    row = cur.fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Order not found.")
    if not row["order_token_hash"] or not hmac.compare_digest(sha256_hex(order_token.strip()), row["order_token_hash"]):
        raise HTTPException(status_code=403, detail="Saved order hint is invalid or mismatched.")
    if row["user_id"] is not None:
        raise HTTPException(status_code=403, detail="This order belongs to an account. Please sign in.")
    items_map = _fetch_order_items_map(cur, [row["id"]])
    return {"order": _serialize_customer_order(row, items_map, cancel_mins, addon_mins)}


@app.post("/api/orders/last")
def post_last_order(payload: CustomerLastOrderIn, request: Request):
    check_rate_limit(request, "orders_last", 40, 600)
    conn = get_db()
    cur = conn.cursor()
    try:
        return _resolve_last_order(cur, conn, request, payload.order_id, payload.order_token)
    finally:
        cur.close()
        conn.close()


@app.get("/api/orders/last")
def get_last_order(
    request: Request,
    order_id: Optional[int] = Query(default=None),
    order_token: Optional[str] = Query(default=None),
):
    check_rate_limit(request, "orders_last", 40, 600)
    conn = get_db()
    cur = conn.cursor()
    try:
        return _resolve_last_order(cur, conn, request, order_id, order_token)
    finally:
        cur.close()
        conn.close()


# --- Blood Donors & Urgent Blood Requests ---
class BloodDonorIn(BaseModel):
    name: str
    mobile: str
    blood_group: str
    location_id: Optional[int] = None
    area_note: Optional[str] = ""


class BloodRequestIn(BaseModel):
    patient_name: str
    blood_group: str
    units: Optional[str] = ""
    location_id: Optional[int] = None
    hospital_city_text: Optional[str] = ""
    hospital_address: str
    mobile: str
    notes: Optional[str] = ""


@app.get("/api/public/blood/donors")
def list_blood_donors(blood_group: Optional[str] = None, location_id: Optional[int] = None):
    conn = get_db()
    cur = conn.cursor()
    try:
        clauses = ["bd.is_available = TRUE"]
        params = []
        if blood_group and blood_group.upper() in VALID_BLOOD_GROUPS:
            clauses.append("bd.blood_group = %s")
            params.append(blood_group.upper())
        if location_id:
            clauses.append("bd.location_id = %s")
            params.append(location_id)
        where_sql = " AND ".join(clauses)
        cur.execute(
            f"""
            SELECT bd.id, bd.name, bd.mobile, bd.blood_group, bd.location_id,
                   l.name_en AS location_name, bd.area_note
            FROM blood_donors bd
            LEFT JOIN locations l ON l.id = bd.location_id
            WHERE {where_sql}
            ORDER BY bd.id DESC;
            """,
            tuple(params),
        )
        return {"donors": cur.fetchall()}
    finally:
        cur.close()
        conn.close()


@app.post("/api/public/blood/donors")
def add_blood_donor(payload: BloodDonorIn, request: Request):
    check_rate_limit(request, "blood_donor", 10, 1800)
    bg = payload.blood_group.strip().upper()
    if bg not in VALID_BLOOD_GROUPS:
        raise HTTPException(status_code=400, detail="Select a valid blood group.")
    mobile = _clean_mobile(payload.mobile, "mobile number")

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            """
            INSERT INTO blood_donors (name, mobile, blood_group, location_id, area_note, is_available)
            VALUES (%s, %s, %s, %s, %s, TRUE)
            RETURNING id;
            """,
            (payload.name.strip()[:80], mobile, bg, payload.location_id, (payload.area_note or "").strip()[:80]),
        )
        donor_id = cur.fetchone()["id"]
        conn.commit()
        return {"message": "Thank you! Your donor details are now listed.", "id": donor_id}
    finally:
        cur.close()
        conn.close()


@app.get("/api/public/blood/requests")
def list_active_blood_requests():
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            """
            SELECT br.id, br.patient_name, br.blood_group, br.units,
                   br.location_id, l.name_en AS location_name,
                   br.hospital_city_text, br.hospital_address, br.mobile, br.notes, br.created_at
            FROM blood_requests br
            LEFT JOIN locations l ON l.id = br.location_id
            WHERE br.is_active = TRUE AND br.expires_at > NOW()
            ORDER BY br.created_at DESC;
            """
        )
        rows = []
        for r in cur.fetchall():
            r["created_at"] = r["created_at"].isoformat() if r["created_at"] else ""
            r["city_display"] = (r["hospital_city_text"] or r["location_name"] or "").strip()
            rows.append(r)
        return {"requests": rows}
    finally:
        cur.close()
        conn.close()


@app.post("/api/public/blood/requests")
def create_blood_request(payload: BloodRequestIn, request: Request):
    check_rate_limit(request, "blood_req", 8, 1800)
    bg = payload.blood_group.strip().upper()
    if bg not in VALID_BLOOD_GROUPS:
        raise HTTPException(status_code=400, detail="Select a valid blood group.")
    mobile = _clean_mobile(payload.mobile, "contact mobile number")

    conn = get_db()
    cur = conn.cursor()
    try:
        settings = _get_settings(cur)
        expiry_hours = _int_setting(settings, "blood_expiry_hours", 48, 1, 168)
        expires_at = utcnow() + timedelta(hours=expiry_hours)
        cur.execute(
            """
            INSERT INTO blood_requests (
                patient_name, blood_group, units, location_id, hospital_city_text,
                hospital_address, mobile, notes, is_active, expires_at
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, TRUE, %s)
            RETURNING id;
            """,
            (
                payload.patient_name.strip()[:80],
                bg,
                (payload.units or "").strip()[:40],
                payload.location_id,
                (payload.hospital_city_text or "").strip()[:60],
                payload.hospital_address.strip()[:200],
                mobile,
                (payload.notes or "").strip()[:160],
                expires_at,
            ),
        )
        req_id = cur.fetchone()["id"]
        conn.commit()
        return {"message": "Urgent blood request posted across all cities.", "id": req_id}
    finally:
        cur.close()
        conn.close()


# ==========================================
# SHOPKEEPER (OWNER) AUTH & PORTAL APIs
# ==========================================
class OwnerRegisterIn(BaseModel):
    store_name: str
    owner_name: str
    address: str
    location_id: int
    mobile: str
    email: str
    password: str
    confirm_password: str
    category_id: Optional[int] = None
    requested_category: Optional[str] = ""
    image_url: Optional[str] = ""


class VerifyOtpIn(BaseModel):
    email: str
    otp: str


class OwnerLoginIn(BaseModel):
    identifier: str
    password: str


class ForgotPasswordIn(BaseModel):
    email: str


class ResetPasswordIn(BaseModel):
    email: str
    otp: str
    new_password: str
    confirm_password: str


@app.get("/api/owner/meta")
def owner_meta():
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT id, name_en, name_ta, slug, delivery_fee, is_active FROM locations ORDER BY display_order ASC, id ASC;")
        locations = cur.fetchall()
        for l in locations:
            l["delivery_fee"] = float(l["delivery_fee"])
        cur.execute("SELECT id, name_en, name_ta FROM categories ORDER BY display_order ASC, id ASC;")
        categories = cur.fetchall()
        settings = _get_settings(cur)
        pub = _public_settings(settings)
        return {"locations": locations, "categories": categories, "settings": pub}
    finally:
        cur.close()
        conn.close()


@app.post("/api/owner/register")
def owner_register(payload: OwnerRegisterIn, request: Request):
    check_rate_limit(request, "owner_register", 6, 900)
    if payload.password != payload.confirm_password:
        raise HTTPException(status_code=400, detail="Passwords do not match.")
    if len(payload.password) < 4:
        raise HTTPException(status_code=400, detail="Password must be at least 4 characters.")

    email = payload.email.strip().lower()
    mobile = _clean_mobile(payload.mobile, "mobile number")
    img_url = _clean_optional_url(payload.image_url)
    pw_hash = hash_secret(payload.password)

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT id, name_en FROM locations WHERE id = %s;", (payload.location_id,))
        loc = cur.fetchone()
        if not loc:
            raise HTTPException(status_code=400, detail="Please select a valid city / village.")

        cur.execute("SELECT id, status FROM stores WHERE LOWER(email) = %s OR mobile = %s;", (email, mobile))
        existing = cur.fetchone()
        if existing:
            if existing["status"] == "pending_otp":
                cur.execute(
                    """
                    UPDATE stores
                    SET store_name=%s, owner_name=%s, address=%s, location_id=%s, mobile=%s, email=%s,
                        password_hash=%s, category_id=%s, requested_category=%s, image_url=%s
                    WHERE id=%s;
                    """,
                    (
                        payload.store_name.strip(),
                        payload.owner_name.strip(),
                        payload.address.strip(),
                        payload.location_id,
                        mobile,
                        email,
                        pw_hash,
                        payload.category_id,
                        (payload.requested_category or "").strip(),
                        img_url,
                        existing["id"],
                    ),
                )
            else:
                raise HTTPException(status_code=400, detail="A store with this mobile number or email already exists.")
        else:
            cur.execute(
                """
                INSERT INTO stores (
                    location_id, store_name, owner_name, address, mobile, email,
                    password_hash, category_id, requested_category, image_url, status
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, 'pending_otp');
                """,
                (
                    payload.location_id,
                    payload.store_name.strip(),
                    payload.owner_name.strip(),
                    payload.address.strip(),
                    mobile,
                    email,
                    pw_hash,
                    payload.category_id,
                    (payload.requested_category or "").strip(),
                    img_url,
                ),
            )

        otp = f"{secrets.randbelow(900000) + 100000}"
        expires_at = utcnow() + timedelta(minutes=OTP_EXPIRY_MINUTES)
        cur.execute("DELETE FROM otp_codes WHERE email = %s AND purpose = 'signup';", (email,))
        cur.execute(
            "INSERT INTO otp_codes (email, otp_hash, purpose, attempts, expires_at) VALUES (%s, %s, 'signup', 0, %s);",
            (email, sha256_hex(f"{email}:{otp}"), expires_at),
        )
        settings = _get_settings(cur)
        brand = _brand_name(settings)
        conn.commit()

        send_email(
            email,
            f"[{brand} • {loc['name_en']}] Store Registration OTP: {otp}",
            f"<h2>{html.escape(brand)}</h2><p>Your OTP to verify your store registration in <b>{html.escape(loc['name_en'])}</b> is: <b style='font-size:22px;'>{otp}</b></p><p>Valid for {OTP_EXPIRY_MINUTES} minutes.</p>",
            sender_name=brand,
        )
        return {"message": "OTP sent to your email. Please enter it to submit your store for Admin approval."}
    finally:
        cur.close()
        conn.close()


def _verify_otp_row(cur, conn, email: str, purpose: str, otp_in: str):
    cur.execute(
        """
        SELECT id, otp_hash, attempts
        FROM otp_codes
        WHERE email = %s AND purpose = %s AND expires_at > NOW()
        ORDER BY id DESC LIMIT 1;
        """,
        (email, purpose),
    )
    row = cur.fetchone()
    if not row:
        raise HTTPException(status_code=400, detail="OTP expired or not found. Please request a new OTP.")
    if (row["attempts"] or 0) >= MAX_OTP_ATTEMPTS:
        raise HTTPException(status_code=429, detail="Too many wrong OTP tries. Please request a new OTP.")

    expected_hash = sha256_hex(f"{email}:{otp_in.strip()}")
    if not hmac.compare_digest(expected_hash, row["otp_hash"] or ""):
        cur.execute("UPDATE otp_codes SET attempts = attempts + 1 WHERE id = %s;", (row["id"],))
        conn.commit()
        raise HTTPException(status_code=400, detail="Invalid OTP code.")

    cur.execute("DELETE FROM otp_codes WHERE email = %s AND purpose = %s;", (email, purpose))


@app.post("/api/owner/verify-otp")
def owner_verify_otp(payload: VerifyOtpIn, request: Request):
    check_rate_limit(request, "owner_verify", 15, 900)
    email = payload.email.strip().lower()
    conn = get_db()
    cur = conn.cursor()
    try:
        _verify_otp_row(cur, conn, email, "signup", payload.otp)
        cur.execute("UPDATE stores SET status = 'pending_approval' WHERE LOWER(email) = %s;", (email,))
        conn.commit()
        return {"message": "Email verified! Your store has been sent to Admin for approval."}
    finally:
        cur.close()
        conn.close()


@app.post("/api/owner/login")
def owner_login(payload: OwnerLoginIn, request: Request, response: Response):
    check_rate_limit(request, "owner_login", 15, 300)
    identifier = payload.identifier.strip()
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            "SELECT * FROM stores WHERE LOWER(email) = LOWER(%s) OR mobile = %s;",
            (identifier, identifier),
        )
        store = cur.fetchone()
        if not store or not verify_secret(payload.password, store["password_hash"]):
            raise HTTPException(status_code=401, detail="Invalid mobile/email or password.")

        settings = _get_settings(cur)
        if store["status"] == "pending_otp":
            raise HTTPException(status_code=403, detail="Please complete your email OTP verification first.")
        if store["status"] == "pending_approval":
            raise HTTPException(status_code=403, detail=settings.get("admin_support_text", "Your store is pending Admin approval."))
        if store["status"] != "approved" or store["is_hidden"]:
            raise HTTPException(status_code=403, detail="Store is currently inactive. Please contact Admin.")

        raw_token = create_db_session(cur, "owner", store["id"])
        conn.commit()
        _set_session_cookie(response, request, OWNER_COOKIE_NAME, raw_token)
        return {"ok": True, "store_id": store["id"], "store_name": store["store_name"]}
    finally:
        cur.close()
        conn.close()


@app.post("/api/owner/logout")
def owner_logout(request: Request, response: Response):
    raw_token = request.cookies.get(OWNER_COOKIE_NAME, "").strip()
    if raw_token:
        conn = get_db()
        cur = conn.cursor()
        try:
            cur.execute("DELETE FROM user_sessions WHERE token_hash = %s;", (sha256_hex(raw_token),))
            conn.commit()
        finally:
            cur.close()
            conn.close()
    _clear_session_cookie(response, request, OWNER_COOKIE_NAME)
    return {"ok": True}


@app.post("/api/owner/forgot-password")
def owner_forgot_password(payload: ForgotPasswordIn, request: Request):
    check_rate_limit(request, "owner_forgot", 6, 900)
    email = payload.email.strip().lower()
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT id FROM stores WHERE LOWER(email) = %s;", (email,))
        if not cur.fetchone():
            raise HTTPException(status_code=404, detail="No store found with this email.")

        otp = f"{secrets.randbelow(900000) + 100000}"
        expires_at = utcnow() + timedelta(minutes=OTP_EXPIRY_MINUTES)
        cur.execute("DELETE FROM otp_codes WHERE email = %s AND purpose = 'forgot_password';", (email,))
        cur.execute(
            "INSERT INTO otp_codes (email, otp_hash, purpose, attempts, expires_at) VALUES (%s, %s, 'forgot_password', 0, %s);",
            (email, sha256_hex(f"{email}:{otp}"), expires_at),
        )
        settings = _get_settings(cur)
        brand = _brand_name(settings)
        conn.commit()

        send_email(
            email,
            f"[{brand}] Password Reset OTP: {otp}",
            f"<h2>{html.escape(brand)}</h2><p>Your password reset OTP is: <b style='font-size:22px;'>{otp}</b></p><p>Valid for {OTP_EXPIRY_MINUTES} minutes.</p>",
            sender_name=brand,
        )
        return {"message": "Password reset OTP sent to your email."}
    finally:
        cur.close()
        conn.close()


@app.post("/api/owner/reset-password")
def owner_reset_password(payload: ResetPasswordIn, request: Request):
    check_rate_limit(request, "owner_reset", 10, 900)
    if payload.new_password != payload.confirm_password:
        raise HTTPException(status_code=400, detail="Passwords do not match.")
    if len(payload.new_password) < 4:
        raise HTTPException(status_code=400, detail="Password must be at least 4 characters.")

    email = payload.email.strip().lower()
    conn = get_db()
    cur = conn.cursor()
    try:
        _verify_otp_row(cur, conn, email, "forgot_password", payload.otp)
        cur.execute(
            "UPDATE stores SET password_hash = %s WHERE LOWER(email) = %s RETURNING id;",
            (hash_secret(payload.new_password), email),
        )
        row = cur.fetchone()
        if row:
            cur.execute("DELETE FROM user_sessions WHERE store_id = %s;", (row["id"],))
        conn.commit()
        return {"message": "Password updated successfully! You can now log in."}
    finally:
        cur.close()
        conn.close()


def _fetch_store_dashboard_items(cur, store_id: int, category_id: Optional[int]) -> List[dict]:
    cur.execute(
        """
        SELECT
            si.id AS inventory_id,
            si.master_product_id,
            COALESCE(mp.name_en, si.custom_name_en) AS name_en,
            COALESCE(mp.name_ta, si.custom_name_ta) AS name_ta,
            si.unit,
            si.price,
            si.in_stock,
            si.is_approved
        FROM store_inventory si
        LEFT JOIN master_products mp ON si.master_product_id = mp.id
        WHERE si.store_id = %s
          AND si.is_hidden = FALSE
          AND (mp.id IS NULL OR mp.is_hidden = FALSE)
        ORDER BY name_en ASC, si.id ASC;
        """,
        (store_id,),
    )
    saved_rows = cur.fetchall()
    used_master_ids = {r["master_product_id"] for r in saved_rows if r["master_product_id"] is not None}

    items = [
        {
            "inventory_id": r["inventory_id"],
            "master_product_id": r["master_product_id"],
            "name_en": r["name_en"],
            "name_ta": r["name_ta"] or "",
            "unit": r["unit"],
            "price": float(r["price"]) if r["price"] is not None else None,
            "in_stock": r["in_stock"],
            "is_approved": r["is_approved"],
        }
        for r in saved_rows
    ]

    if category_id:
        cur.execute(
            """
            SELECT id, name_en, name_ta, default_unit
            FROM master_products
            WHERE category_id = %s AND is_approved = TRUE AND is_hidden = FALSE
            ORDER BY name_en ASC;
            """,
            (category_id,),
        )
        for mp in cur.fetchall():
            if mp["id"] not in used_master_ids:
                items.append(
                    {
                        "inventory_id": None,
                        "master_product_id": mp["id"],
                        "name_en": mp["name_en"],
                        "name_ta": mp["name_ta"] or "",
                        "unit": mp["default_unit"],
                        "price": None,
                        "in_stock": False,
                        "is_approved": True,
                    }
                )

    items.sort(key=lambda x: ((x["name_en"] or "").lower(), x["inventory_id"] or 0))
    return items


@app.get("/api/owner/dashboard")
def owner_dashboard(store_id: int = Depends(require_owner)):
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            """
            SELECT s.id, s.store_name, s.owner_name, s.address, s.mobile, s.email,
                   s.category_id, s.location_id, s.is_open,
                   c.name_en AS category_name,
                   l.name_en AS location_name, l.delivery_fee
            FROM stores s
            LEFT JOIN categories c ON s.category_id = c.id
            LEFT JOIN locations l ON s.location_id = l.id
            WHERE s.id = %s;
            """,
            (store_id,),
        )
        store = cur.fetchone()
        store["delivery_fee"] = float(store["delivery_fee"] or 0)
        settings = _get_settings(cur)
        return {
            "store": store,
            "shopkeeper_caption": settings.get("shopkeeper_caption", ""),
            "settings": _public_settings(settings),
            "items": _fetch_store_dashboard_items(cur, store_id, store["category_id"]),
        }
    finally:
        cur.close()
        conn.close()


class ToggleOpenIn(BaseModel):
    is_open: bool


@app.post("/api/owner/toggle-open")
def owner_toggle_open(payload: ToggleOpenIn, store_id: int = Depends(require_owner)):
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("UPDATE stores SET is_open = %s WHERE id = %s;", (payload.is_open, store_id))
        conn.commit()
        return {"is_open": payload.is_open}
    finally:
        cur.close()
        conn.close()


class SaveInventoryItemIn(BaseModel):
    inventory_id: Optional[int] = None
    master_product_id: Optional[int] = None
    custom_name_en: Optional[str] = ""
    custom_name_ta: Optional[str] = ""
    unit: str
    price: Optional[float] = None
    in_stock: bool = False


@app.post("/api/owner/inventory/save")
def owner_save_inventory_item(payload: SaveInventoryItemIn, store_id: int = Depends(require_owner)):
    if payload.in_stock and (payload.price is None or payload.price <= 0):
        raise HTTPException(status_code=400, detail="Enter a valid price to mark item In Stock.")

    conn = get_db()
    cur = conn.cursor()
    try:
        if payload.inventory_id:
            cur.execute(
                """
                UPDATE store_inventory
                SET unit = %s, price = %s, in_stock = %s, updated_at = NOW()
                WHERE id = %s AND store_id = %s
                RETURNING id;
                """,
                (payload.unit.strip(), payload.price, payload.in_stock, payload.inventory_id, store_id),
            )
            row = cur.fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="Product row not found for your store.")
            inv_id = row["id"]
        else:
            cur.execute(
                """
                INSERT INTO store_inventory (
                    store_id, master_product_id, custom_name_en, custom_name_ta,
                    unit, price, in_stock, is_approved
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, TRUE)
                RETURNING id;
                """,
                (
                    store_id,
                    payload.master_product_id,
                    (payload.custom_name_en or "").strip(),
                    (payload.custom_name_ta or "").strip(),
                    payload.unit.strip(),
                    payload.price,
                    payload.in_stock,
                ),
            )
            inv_id = cur.fetchone()["id"]
        conn.commit()
        return {"message": "Saved", "inventory_id": inv_id}
    finally:
        cur.close()
        conn.close()


@app.delete("/api/owner/inventory/{inventory_id}")
def owner_delete_inventory_row(inventory_id: int, store_id: int = Depends(require_owner)):
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("DELETE FROM store_inventory WHERE id = %s AND store_id = %s;", (inventory_id, store_id))
        conn.commit()
        return {"message": "Removed"}
    finally:
        cur.close()
        conn.close()


class CustomProductIn(BaseModel):
    name_en: str
    name_ta: Optional[str] = ""
    unit: str
    price: float


@app.post("/api/owner/products/custom")
def owner_submit_custom_product(payload: CustomProductIn, store_id: int = Depends(require_owner)):
    if payload.price <= 0:
        raise HTTPException(status_code=400, detail="Enter a valid price greater than 0.")
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT category_id FROM stores WHERE id = %s;", (store_id,))
        store = cur.fetchone()
        cur.execute(
            """
            INSERT INTO master_products (category_id, name_en, name_ta, default_unit, is_approved, submitted_by_store_id)
            VALUES (%s, %s, %s, %s, FALSE, %s)
            RETURNING id;
            """,
            (store["category_id"], payload.name_en.strip(), (payload.name_ta or "").strip(), payload.unit.strip(), store_id),
        )
        mp_id = cur.fetchone()["id"]
        cur.execute(
            """
            INSERT INTO store_inventory (store_id, master_product_id, unit, price, in_stock, is_approved)
            VALUES (%s, %s, %s, %s, TRUE, FALSE);
            """,
            (store_id, mp_id, payload.unit.strip(), payload.price),
        )
        conn.commit()
        return {"message": "Product sent to Admin for approval. It will appear to customers once approved."}
    finally:
        cur.close()
        conn.close()


@app.get("/api/owner/orders")
def owner_orders(store_id: int = Depends(require_owner)):
    conn = get_db()
    cur = conn.cursor()
    try:
        # Explicitly exclude order_token_hash
        cur.execute(
            """
            SELECT id, store_name_snapshot, location_name_snapshot,
                   customer_name, customer_mobile, customer_address,
                   subtotal, delivery_fee, total_amount, status, addon_count, created_at
            FROM orders
            WHERE store_id = %s
            ORDER BY CASE WHEN status = 'placed' THEN 0 ELSE 1 END, created_at DESC
            LIMIT 40;
            """,
            (store_id,),
        )
        rows = cur.fetchall()
        items_map = _fetch_order_items_map(cur, [r["id"] for r in rows])
        orders = []
        for o in rows:
            orders.append(
                {
                    "id": o["id"],
                    "store_name": o["store_name_snapshot"],
                    "location_name": o["location_name_snapshot"],
                    "customer_name": o["customer_name"],
                    "customer_mobile": o["customer_mobile"],
                    "customer_address": o["customer_address"],
                    "subtotal": float(o["subtotal"]),
                    "delivery_fee": float(o["delivery_fee"]),
                    "total_amount": float(o["total_amount"]),
                    "status": o["status"],
                    "addon_count": o["addon_count"],
                    "created_at": o["created_at"].isoformat() if o["created_at"] else "",
                    "items": items_map.get(o["id"], []),
                }
            )
        return {"orders": orders}
    finally:
        cur.close()
        conn.close()


@app.post("/api/owner/orders/{order_id}/deliver")
def owner_mark_delivered(order_id: int, store_id: int = Depends(require_owner)):
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT id, status FROM orders WHERE id = %s AND store_id = %s;", (order_id, store_id))
        order = cur.fetchone()
        if not order:
            raise HTTPException(status_code=404, detail="Order not found.")
        if order["status"] == "canceled":
            raise HTTPException(status_code=400, detail="This order was canceled.")
        if order["status"] != "delivered":
            cur.execute("UPDATE orders SET status = 'delivered', delivered_at = NOW() WHERE id = %s;", (order_id,))
            conn.commit()
        return {"message": "Order marked as delivered."}
    finally:
        cur.close()
        conn.close()


# ==========================================
# ADMIN AUTH & OVERVIEW
# ==========================================
class AdminLoginIn(BaseModel):
    password: str


@app.post("/api/admin/login")
def admin_login(payload: AdminLoginIn, request: Request, response: Response):
    check_rate_limit(request, "admin_login", 10, 300)
    if not ADMIN_PASSWORD:
        raise HTTPException(status_code=503, detail="ADMIN_PASSWORD is not configured in Render Environment Variables.")
    if not hmac.compare_digest(payload.password, ADMIN_PASSWORD):
        raise HTTPException(status_code=401, detail="Wrong Admin password.")

    conn = get_db()
    cur = conn.cursor()
    try:
        raw_token = create_db_session(cur, "admin")
        conn.commit()
    finally:
        cur.close()
        conn.close()

    _set_session_cookie(response, request, ADMIN_COOKIE_NAME, raw_token)
    return {"ok": True}


@app.post("/api/admin/logout")
def admin_logout(request: Request, response: Response):
    raw_token = request.cookies.get(ADMIN_COOKIE_NAME, "").strip()
    if raw_token:
        conn = get_db()
        cur = conn.cursor()
        try:
            cur.execute("DELETE FROM user_sessions WHERE token_hash = %s;", (sha256_hex(raw_token),))
            conn.commit()
        finally:
            cur.close()
            conn.close()
    _clear_session_cookie(response, request, ADMIN_COOKIE_NAME)
    return {"ok": True}


@app.get("/api/admin/overview")
def admin_overview(_: bool = Depends(require_admin)):
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT COUNT(*) AS c FROM stores WHERE status = 'pending_approval';")
        pending_stores = cur.fetchone()["c"]
        cur.execute("SELECT COUNT(*) AS c FROM stores WHERE status = 'approved' AND is_hidden = FALSE;")
        active_stores = cur.fetchone()["c"]
        cur.execute("SELECT COUNT(*) AS c FROM orders WHERE status = 'placed';")
        ongoing_orders = cur.fetchone()["c"]
        cur.execute("SELECT COUNT(*) AS c FROM orders WHERE created_at::date = CURRENT_DATE;")
        today_orders = cur.fetchone()["c"]
        cur.execute("SELECT COUNT(*) AS c FROM orders;")
        total_orders = cur.fetchone()["c"]
        cur.execute("SELECT COUNT(*) AS c FROM blood_requests WHERE is_active = TRUE AND expires_at > NOW();")
        active_blood = cur.fetchone()["c"]
        cur.execute("SELECT COUNT(*) AS c FROM master_products WHERE is_approved = FALSE;")
        pending_products = cur.fetchone()["c"]

        cur.execute(
            """
            SELECT id, name_en, name_ta, slug, delivery_fee,
                   COALESCE(free_delivery_above, 0) AS free_delivery_above,
                   is_active, display_order
            FROM locations
            ORDER BY display_order ASC, id ASC;
            """
        )
        locations = cur.fetchall()
        for l in locations:
            l["delivery_fee"] = float(l["delivery_fee"])
            l["free_delivery_above"] = float(l["free_delivery_above"] or 0)

        return {
            "stats": {
                "pending_stores": pending_stores,
                "active_stores": active_stores,
                "ongoing_orders": ongoing_orders,
                "today_orders": today_orders,
                "total_orders": total_orders,
                "active_blood": active_blood,
                "pending_products": pending_products,
            },
            "settings": _get_settings(cur),
            "locations": locations,
        }
    finally:
        cur.close()
        conn.close()


@app.put("/api/admin/settings")
def admin_update_settings(payload: Dict[str, str], _: bool = Depends(require_admin)):
    conn = get_db()
    cur = conn.cursor()
    try:
        for k, v in payload.items():
            if k not in EDITABLE_SETTINGS_KEYS:
                continue
            if k == "brand_logo_url":
                value = _clean_brand_logo(v)
            elif k == "hero_bg_style":
                value = _clean_color_or_gradient(v, DEFAULT_HERO_BG_STYLE, "Hero fallback background")
            elif k == "hero_bg_image_url":
                value = _clean_optional_url(v)
                if value:
                    cur.execute("DELETE FROM site_media WHERE key = 'hero_bg';")
            else:
                value = str(v).strip()
            cur.execute(
                """
                INSERT INTO site_settings (key, value) VALUES (%s, %s)
                ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value;
                """,
                (k, value),
            )
        conn.commit()
        return {"message": "Settings updated."}
    finally:
        cur.close()
        conn.close()


class HeroBgMediaIn(BaseModel):
    image_base64: Optional[str] = None
    image_mime: Optional[str] = None
    image_url: Optional[str] = ""


@app.get("/api/admin/hero-bg")
def admin_get_hero_bg(_: bool = Depends(require_admin)):
    conn = get_db()
    cur = conn.cursor()
    try:
        settings = _get_settings(cur)
        url, is_uploaded = _resolve_hero_bg_info(cur, settings)
        return {"image_url": url, "is_uploaded": is_uploaded}
    finally:
        cur.close()
        conn.close()


@app.post("/api/admin/hero-bg")
def admin_set_hero_bg(payload: HeroBgMediaIn, _: bool = Depends(require_admin)):
    conn = get_db()
    cur = conn.cursor()
    try:
        if payload.image_base64:
            img_bytes, img_mime = _decode_media_with_gif(
                payload.image_base64, payload.image_mime, MAX_HERO_BG_BYTES, "Hero background image"
            )
            cur.execute(
                """
                INSERT INTO site_media (key, image_data, image_mime, image_version, updated_at)
                VALUES ('hero_bg', %s, %s, 1, NOW())
                ON CONFLICT (key) DO UPDATE
                SET image_data = EXCLUDED.image_data,
                    image_mime = EXCLUDED.image_mime,
                    image_version = site_media.image_version + 1,
                    updated_at = NOW();
                """,
                (img_bytes, img_mime),
            )
            cur.execute(
                """
                INSERT INTO site_settings (key, value) VALUES ('hero_bg_image_url', '')
                ON CONFLICT (key) DO UPDATE SET value = '';
                """
            )
            conn.commit()
            settings = _get_settings(cur)
            url, is_uploaded = _resolve_hero_bg_info(cur, settings)
            return {"message": "Hero background image uploaded.", "image_url": url, "is_uploaded": is_uploaded}

        clean_url = _clean_optional_url(payload.image_url)
        if not clean_url:
            raise HTTPException(status_code=400, detail="Attach an image file or enter a valid image URL.")
        cur.execute("DELETE FROM site_media WHERE key = 'hero_bg';")
        cur.execute(
            """
            INSERT INTO site_settings (key, value) VALUES ('hero_bg_image_url', %s)
            ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value;
            """,
            (clean_url,),
        )
        conn.commit()
        return {"message": "Hero background image URL saved.", "image_url": clean_url, "is_uploaded": False}
    finally:
        cur.close()
        conn.close()


@app.delete("/api/admin/hero-bg")
def admin_clear_hero_bg(_: bool = Depends(require_admin)):
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("DELETE FROM site_media WHERE key = 'hero_bg';")
        cur.execute(
            """
            INSERT INTO site_settings (key, value) VALUES ('hero_bg_image_url', '')
            ON CONFLICT (key) DO UPDATE SET value = '';
            """
        )
        conn.commit()
        return {"message": "Hero background image cleared. Showing color/gradient instead.", "image_url": "", "is_uploaded": False}
    finally:
        cur.close()
        conn.close()


# --- Admin: Locations (Hide-Only — NO DELETE API) ---
class LocationIn(BaseModel):
    name_en: str
    name_ta: Optional[str] = ""
    slug: str
    delivery_fee: float = 20
    free_delivery_above: float = 0
    is_active: bool = False
    display_order: int = 0


@app.get("/api/admin/locations")
def admin_list_locations(_: bool = Depends(require_admin)):
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            """
            SELECT l.id, l.name_en, l.name_ta, l.slug, l.delivery_fee,
                   COALESCE(l.free_delivery_above, 0) AS free_delivery_above,
                   l.is_active, l.display_order,
                   (SELECT COUNT(*) FROM stores s WHERE s.location_id = l.id AND s.status = 'approved' AND s.is_hidden = FALSE) AS active_store_count
            FROM locations l
            ORDER BY l.display_order ASC, l.id ASC;
            """
        )
        rows = cur.fetchall()
        for r in rows:
            r["delivery_fee"] = float(r["delivery_fee"])
            r["free_delivery_above"] = float(r["free_delivery_above"] or 0)
        return {"locations": rows}
    finally:
        cur.close()
        conn.close()


@app.post("/api/admin/locations")
def admin_create_location(payload: LocationIn, _: bool = Depends(require_admin)):
    slug = _clean_slug(payload.slug)
    if payload.delivery_fee < 0 or payload.free_delivery_above < 0:
        raise HTTPException(status_code=400, detail="Delivery fees cannot be negative.")
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT id FROM locations WHERE LOWER(slug) = %s;", (slug,))
        if cur.fetchone():
            raise HTTPException(status_code=400, detail=f"Slug '{slug}' is already used by another city.")
        cur.execute(
            """
            INSERT INTO locations (name_en, name_ta, slug, delivery_fee, free_delivery_above, is_active, display_order)
            VALUES (%s, %s, %s, %s, %s, %s, %s)
            RETURNING id;
            """,
            (
                payload.name_en.strip(),
                (payload.name_ta or "").strip(),
                slug,
                payload.delivery_fee,
                payload.free_delivery_above,
                payload.is_active,
                payload.display_order,
            ),
        )
        loc_id = cur.fetchone()["id"]
        conn.commit()
        return {"message": "Location added.", "id": loc_id, "slug": slug}
    finally:
        cur.close()
        conn.close()


@app.put("/api/admin/locations/{loc_id}")
def admin_update_location(loc_id: int, payload: LocationIn, _: bool = Depends(require_admin)):
    slug = _clean_slug(payload.slug)
    if payload.delivery_fee < 0 or payload.free_delivery_above < 0:
        raise HTTPException(status_code=400, detail="Delivery fees cannot be negative.")
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT id FROM locations WHERE LOWER(slug) = %s AND id <> %s;", (slug, loc_id))
        if cur.fetchone():
            raise HTTPException(status_code=400, detail=f"Slug '{slug}' is already used by another city.")
        cur.execute(
            """
            UPDATE locations
            SET name_en=%s, name_ta=%s, slug=%s, delivery_fee=%s,
                free_delivery_above=%s, is_active=%s, display_order=%s
            WHERE id=%s
            RETURNING id;
            """,
            (
                payload.name_en.strip(),
                (payload.name_ta or "").strip(),
                slug,
                payload.delivery_fee,
                payload.free_delivery_above,
                payload.is_active,
                payload.display_order,
                loc_id,
            ),
        )
        if not cur.fetchone():
            raise HTTPException(status_code=404, detail="Location not found.")
        conn.commit()
        return {"message": "Location updated."}
    finally:
        cur.close()
        conn.close()


# --- Admin: Stores (Hide-Only — NO DELETE API) ---
@app.get("/api/admin/stores")
def admin_list_stores(location_id: Optional[int] = Query(None), _: bool = Depends(require_admin)):
    conn = get_db()
    cur = conn.cursor()
    try:
        where_sql = "WHERE s.location_id = %s" if location_id else ""
        params = (location_id,) if location_id else ()
        cur.execute(
            f"""
            SELECT s.id, s.location_id, l.name_en AS location_name, s.store_name, s.owner_name,
                   s.address, s.mobile, s.email, s.category_id, s.requested_category,
                   COALESCE(s.fssai_number, '') AS fssai_number,
                   s.fssai_expiry_date, s.fssai_expiry_warned_for,
                   s.image_url, (s.image_data IS NOT NULL) AS has_image, s.image_version,
                   s.status, s.is_hidden, s.is_open, s.created_at, c.name_en AS category_name
            FROM stores s
            LEFT JOIN categories c ON s.category_id = c.id
            LEFT JOIN locations l ON s.location_id = l.id
            {where_sql}
            ORDER BY CASE WHEN s.status = 'pending_approval' THEN 0 ELSE 1 END, s.id DESC;
            """,
            params,
        )
        stores = []
        for s in cur.fetchall():
            img = _img_ver_url("stores", s["id"], s["image_version"]) if s["has_image"] else (s["image_url"] or "")
            s["image_url"] = img
            s["created_at"] = s["created_at"].isoformat() if s["created_at"] else ""
            s["fssai_expiry_date"] = s["fssai_expiry_date"].isoformat() if s["fssai_expiry_date"] else ""
            s["fssai_expiry_warned_for"] = s["fssai_expiry_warned_for"].isoformat() if s["fssai_expiry_warned_for"] else ""
            stores.append(s)
        return {"stores": stores}
    finally:
        cur.close()
        conn.close()


class AdminStoreUpdateIn(BaseModel):
    status: Optional[str] = None
    category_id: Optional[int] = None
    location_id: Optional[int] = None
    store_name: Optional[str] = None
    address: Optional[str] = None
    is_open: Optional[bool] = None
    is_hidden: Optional[bool] = None
    image_url: Optional[str] = None
    image_base64: Optional[str] = None
    image_mime: Optional[str] = None
    clear_image: Optional[bool] = False
    fssai_number: Optional[str] = None
    fssai_expiry_date: Optional[str] = None


@app.put("/api/admin/stores/{store_id}")
def admin_update_store(store_id: int, payload: AdminStoreUpdateIn, _: bool = Depends(require_admin)):
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT * FROM stores WHERE id = %s;", (store_id,))
        store = cur.fetchone()
        if not store:
            raise HTTPException(status_code=404, detail="Store not found.")

        settings = _get_settings(cur)
        brand = _brand_name(settings)

        new_status = payload.status if payload.status is not None else store["status"]
        new_cat = payload.category_id if payload.category_id is not None else store["category_id"]
        new_loc = payload.location_id if payload.location_id is not None else store["location_id"]
        new_name = payload.store_name.strip() if payload.store_name is not None else store["store_name"]
        new_addr = payload.address.strip() if payload.address is not None else store["address"]
        new_open = payload.is_open if payload.is_open is not None else store["is_open"]
        new_hidden = payload.is_hidden if payload.is_hidden is not None else store["is_hidden"]

        new_fssai = (
            payload.fssai_number.strip()
            if payload.fssai_number is not None
            else (store.get("fssai_number") or "")
        )
        if payload.fssai_expiry_date is not None:
            new_expiry = payload.fssai_expiry_date.strip() or None
        else:
            new_expiry = store.get("fssai_expiry_date")

        cur.execute(
            """
            UPDATE stores
            SET status=%s, category_id=%s, location_id=%s, store_name=%s,
                address=%s, is_open=%s, is_hidden=%s,
                fssai_number=%s, fssai_expiry_date=%s
            WHERE id=%s;
            """,
            (
                new_status, new_cat, new_loc, new_name,
                new_addr, new_open, new_hidden,
                new_fssai, new_expiry, store_id,
            ),
        )

        if payload.clear_image:
            cur.execute(
                "UPDATE stores SET image_url = '', image_data = NULL, image_mime = NULL, image_version = image_version + 1 WHERE id = %s;",
                (store_id,),
            )
        elif payload.image_base64:
            img_bytes, img_mime = _decode_image(payload.image_base64, payload.image_mime, MAX_STORE_IMAGE_BYTES, "Storefront photo")
            cur.execute(
                "UPDATE stores SET image_data = %s, image_mime = %s, image_url = '', image_version = image_version + 1 WHERE id = %s;",
                (img_bytes, img_mime, store_id),
            )
        elif payload.image_url is not None and payload.image_url.strip():
            clean_url = _clean_optional_url(payload.image_url)
            cur.execute(
                "UPDATE stores SET image_url = %s, image_data = NULL, image_mime = NULL, image_version = image_version + 1 WHERE id = %s;",
                (clean_url, store_id),
            )

        if new_status != "approved" or new_hidden:
            cur.execute("DELETE FROM user_sessions WHERE store_id = %s;", (store_id,))

        conn.commit()

        if store["status"] != "approved" and new_status == "approved":
            send_email(
                store["email"],
                f"[{brand}] Your Store '{new_name}' is Approved!",
                f"<h2>Congratulations!</h2><p>Your store <b>{html.escape(new_name)}</b> is now approved on {html.escape(brand)}. Log in at <a href='{html.escape(BASE_URL)}/owner'>{html.escape(BASE_URL)}/owner</a> to manage prices and receive orders.</p>",
                sender_name=brand,
            )
        return {"message": "Store updated."}
    finally:
        cur.close()
        conn.close()


@app.post("/api/admin/fssai/check-expiry")
def admin_check_fssai_expiry(_: bool = Depends(require_admin)):
    """Sends 1-week expiry warning email ONLY for stores that have an expiry date set."""
    conn = get_db()
    cur = conn.cursor()
    try:
        settings = _get_settings(cur)
        brand = _brand_name(settings)
        admin_email = (settings.get("admin_order_email") or SENDER_EMAIL).strip()

        cur.execute(
            """
            SELECT id, store_name, email, fssai_number, fssai_expiry_date
            FROM stores
            WHERE fssai_expiry_date IS NOT NULL
              AND fssai_expiry_date >= CURRENT_DATE
              AND fssai_expiry_date <= (CURRENT_DATE + INTERVAL '7 days')
              AND COALESCE(fssai_expiry_warned_for, DATE '1900-01-01') <> fssai_expiry_date;
            """
        )
        rows = cur.fetchall()
        notified = []
        for s in rows:
            exp_str = s["fssai_expiry_date"].isoformat()
            subj = f"[{brand}] FSSAI Expiry Warning (1 Week): {s['store_name']}"
            body = (
                f"<p><b>{html.escape(s['store_name'])}</b> (FSSAI: <b>{html.escape(s['fssai_number'] or '')}</b>) "
                f"expires on <b>{html.escape(exp_str)}</b> (within 1 week). Please inform the store owner.</p>"
            )
            sent_admin = send_email(admin_email, subj, body, sender_name=brand)
            sent_owner = send_email(s["email"], subj, body, sender_name=brand)
            if sent_admin or sent_owner:
                cur.execute(
                    "UPDATE stores SET fssai_expiry_warned_for = %s WHERE id = %s;",
                    (s["fssai_expiry_date"], s["id"]),
                )
                notified.append({"store_id": s["id"], "store_name": s["store_name"], "expiry_date": exp_str})
        conn.commit()
        return {"checked": len(rows), "notified": notified}
    finally:
        cur.close()
        conn.close()


class AdminResetPasswordIn(BaseModel):
    new_password: str


@app.post("/api/admin/stores/{store_id}/reset-password")
def admin_reset_store_password(store_id: int, payload: AdminResetPasswordIn, _: bool = Depends(require_admin)):
    if len(payload.new_password.strip()) < 4:
        raise HTTPException(status_code=400, detail="Password must be at least 4 characters.")
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("UPDATE stores SET password_hash = %s WHERE id = %s;", (hash_secret(payload.new_password.strip()), store_id))
        cur.execute("DELETE FROM user_sessions WHERE store_id = %s;", (store_id,))
        conn.commit()
        return {"message": "Shopkeeper password reset successfully."}
    finally:
        cur.close()
        conn.close()


@app.get("/api/admin/stores/{store_id}/inventory")
def admin_get_store_inventory(store_id: int, _: bool = Depends(require_admin)):
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT id, store_name, category_id FROM stores WHERE id = %s;", (store_id,))
        store = cur.fetchone()
        if not store:
            raise HTTPException(status_code=404, detail="Store not found.")
        return {"store": store, "items": _fetch_store_dashboard_items(cur, store_id, store["category_id"])}
    finally:
        cur.close()
        conn.close()


@app.post("/api/admin/stores/{store_id}/inventory/save")
def admin_save_store_inventory(store_id: int, payload: SaveInventoryItemIn, _: bool = Depends(require_admin)):
    return owner_save_inventory_item(payload, store_id=store_id)


# --- Admin: Categories (Hide-Only — NO DELETE API) ---
class CategoryIn(BaseModel):
    name_en: str
    name_ta: Optional[str] = ""
    image_url: Optional[str] = ""
    image_base64: Optional[str] = None
    image_mime: Optional[str] = None
    display_order: int = 0
    is_active: bool = False


@app.get("/api/admin/categories")
def admin_list_categories(_: bool = Depends(require_admin)):
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            """
            SELECT id, name_en, name_ta, image_url,
                   (image_data IS NOT NULL) AS has_image, image_version,
                   display_order, is_active
            FROM categories
            ORDER BY display_order ASC, id ASC;
            """
        )
        cats = []
        for c in cur.fetchall():
            c["image_url"] = _img_ver_url("categories", c["id"], c["image_version"]) if c["has_image"] else (c["image_url"] or "")
            cats.append(c)
        return {"categories": cats}
    finally:
        cur.close()
        conn.close()


@app.post("/api/admin/categories")
def admin_create_category(payload: CategoryIn, _: bool = Depends(require_admin)):
    img_bytes, img_mime = (None, None)
    img_url = ""
    if payload.image_base64:
        img_bytes, img_mime = _decode_image(payload.image_base64, payload.image_mime, MAX_CAT_IMAGE_BYTES, "Category photo")
    else:
        img_url = _clean_optional_url(payload.image_url)

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            """
            INSERT INTO categories (name_en, name_ta, image_url, image_data, image_mime, display_order, is_active)
            VALUES (%s, %s, %s, %s, %s, %s, %s) RETURNING id;
            """,
            (
                payload.name_en.strip(),
                (payload.name_ta or "").strip(),
                img_url,
                img_bytes,
                img_mime,
                payload.display_order,
                payload.is_active,
            ),
        )
        cid = cur.fetchone()["id"]
        conn.commit()
        return {"message": "Category created.", "id": cid}
    finally:
        cur.close()
        conn.close()


@app.put("/api/admin/categories/{cat_id}")
def admin_update_category(cat_id: int, payload: CategoryIn, _: bool = Depends(require_admin)):
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            """
            UPDATE categories
            SET name_en=%s, name_ta=%s, display_order=%s, is_active=%s
            WHERE id=%s
            RETURNING id;
            """,
            (payload.name_en.strip(), (payload.name_ta or "").strip(), payload.display_order, payload.is_active, cat_id),
        )
        if not cur.fetchone():
            raise HTTPException(status_code=404, detail="Category not found.")

        if payload.image_base64:
            img_bytes, img_mime = _decode_image(payload.image_base64, payload.image_mime, MAX_CAT_IMAGE_BYTES, "Category photo")
            cur.execute(
                "UPDATE categories SET image_data=%s, image_mime=%s, image_url='', image_version=image_version+1 WHERE id=%s;",
                (img_bytes, img_mime, cat_id),
            )
        elif payload.image_url is not None and payload.image_url.strip():
            clean_url = _clean_optional_url(payload.image_url)
            cur.execute(
                "UPDATE categories SET image_data=NULL, image_mime=NULL, image_url=%s, image_version=image_version+1 WHERE id=%s;",
                (clean_url, cat_id),
            )
        conn.commit()
        return {"message": "Category updated."}
    finally:
        cur.close()
        conn.close()


# --- Admin: Master Catalog (WITH DELETE + Hide + Shared Thumbnails) ---
class MasterProductIn(BaseModel):
    category_id: int
    name_en: str
    name_ta: Optional[str] = ""
    default_unit: str = "1 Pack"
    image_base64: Optional[str] = None
    image_mime: Optional[str] = None


class MasterProductUpdateIn(BaseModel):
    category_id: Optional[int] = None
    name_en: Optional[str] = None
    name_ta: Optional[str] = None
    default_unit: Optional[str] = None
    is_hidden: Optional[bool] = None
    image_base64: Optional[str] = None
    image_mime: Optional[str] = None
    clear_image: Optional[bool] = False


@app.get("/api/admin/master-products")
def admin_list_master_products(_: bool = Depends(require_admin)):
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            """
            SELECT mp.id, mp.category_id, mp.name_en, mp.name_ta, mp.default_unit,
                   (mp.image_data IS NOT NULL) AS has_image, mp.image_version,
                   mp.is_approved, mp.is_hidden,
                   c.name_en AS category_name, s.store_name AS submitted_by_store
            FROM master_products mp
            LEFT JOIN categories c ON mp.category_id = c.id
            LEFT JOIN stores s ON mp.submitted_by_store_id = s.id
            ORDER BY mp.is_approved ASC, c.name_en ASC, mp.name_en ASC;
            """
        )
        rows = []
        for p in cur.fetchall():
            p["image_url"] = _img_ver_url("products", p["id"], p["image_version"]) if p["has_image"] else ""
            rows.append(p)
        return {"products": rows}
    finally:
        cur.close()
        conn.close()


@app.post("/api/admin/master-products")
def admin_add_master_product(payload: MasterProductIn, _: bool = Depends(require_admin)):
    img_bytes, img_mime = (None, None)
    if payload.image_base64:
        img_bytes, img_mime = _decode_image(payload.image_base64, payload.image_mime, MAX_PRODUCT_IMAGE_BYTES, "Product photo")

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            """
            INSERT INTO master_products (category_id, name_en, name_ta, default_unit, image_data, image_mime, is_approved)
            VALUES (%s, %s, %s, %s, %s, %s, TRUE) RETURNING id;
            """,
            (payload.category_id, payload.name_en.strip(), (payload.name_ta or "").strip(), payload.default_unit.strip(), img_bytes, img_mime),
        )
        pid = cur.fetchone()["id"]
        conn.commit()
        return {"message": "Master product added.", "id": pid}
    finally:
        cur.close()
        conn.close()


@app.put("/api/admin/master-products/{prod_id}")
def admin_update_master_product(prod_id: int, payload: MasterProductUpdateIn, _: bool = Depends(require_admin)):
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT id, category_id, name_en, name_ta, default_unit, is_hidden FROM master_products WHERE id = %s;", (prod_id,))
        mp = cur.fetchone()
        if not mp:
            raise HTTPException(status_code=404, detail="Product not found.")

        cur.execute(
            """
            UPDATE master_products
            SET category_id=%s, name_en=%s, name_ta=%s, default_unit=%s, is_hidden=%s
            WHERE id=%s;
            """,
            (
                payload.category_id if payload.category_id is not None else mp["category_id"],
                payload.name_en.strip() if payload.name_en is not None else mp["name_en"],
                payload.name_ta.strip() if payload.name_ta is not None else mp["name_ta"],
                payload.default_unit.strip() if payload.default_unit is not None else mp["default_unit"],
                payload.is_hidden if payload.is_hidden is not None else mp["is_hidden"],
                prod_id,
            ),
        )
        if payload.clear_image:
            cur.execute(
                "UPDATE master_products SET image_data=NULL, image_mime=NULL, image_version=image_version+1 WHERE id=%s;",
                (prod_id,),
            )
        elif payload.image_base64:
            img_bytes, img_mime = _decode_image(payload.image_base64, payload.image_mime, MAX_PRODUCT_IMAGE_BYTES, "Product photo")
            cur.execute(
                "UPDATE master_products SET image_data=%s, image_mime=%s, image_version=image_version+1 WHERE id=%s;",
                (img_bytes, img_mime, prod_id),
            )
        conn.commit()
        return {"message": "Product updated."}
    finally:
        cur.close()
        conn.close()


@app.post("/api/admin/master-products/{prod_id}/approve")
def admin_approve_custom_product(prod_id: int, _: bool = Depends(require_admin)):
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("UPDATE master_products SET is_approved = TRUE WHERE id = %s;", (prod_id,))
        cur.execute("UPDATE store_inventory SET is_approved = TRUE WHERE master_product_id = %s;", (prod_id,))
        conn.commit()
        return {"message": "Product approved."}
    finally:
        cur.close()
        conn.close()


@app.delete("/api/admin/master-products/{prod_id}")
def admin_delete_master_product(prod_id: int, _: bool = Depends(require_admin)):
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("DELETE FROM master_products WHERE id = %s;", (prod_id,))
        conn.commit()
        return {"message": "Product deleted."}
    finally:
        cur.close()
        conn.close()


# --- Admin: Multi-City Ad Banners (Hide + DELETE enabled) ---
class AdIn(BaseModel):
    title: Optional[str] = ""
    image_url: Optional[str] = ""
    image_base64: Optional[str] = None
    image_mime: Optional[str] = None
    redirect_store_id: Optional[int] = None
    promo_headline: Optional[str] = ""
    promo_subtext: Optional[str] = ""
    cta_label: Optional[str] = ""
    display_order: int = 0
    is_active: bool = True
    all_locations: bool = False
    location_ids: List[int] = []


class AdUpdateIn(BaseModel):
    title: Optional[str] = None
    redirect_store_id: Optional[int] = None
    clear_redirect_store: Optional[bool] = False
    promo_headline: Optional[str] = None
    promo_subtext: Optional[str] = None
    cta_label: Optional[str] = None
    display_order: Optional[int] = None
    is_active: Optional[bool] = None
    all_locations: Optional[bool] = None
    location_ids: Optional[List[int]] = None


@app.get("/api/admin/ads")
def admin_list_ads(_: bool = Depends(require_admin)):
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            """
            SELECT a.id, a.title, a.image_url, (a.image_data IS NOT NULL) AS has_image,
                   a.image_version, a.redirect_store_id, s.store_name AS redirect_store_name,
                   COALESCE(a.promo_headline, '') AS promo_headline,
                   COALESCE(a.promo_subtext, '') AS promo_subtext,
                   COALESCE(a.cta_label, '') AS cta_label,
                   a.all_locations, a.is_active, a.display_order
            FROM ads a
            LEFT JOIN stores s ON s.id = a.redirect_store_id
            ORDER BY a.display_order ASC, a.id DESC;
            """
        )
        ads = cur.fetchall()
        ad_ids = [a["id"] for a in ads]
        loc_map: Dict[int, List[int]] = defaultdict(list)
        if ad_ids:
            cur.execute("SELECT ad_id, location_id FROM ad_locations WHERE ad_id = ANY(%s);", (ad_ids,))
            for r in cur.fetchall():
                loc_map[r["ad_id"]].append(r["location_id"])

        out = []
        for a in ads:
            img = _img_ver_url("ads", a["id"], a["image_version"]) if a["has_image"] else (a["image_url"] or "")
            out.append(
                {
                    "id": a["id"],
                    "title": a["title"] or "",
                    "image_url": img,
                    "redirect_store_id": a["redirect_store_id"],
                    "redirect_store_name": a["redirect_store_name"] or "",
                    "promo_headline": a["promo_headline"] or "",
                    "promo_subtext": a["promo_subtext"] or "",
                    "cta_label": a["cta_label"] or "",
                    "all_locations": a["all_locations"],
                    "location_ids": loc_map.get(a["id"], []),
                    "is_active": a["is_active"],
                    "display_order": a["display_order"],
                }
            )
        return {"ads": out}
    finally:
        cur.close()
        conn.close()


@app.post("/api/admin/ads")
def admin_add_ad(payload: AdIn, _: bool = Depends(require_admin)):
    if not payload.all_locations and not payload.location_ids:
        raise HTTPException(status_code=400, detail="Select at least one city or check 'All Cities'.")

    img_bytes, img_mime = (None, None)
    image_url = ""
    if payload.image_base64:
        img_bytes, img_mime = _decode_image(payload.image_base64, payload.image_mime, MAX_AD_IMAGE_BYTES, "Ad banner")
    elif payload.image_url and payload.image_url.strip():
        image_url = _clean_optional_url(payload.image_url)
    else:
        raise HTTPException(status_code=400, detail="Attach a banner photo or paste an image URL.")

    conn = get_db()
    cur = conn.cursor()
    try:
        redirect_id = None
        if payload.redirect_store_id:
            cur.execute("SELECT id FROM stores WHERE id = %s;", (payload.redirect_store_id,))
            if not cur.fetchone():
                raise HTTPException(status_code=400, detail="Selected redirect store was not found.")
            redirect_id = payload.redirect_store_id

        cur.execute(
            """
            INSERT INTO ads (
                title, image_url, image_data, image_mime,
                redirect_store_id, promo_headline, promo_subtext, cta_label,
                all_locations, is_active, display_order
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING id;
            """,
            (
                (payload.title or "").strip(),
                image_url,
                img_bytes,
                img_mime,
                redirect_id,
                (payload.promo_headline or "").strip()[:80],
                (payload.promo_subtext or "").strip()[:140],
                (payload.cta_label or "").strip()[:32],
                payload.all_locations,
                payload.is_active,
                payload.display_order,
            ),
        )
        ad_id = cur.fetchone()["id"]
        if not payload.all_locations:
            for lid in set(payload.location_ids):
                cur.execute(
                    "INSERT INTO ad_locations (ad_id, location_id) VALUES (%s, %s) ON CONFLICT DO NOTHING;",
                    (ad_id, lid),
                )
        conn.commit()
        return {"message": "Ad published.", "id": ad_id}
    finally:
        cur.close()
        conn.close()


@app.put("/api/admin/ads/{ad_id}")
def admin_update_ad(ad_id: int, payload: AdUpdateIn, _: bool = Depends(require_admin)):
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            """
            SELECT id, title, redirect_store_id,
                   COALESCE(promo_headline, '') AS promo_headline,
                   COALESCE(promo_subtext, '') AS promo_subtext,
                   COALESCE(cta_label, '') AS cta_label,
                   display_order, is_active, all_locations
            FROM ads WHERE id = %s;
            """,
            (ad_id,),
        )
        ad = cur.fetchone()
        if not ad:
            raise HTTPException(status_code=404, detail="Ad not found.")

        new_redirect = ad["redirect_store_id"]
        if payload.clear_redirect_store:
            new_redirect = None
        elif payload.redirect_store_id is not None:
            if payload.redirect_store_id <= 0:
                new_redirect = None
            else:
                cur.execute("SELECT id FROM stores WHERE id = %s;", (payload.redirect_store_id,))
                if not cur.fetchone():
                    raise HTTPException(status_code=400, detail="Selected redirect store was not found.")
                new_redirect = payload.redirect_store_id

        new_all = payload.all_locations if payload.all_locations is not None else ad["all_locations"]
        cur.execute(
            """
            UPDATE ads
            SET title=%s, redirect_store_id=%s, promo_headline=%s, promo_subtext=%s, cta_label=%s,
                display_order=%s, is_active=%s, all_locations=%s
            WHERE id=%s;
            """,
            (
                payload.title.strip() if payload.title is not None else ad["title"],
                new_redirect,
                payload.promo_headline.strip()[:80] if payload.promo_headline is not None else ad["promo_headline"],
                payload.promo_subtext.strip()[:140] if payload.promo_subtext is not None else ad["promo_subtext"],
                payload.cta_label.strip()[:32] if payload.cta_label is not None else ad["cta_label"],
                payload.display_order if payload.display_order is not None else ad["display_order"],
                payload.is_active if payload.is_active is not None else ad["is_active"],
                new_all,
                ad_id,
            ),
        )
        if payload.location_ids is not None or payload.all_locations is not None:
            cur.execute("DELETE FROM ad_locations WHERE ad_id = %s;", (ad_id,))
            if not new_all:
                ids_to_set = payload.location_ids or []
                if not ids_to_set:
                    raise HTTPException(status_code=400, detail="Select at least one city or check 'All Cities'.")
                for lid in set(ids_to_set):
                    cur.execute(
                        "INSERT INTO ad_locations (ad_id, location_id) VALUES (%s, %s) ON CONFLICT DO NOTHING;",
                        (ad_id, lid),
                    )
        conn.commit()
        return {"message": "Ad updated."}
    finally:
        cur.close()
        conn.close()


@app.delete("/api/admin/ads/{ad_id}")
def admin_delete_ad(ad_id: int, _: bool = Depends(require_admin)):
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("DELETE FROM ads WHERE id = %s;", (ad_id,))
        conn.commit()
        return {"message": "Ad deleted."}
    finally:
        cur.close()
        conn.close()


# --- Admin: Hero Greeting Quotes (Multi-City + Color/Gradient) ---
class GreetingQuoteIn(BaseModel):
    quote_text: str
    text_style: Optional[str] = "#FDE68A"
    all_locations: bool = True
    location_ids: List[int] = []
    is_active: bool = True
    display_order: int = 0


class GreetingQuoteUpdateIn(BaseModel):
    quote_text: Optional[str] = None
    text_style: Optional[str] = None
    all_locations: Optional[bool] = None
    location_ids: Optional[List[int]] = None
    is_active: Optional[bool] = None
    display_order: Optional[int] = None


@app.get("/api/admin/quotes")
def admin_list_quotes(_: bool = Depends(require_admin)):
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            """
            SELECT id, quote_text, text_style, all_locations, is_active, display_order, created_at
            FROM greeting_quotes
            ORDER BY display_order ASC, id DESC;
            """
        )
        quotes = cur.fetchall()
        q_ids = [q["id"] for q in quotes]
        loc_map: Dict[int, List[int]] = defaultdict(list)
        if q_ids:
            cur.execute("SELECT quote_id, location_id FROM greeting_quote_locations WHERE quote_id = ANY(%s);", (q_ids,))
            for r in cur.fetchall():
                loc_map[r["quote_id"]].append(r["location_id"])
        return {
            "quotes": [
                {
                    "id": q["id"],
                    "quote_text": q["quote_text"],
                    "text_style": q["text_style"] or "#FDE68A",
                    "all_locations": bool(q["all_locations"]),
                    "location_ids": loc_map.get(q["id"], []),
                    "is_active": bool(q["is_active"]),
                    "display_order": q["display_order"],
                }
                for q in quotes
            ]
        }
    finally:
        cur.close()
        conn.close()


@app.post("/api/admin/quotes")
def admin_add_quote(payload: GreetingQuoteIn, _: bool = Depends(require_admin)):
    text = (payload.quote_text or "").strip()
    if not text or len(text) > 180:
        raise HTTPException(status_code=400, detail="Enter a quote up to 180 characters.")
    if not payload.all_locations and not payload.location_ids:
        raise HTTPException(status_code=400, detail="Select at least one city or check 'All Cities'.")
    text_style = _clean_color_or_gradient(payload.text_style, "#FDE68A", "Quote color / gradient")

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            """
            INSERT INTO greeting_quotes (quote_text, text_style, all_locations, is_active, display_order)
            VALUES (%s, %s, %s, %s, %s) RETURNING id;
            """,
            (text, text_style, payload.all_locations, payload.is_active, payload.display_order),
        )
        quote_id = cur.fetchone()["id"]
        if not payload.all_locations:
            for lid in set(payload.location_ids):
                cur.execute(
                    "INSERT INTO greeting_quote_locations (quote_id, location_id) VALUES (%s, %s) ON CONFLICT DO NOTHING;",
                    (quote_id, lid),
                )
        conn.commit()
        return {"message": "Greeting quote published.", "id": quote_id}
    finally:
        cur.close()
        conn.close()


@app.put("/api/admin/quotes/{quote_id}")
def admin_update_quote(quote_id: int, payload: GreetingQuoteUpdateIn, _: bool = Depends(require_admin)):
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            "SELECT id, quote_text, text_style, all_locations, is_active, display_order FROM greeting_quotes WHERE id = %s;",
            (quote_id,),
        )
        row = cur.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Quote not found.")

        new_text = row["quote_text"]
        if payload.quote_text is not None:
            new_text = payload.quote_text.strip()
            if not new_text or len(new_text) > 180:
                raise HTTPException(status_code=400, detail="Enter a quote up to 180 characters.")

        new_style = (
            _clean_color_or_gradient(payload.text_style, "#FDE68A", "Quote color / gradient")
            if payload.text_style is not None
            else row["text_style"]
        )
        new_all = payload.all_locations if payload.all_locations is not None else row["all_locations"]
        cur.execute(
            """
            UPDATE greeting_quotes
            SET quote_text=%s, text_style=%s, all_locations=%s, is_active=%s, display_order=%s
            WHERE id=%s;
            """,
            (
                new_text,
                new_style,
                new_all,
                payload.is_active if payload.is_active is not None else row["is_active"],
                payload.display_order if payload.display_order is not None else row["display_order"],
                quote_id,
            ),
        )
        if payload.location_ids is not None or payload.all_locations is not None:
            cur.execute("DELETE FROM greeting_quote_locations WHERE quote_id = %s;", (quote_id,))
            if not new_all:
                ids_to_set = payload.location_ids or []
                if not ids_to_set:
                    raise HTTPException(status_code=400, detail="Select at least one city or check 'All Cities'.")
                for lid in set(ids_to_set):
                    cur.execute(
                        "INSERT INTO greeting_quote_locations (quote_id, location_id) VALUES (%s, %s) ON CONFLICT DO NOTHING;",
                        (quote_id, lid),
                    )
        conn.commit()
        return {"message": "Greeting quote updated."}
    finally:
        cur.close()
        conn.close()


@app.delete("/api/admin/quotes/{quote_id}")
def admin_delete_quote(quote_id: int, _: bool = Depends(require_admin)):
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("DELETE FROM greeting_quotes WHERE id = %s;", (quote_id,))
        conn.commit()
        return {"message": "Greeting quote deleted."}
    finally:
        cur.close()
        conn.close()


# --- Admin: Emergency Numbers (Hide + DELETE enabled; no popup warning in UI) ---
class EmergencyNumberIn(BaseModel):
    label_en: str
    label_ta: Optional[str] = ""
    phone: str
    icon: Optional[str] = "📞"
    all_locations: bool = True
    location_id: Optional[int] = None
    is_active: bool = True
    display_order: int = 0


@app.get("/api/admin/emergency")
def admin_list_emergency(_: bool = Depends(require_admin)):
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            """
            SELECT e.id, e.label_en, e.label_ta, e.phone, e.icon,
                   e.all_locations, e.location_id, l.name_en AS location_name,
                   e.is_active, e.display_order
            FROM emergency_numbers e
            LEFT JOIN locations l ON l.id = e.location_id
            ORDER BY e.display_order ASC, e.id ASC;
            """
        )
        return {"numbers": cur.fetchall()}
    finally:
        cur.close()
        conn.close()


@app.post("/api/admin/emergency")
def admin_add_emergency(payload: EmergencyNumberIn, _: bool = Depends(require_admin)):
    if not payload.all_locations and not payload.location_id:
        raise HTTPException(status_code=400, detail="Select a city or choose 'All Cities'.")
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            """
            INSERT INTO emergency_numbers
                (label_en, label_ta, phone, icon, all_locations, location_id, is_active, display_order)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s) RETURNING id;
            """,
            (
                payload.label_en.strip(),
                (payload.label_ta or "").strip(),
                payload.phone.strip(),
                (payload.icon or "📞").strip()[:6],
                payload.all_locations,
                None if payload.all_locations else payload.location_id,
                payload.is_active,
                payload.display_order,
            ),
        )
        eid = cur.fetchone()["id"]
        conn.commit()
        return {"message": "Emergency number added.", "id": eid}
    finally:
        cur.close()
        conn.close()


@app.put("/api/admin/emergency/{num_id}")
def admin_update_emergency(num_id: int, payload: EmergencyNumberIn, _: bool = Depends(require_admin)):
    if not payload.all_locations and not payload.location_id:
        raise HTTPException(status_code=400, detail="Select a city or choose 'All Cities'.")
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            """
            UPDATE emergency_numbers
            SET label_en=%s, label_ta=%s, phone=%s, icon=%s,
                all_locations=%s, location_id=%s, is_active=%s, display_order=%s
            WHERE id=%s;
            """,
            (
                payload.label_en.strip(),
                (payload.label_ta or "").strip(),
                payload.phone.strip(),
                (payload.icon or "📞").strip()[:6],
                payload.all_locations,
                None if payload.all_locations else payload.location_id,
                payload.is_active,
                payload.display_order,
                num_id,
            ),
        )
        conn.commit()
        return {"message": "Emergency number updated."}
    finally:
        cur.close()
        conn.close()


@app.delete("/api/admin/emergency/{num_id}")
def admin_delete_emergency(num_id: int, _: bool = Depends(require_admin)):
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("DELETE FROM emergency_numbers WHERE id = %s;", (num_id,))
        conn.commit()
        return {"message": "Emergency number deleted."}
    finally:
        cur.close()
        conn.close()


class AdminNotificationIn(BaseModel):
    title: str
    message: str
    location_id: Optional[int] = None


@app.get("/api/admin/notifications")
def admin_list_notifications(_: bool = Depends(require_admin)):
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            """
            SELECT n.id, n.title, n.message, n.location_id, l.name_en AS location_name,
                   n.is_active, n.created_at
            FROM notifications n
            LEFT JOIN locations l ON l.id = n.location_id
            ORDER BY n.created_at DESC, n.id DESC;
            """
        )
        return {"notifications": cur.fetchall()}
    finally:
        cur.close()
        conn.close()


@app.post("/api/admin/notifications")
def admin_create_notification(payload: AdminNotificationIn, _: bool = Depends(require_admin)):
    title = payload.title.strip()
    message = payload.message.strip()
    if not title or len(title) > 120:
        raise HTTPException(status_code=400, detail="Enter a notification title up to 120 characters.")
    if not message or len(message) > 1000:
        raise HTTPException(status_code=400, detail="Enter a notification message up to 1000 characters.")
    conn = get_db()
    cur = conn.cursor()
    try:
        if payload.location_id is not None:
            cur.execute("SELECT id FROM locations WHERE id = %s;", (payload.location_id,))
            if not cur.fetchone():
                raise HTTPException(status_code=400, detail="Choose a valid location.")
        cur.execute(
            """
            INSERT INTO notifications (title, message, location_id)
            VALUES (%s, %s, %s)
            RETURNING id;
            """,
            (title, message, payload.location_id),
        )
        notification_id = cur.fetchone()["id"]
        conn.commit()
        return {"message": "Notification published.", "id": notification_id}
    finally:
        cur.close()
        conn.close()


@app.delete("/api/admin/notifications/{notification_id}")
def admin_delete_notification(notification_id: int, _: bool = Depends(require_admin)):
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("DELETE FROM notifications WHERE id = %s RETURNING id;", (notification_id,))
        if not cur.fetchone():
            raise HTTPException(status_code=404, detail="Notification not found.")
        conn.commit()
        return {"message": "Notification deleted."}
    finally:
        cur.close()
        conn.close()


# --- Admin: Blood Requests & Donors (Hide/Fulfill + DELETE enabled) ---
@app.get("/api/admin/blood")
def admin_list_blood(_: bool = Depends(require_admin)):
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            """
            SELECT br.id, br.patient_name, br.blood_group, br.units, br.location_id,
                   l.name_en AS location_name, br.hospital_city_text, br.hospital_address,
                   br.mobile, br.notes, br.is_active, br.expires_at, br.created_at
            FROM blood_requests br
            LEFT JOIN locations l ON l.id = br.location_id
            ORDER BY br.is_active DESC, br.created_at DESC;
            """
        )
        reqs = []
        for r in cur.fetchall():
            r["created_at"] = r["created_at"].isoformat() if r["created_at"] else ""
            r["expires_at"] = r["expires_at"].isoformat() if r["expires_at"] else ""
            reqs.append(r)

        cur.execute(
            """
            SELECT bd.id, bd.name, bd.mobile, bd.blood_group, bd.location_id,
                   l.name_en AS location_name, bd.area_note, bd.is_available
            FROM blood_donors bd
            LEFT JOIN locations l ON l.id = bd.location_id
            ORDER BY bd.id DESC;
            """
        )
        return {"requests": reqs, "donors": cur.fetchall()}
    finally:
        cur.close()
        conn.close()


@app.post("/api/admin/blood/requests/{req_id}/toggle")
def admin_toggle_blood_request(req_id: int, _: bool = Depends(require_admin)):
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("UPDATE blood_requests SET is_active = NOT is_active WHERE id = %s;", (req_id,))
        conn.commit()
        return {"message": "Blood request updated."}
    finally:
        cur.close()
        conn.close()


@app.delete("/api/admin/blood/requests/{req_id}")
def admin_delete_blood_request(req_id: int, _: bool = Depends(require_admin)):
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("DELETE FROM blood_requests WHERE id = %s;", (req_id,))
        conn.commit()
        return {"message": "Blood request deleted."}
    finally:
        cur.close()
        conn.close()


@app.delete("/api/admin/blood/donors/{donor_id}")
def admin_delete_blood_donor(donor_id: int, _: bool = Depends(require_admin)):
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("DELETE FROM blood_donors WHERE id = %s;", (donor_id,))
        conn.commit()
        return {"message": "Donor deleted."}
    finally:
        cur.close()
        conn.close()


# --- Admin: Orders (NO DELETE API; ALL Ongoing + Last 5 Delivered + Last 5 Canceled) ---
def _serialize_admin_orders(rows: List[dict], items_map: Dict[int, List[dict]], admin_wa: str) -> List[dict]:
    out = []
    for o in rows:
        items = items_map.get(o["id"], [])
        order_dict = {
            "id": o["id"],
            "store_id": o["store_id"],
            "store_name": o["store_name_snapshot"] or o["live_store_name"] or "Store",
            "location_id": o["location_id"],
            "location_name": o["location_name_snapshot"] or "",
            "customer_name": o["customer_name"],
            "customer_mobile": o["customer_mobile"],
            "customer_address": o["customer_address"],
            "subtotal": float(o["subtotal"]),
            "delivery_fee": float(o["delivery_fee"]),
            "total_amount": float(o["total_amount"]),
            "status": o["status"],
            "addon_count": o["addon_count"],
            "canceled_by": o["canceled_by"] or "",
            "elapsed_minutes": int(max(0, float(o["elapsed_secs"] or 0) // 60)),
            "created_at": o["created_at"].isoformat() if o["created_at"] else "",
            "delivered_at": o["delivered_at"].isoformat() if o["delivered_at"] else "",
            "canceled_at": o["canceled_at"].isoformat() if o["canceled_at"] else "",
            "items": items,
        }
        drafts = _build_order_wa_drafts(order_dict, items, o["owner_mobile"] or "", admin_wa)
        order_dict.update(drafts)
        out.append(order_dict)
    return out


@app.get("/api/admin/orders")
def admin_list_orders(_: bool = Depends(require_admin)):
    conn = get_db()
    cur = conn.cursor()
    try:
        settings = _get_settings(cur)
        admin_wa = (settings.get("admin_order_whatsapp") or settings.get("support_mobile") or "").strip()

        base_select = """
            SELECT o.id, o.store_id, o.store_name_snapshot, s.store_name AS live_store_name,
                   s.mobile AS owner_mobile, o.location_id, o.location_name_snapshot,
                   o.customer_name, o.customer_mobile, o.customer_address,
                   o.subtotal, o.delivery_fee, o.total_amount, o.status,
                   o.addon_count, o.canceled_by, o.created_at, o.delivered_at, o.canceled_at,
                   EXTRACT(EPOCH FROM (NOW() - o.created_at)) AS elapsed_secs
            FROM orders o
            LEFT JOIN stores s ON o.store_id = s.id
        """

        # ALL ongoing orders (no LIMIT) — oldest first so delayed orders stay on top
        cur.execute(base_select + " WHERE o.status = 'placed' ORDER BY o.created_at ASC;")
        ongoing_rows = cur.fetchall()

        # ONLY last 5 delivered orders
        cur.execute(base_select + " WHERE o.status = 'delivered' ORDER BY COALESCE(o.delivered_at, o.created_at) DESC LIMIT 5;")
        delivered_rows = cur.fetchall()

        # ONLY last 5 canceled orders
        cur.execute(base_select + " WHERE o.status = 'canceled' ORDER BY COALESCE(o.canceled_at, o.created_at) DESC LIMIT 5;")
        canceled_rows = cur.fetchall()

        all_ids = [r["id"] for r in ongoing_rows + delivered_rows + canceled_rows]
        items_map = _fetch_order_items_map(cur, all_ids)

        return {
            "ongoing": _serialize_admin_orders(ongoing_rows, items_map, admin_wa),
            "delivered": _serialize_admin_orders(delivered_rows, items_map, admin_wa),
            "canceled": _serialize_admin_orders(canceled_rows, items_map, admin_wa),
        }
    finally:
        cur.close()
        conn.close()


@app.post("/api/admin/orders/{order_id}/deliver")
def admin_mark_delivered(order_id: int, _: bool = Depends(require_admin)):
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT id, status FROM orders WHERE id = %s;", (order_id,))
        order = cur.fetchone()
        if not order:
            raise HTTPException(status_code=404, detail="Order not found.")
        if order["status"] == "canceled":
            raise HTTPException(status_code=400, detail="Cannot mark a canceled order as delivered.")
        cur.execute("UPDATE orders SET status = 'delivered', delivered_at = NOW() WHERE id = %s;", (order_id,))
        conn.commit()
        return {"message": "Order marked as delivered."}
    finally:
        cur.close()
        conn.close()


@app.post("/api/admin/orders/{order_id}/cancel")
def admin_cancel_order(order_id: int, _: bool = Depends(require_admin)):
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT id, status FROM orders WHERE id = %s;", (order_id,))
        order = cur.fetchone()
        if not order:
            raise HTTPException(status_code=404, detail="Order not found.")
        if order["status"] == "delivered":
            raise HTTPException(status_code=400, detail="Cannot cancel an already delivered order.")
        cur.execute(
            "UPDATE orders SET status = 'canceled', canceled_by = 'admin', canceled_at = NOW() WHERE id = %s;",
            (order_id,),
        )
        conn.commit()
        return {"message": "Order canceled."}
    finally:
        cur.close()
        conn.close()


# ==========================================
# DYNAMIC CITY SLUG ROUTE (MUST BE LAST!)
# ==========================================
@app.get("/{city_slug}", response_class=HTMLResponse)
def page_city(city_slug: str, request: Request):
    slug = city_slug.strip().lower()
    if slug in RESERVED_SLUGS:
        raise HTTPException(status_code=404, detail="Page not found.")

    conn = get_db()
    cur = conn.cursor()
    try:
        loc = _resolve_active_location(cur, slug=slug)
        if not loc:
            return HTMLResponse(
                f"""
                <html><body style="font-family:sans-serif;text-align:center;padding:50px;background:#f7f8fa;">
                    <h2>City page not found</h2>
                    <p style="color:#6b7280;">This location is either unavailable or hidden right now.</p>
                    <p><a href="/" style="color:#15803d;font-weight:700;">← Go to {html.escape(BRAND_NAME)} Home</a></p>
                </body></html>
                """,
                status_code=404,
            )
        settings = _get_settings(cur)
        brand = _brand_name(settings)
        logo_url = (settings.get("brand_logo_url") or "").strip()
        hero_bg_style = (settings.get("hero_bg_style") or DEFAULT_HERO_BG_STYLE).strip()
        hero_bg_image_url, _ = _resolve_hero_bg_info(cur, settings)
        resp = templates.TemplateResponse(
            request=request,
            name="index.html",
            context={
                "brand_name": brand,
                "brand_logo_url": logo_url,
                "hero_bg_style": hero_bg_style,
                "hero_bg_image_url": hero_bg_image_url,
                "initial_slug": loc["slug"],
                "page_title": f"{brand} — {loc['name_en']}",
                "is_root_route": False,
            },
        )
        resp.set_cookie(
            key=CITY_COOKIE_NAME,
            value=loc["slug"],
            httponly=False,
            secure=_is_https_request(request),
            samesite="lax",
            max_age=90 * 86400,
            path="/",
        )
        return resp
    finally:
        cur.close()
        conn.close()