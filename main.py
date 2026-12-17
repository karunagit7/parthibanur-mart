import base64
import hashlib
import hmac
import json
import os
import random
import secrets
from contextlib import asynccontextmanager
from datetime import datetime, timedelta
from typing import Dict, List, Optional

import requests
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, Response
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel

from config import (
    ADMIN_PASSWORD,
    BASE_URL,
    BREVO_API_KEY,
    DATABASE_URL,
    SENDER_EMAIL,
    SENDER_NAME,
)
from database import get_db, init_db


# ==========================================
# APP STARTUP & TEMPLATES
# ==========================================
def ensure_ad_image_columns():
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("ALTER TABLE ads ADD COLUMN IF NOT EXISTS image_data BYTEA;")
        cur.execute("ALTER TABLE ads ADD COLUMN IF NOT EXISTS image_mime TEXT;")
        conn.commit()
    finally:
        cur.close()
        conn.close()


@asynccontextmanager
async def lifespan(app: FastAPI):
    if DATABASE_URL:
        init_db()
        ensure_ad_image_columns()
    yield


app = FastAPI(title="Parthibanur Mart API", lifespan=lifespan)
templates = Jinja2Templates(directory="templates")

# Deterministic secret for auth tokens (stays valid across restarts)
TOKEN_SECRET = hashlib.sha256(f"{ADMIN_PASSWORD}:{DATABASE_URL}".encode()).hexdigest()


# ==========================================
# SECURITY & EMAIL HELPERS
# ==========================================
def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 100000)
    return f"{salt}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        salt, hex_hash = stored_hash.split("$", 1)
        dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 100000)
        return hmac.compare_digest(dk.hex(), hex_hash)
    except Exception:
        return False


def create_token(payload: dict) -> str:
    data = json.dumps(payload, separators=(",", ":")).encode()
    b64 = base64.urlsafe_b64encode(data).decode()
    sig = hmac.new(TOKEN_SECRET.encode(), b64.encode(), hashlib.sha256).hexdigest()
    return f"{b64}.{sig}"


def decode_token(token: str) -> dict:
    try:
        b64, sig = token.split(".", 1)
        expected = hmac.new(TOKEN_SECRET.encode(), b64.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            raise ValueError("Invalid signature")
        data = json.loads(base64.urlsafe_b64decode(b64.encode()).decode())
        if data.get("exp", 0) < datetime.utcnow().timestamp():
            raise ValueError("Token expired")
        return data
    except Exception:
        raise HTTPException(status_code=401, detail="Invalid or expired login session. Please log in again.")


def require_owner(authorization: Optional[str] = Header(None)) -> int:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Shopkeeper login required.")
    data = decode_token(authorization.split(" ", 1)[1])
    if data.get("role") != "owner":
        raise HTTPException(status_code=403, detail="Shopkeeper access only.")
    return int(data["store_id"])


def require_admin(authorization: Optional[str] = Header(None)) -> bool:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Admin login required.")
    data = decode_token(authorization.split(" ", 1)[1])
    if data.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Admin access only.")
    return True


def get_settings_dict(cur) -> Dict[str, str]:
    cur.execute("SELECT key, value FROM site_settings;")
    return {row["key"]: row["value"] for row in cur.fetchall()}


def send_email(to_email: str, subject: str, html_content: str) -> bool:
    """Sends email via Brevo API. If BREVO_API_KEY is not set, prints email to logs for testing."""
    if not to_email:
        return False

    if not BREVO_API_KEY:
        print("\n" + "=" * 60)
        print(f"[TEST EMAIL MODE] TO: {to_email}")
        print(f"SUBJECT: {subject}")
        print(f"BODY:\n{html_content}")
        print("=" * 60 + "\n")
        return True

    try:
        res = requests.post(
            "https://api.brevo.com/v3/smtp/email",
            headers={
                "api-key": BREVO_API_KEY,
                "Content-Type": "application/json",
            },
            json={
                "sender": {"name": SENDER_NAME, "email": SENDER_EMAIL},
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


def send_customer_delivered_email(order: dict, store_name: str):
    if not order.get("customer_email"):
        return
    html = f"""
    <div style="font-family: Arial, sans-serif; max-width: 520px; margin: auto; padding: 20px; border: 1px solid #e5e7eb; border-radius: 10px;">
        <h2 style="color: #15803d; margin-top: 0;">Order Delivered!</h2>
        <p>Hi <b>{order['customer_name']}</b>,</p>
        <p>Your order <b>#{order['id']}</b> from <b>{store_name}</b> has been delivered.</p>
        <p><b>Total Paid:</b> ₹{float(order['total_amount']):.2f}</p>
        <p style="margin-top: 16px;">Thank you for ordering with us! Please continue using our website and supporting local shops in Parthibanur. Exciting offers will be enabled in the future!</p>
        <hr style="border: none; border-top: 1px solid #e5e7eb; margin: 18px 0;">
        <p style="font-size: 12px; color: #6b7280;">Parthibanur Local Delivery (623608)</p>
    </div>
    """
    send_email(
        order["customer_email"],
        f"Order #{order['id']} Delivered — Thank you for ordering!",
        html,
    )


# ==========================================
# FRONTEND HTML ROUTES
# ==========================================
@app.get("/", response_class=HTMLResponse)
def page_customer(request: Request):
    return templates.TemplateResponse(request=request, name="index.html")


@app.get("/owner", response_class=HTMLResponse)
def page_owner(request: Request):
    return templates.TemplateResponse(request=request, name="owner.html")


@app.get("/admin", response_class=HTMLResponse)
def page_admin(request: Request):
    return templates.TemplateResponse(request=request, name="admin.html")


@app.get("/ping")
def ping():
    return {"status": "ok"}


# ==========================================
# PUBLIC / CUSTOMER APIs
# ==========================================
@app.get("/api/public/bootstrap")
def public_bootstrap():
    conn = get_db()
    cur = conn.cursor()
    try:
        settings = get_settings_dict(cur)
        cur.execute("SELECT * FROM categories WHERE is_active = TRUE ORDER BY id ASC;")
        categories = cur.fetchall()
        cur.execute("SELECT id, title, image_url, display_order FROM ads ORDER BY display_order ASC, id DESC;")
        ads = cur.fetchall()
        cur.execute(
            """
            SELECT * FROM blood_requests
            WHERE is_active = TRUE AND expires_at > NOW()
            ORDER BY created_at DESC;
            """
        )
        blood_requests = cur.fetchall()
        return {
            "settings": settings,
            "categories": categories,
            "ads": ads,
            "blood_requests": blood_requests,
        }
    finally:
        cur.close()
        conn.close()


@app.get("/api/public/categories/{category_id}/stores")
def public_stores_by_category(category_id: int):
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            """
            SELECT id, store_name, address, image_url, is_open
            FROM stores
            WHERE category_id = %s AND status = 'approved'
            ORDER BY is_open DESC, store_name ASC;
            """,
            (category_id,),
        )
        return {"stores": cur.fetchall()}
    finally:
        cur.close()
        conn.close()


@app.get("/api/public/stores/{store_id}/products")
def public_store_products(store_id: int):
    """Strictly returns ONLY in-stock, approved items belonging to this store_id."""
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            "SELECT id, store_name, address, image_url, is_open, status FROM stores WHERE id = %s;",
            (store_id,),
        )
        store = cur.fetchone()
        if not store or store["status"] != "approved":
            raise HTTPException(status_code=404, detail="Store not found.")

        cur.execute(
            """
            SELECT
                si.id AS inventory_id,
                COALESCE(mp.name_en, si.custom_name_en) AS name_en,
                COALESCE(mp.name_ta, si.custom_name_ta) AS name_ta,
                si.unit,
                si.price
            FROM store_inventory si
            LEFT JOIN master_products mp ON si.master_product_id = mp.id
            WHERE si.store_id = %s
              AND si.in_stock = TRUE
              AND si.is_approved = TRUE
              AND si.price IS NOT NULL
              AND (mp.id IS NULL OR mp.is_approved = TRUE)
            ORDER BY name_en ASC, si.id ASC;
            """,
            (store_id,),
        )
        products = cur.fetchall()
        for p in products:
            p["price"] = float(p["price"])
        return {"store": store, "products": products}
    finally:
        cur.close()
        conn.close()


class CartItemIn(BaseModel):
    inventory_id: int
    qty: int


class OrderCreateIn(BaseModel):
    store_id: int
    customer_name: str
    customer_mobile: str
    customer_address: str
    customer_email: Optional[str] = ""
    items: List[CartItemIn]


@app.post("/api/public/orders")
def create_order(payload: OrderCreateIn):
    if not payload.items:
        raise HTTPException(status_code=400, detail="Your cart is empty.")

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            "SELECT * FROM stores WHERE id = %s AND status = 'approved';",
            (payload.store_id,),
        )
        store = cur.fetchone()
        if not store:
            raise HTTPException(status_code=404, detail="Store not found.")
        if not store["is_open"]:
            raise HTTPException(status_code=400, detail="This store is currently closed.")

        settings = get_settings_dict(cur)
        delivery_fee = float(settings.get("delivery_fee", "20"))

        verified_items = []
        subtotal = 0.0

        for item in payload.items:
            if item.qty <= 0:
                continue
            cur.execute(
                """
                SELECT
                    si.id,
                    COALESCE(mp.name_en, si.custom_name_en) AS name_en,
                    COALESCE(mp.name_ta, si.custom_name_ta) AS name_ta,
                    si.unit,
                    si.price,
                    si.in_stock
                FROM store_inventory si
                LEFT JOIN master_products mp ON si.master_product_id = mp.id
                WHERE si.id = %s AND si.store_id = %s AND si.is_approved = TRUE;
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
                    "inventory_id": row["id"],
                    "name_en": row["name_en"],
                    "name_ta": row["name_ta"],
                    "unit": row["unit"],
                    "price": price,
                    "qty": item.qty,
                    "line_total": line_total,
                }
            )

        if not verified_items:
            raise HTTPException(status_code=400, detail="No valid items in cart.")

        total_amount = round(subtotal + delivery_fee, 2)
        confirm_token = secrets.token_urlsafe(24)

        cur.execute(
            """
            INSERT INTO orders (
                store_id, customer_name, customer_mobile, customer_address,
                customer_email, items_json, subtotal, delivery_fee, total_amount,
                status, confirm_token
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, 'placed', %s)
            RETURNING id;
            """,
            (
                payload.store_id,
                payload.customer_name.strip(),
                payload.customer_mobile.strip(),
                payload.customer_address.strip(),
                (payload.customer_email or "").strip(),
                json.dumps(verified_items, ensure_ascii=False),
                subtotal,
                delivery_fee,
                total_amount,
                confirm_token,
            ),
        )
        order_id = cur.fetchone()["id"]
        conn.commit()

        # Build itemized email for shopkeeper with one-click Order Delivered button
        rows_html = "".join(
            f"<tr><td style='padding:6px;border-bottom:1px solid #eee;'>{i['name_en']} ({i['unit']})</td>"
            f"<td style='padding:6px;border-bottom:1px solid #eee;text-align:center;'>{i['qty']}</td>"
            f"<td style='padding:6px;border-bottom:1px solid #eee;text-align:right;'>₹{i['line_total']:.2f}</td></tr>"
            for i in verified_items
        )
        deliver_url = f"{BASE_URL}/api/orders/confirm-delivery/{confirm_token}"
        email_html = f"""
        <div style="font-family: Arial, sans-serif; max-width: 560px; margin: auto; padding: 20px; border: 1px solid #e5e7eb; border-radius: 10px;">
            <h2 style="color: #15803d; margin-top: 0;">New Order #{order_id} — {store['store_name']}</h2>
            <p><b>Customer Name:</b> {payload.customer_name}<br>
               <b>Mobile:</b> {payload.customer_mobile}<br>
               <b>Address:</b> {payload.customer_address}<br>
               <b>Email:</b> {payload.customer_email or 'Not provided'}</p>
            <table style="width:100%; border-collapse: collapse; margin: 14px 0;">
                <thead>
                    <tr style="background:#f3f4f6;">
                        <th style="padding:8px;text-align:left;">Item</th>
                        <th style="padding:8px;text-align:center;">Qty</th>
                        <th style="padding:8px;text-align:right;">Price</th>
                    </tr>
                </thead>
                <tbody>{rows_html}</tbody>
            </table>
            <p style="text-align:right; margin: 4px 0;">Items Subtotal: <b>₹{subtotal:.2f}</b></p>
            <p style="text-align:right; margin: 4px 0;">Delivery Fee (Yours): <b>₹{delivery_fee:.2f}</b></p>
            <p style="text-align:right; font-size: 18px; margin: 8px 0;">Cash to Collect: <b style="color:#15803d;">₹{total_amount:.2f}</b></p>
            <div style="text-align:center; margin-top: 24px;">
                <a href="{deliver_url}" style="background:#15803d; color:#ffffff; padding: 14px 24px; text-decoration:none; border-radius:8px; font-weight:bold; display:inline-block;">
                    Order Delivered / Done ✓
                </a>
            </div>
            <p style="font-size:12px; color:#6b7280; text-align:center; margin-top:14px;">
                Click the button above after handing over the order to notify the customer.
            </p>
        </div>
        """
        send_email(store["email"], f"New Order #{order_id} (₹{total_amount:.0f}) — {payload.customer_name}", email_html)

        return {
            "message": "Order placed successfully!",
            "order_id": order_id,
            "subtotal": subtotal,
            "delivery_fee": delivery_fee,
            "total_amount": total_amount,
        }
    finally:
        cur.close()
        conn.close()


@app.get("/api/orders/confirm-delivery/{token}", response_class=HTMLResponse)
def confirm_delivery_via_email(token: str):
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            """
            SELECT o.*, s.store_name
            FROM orders o
            JOIN stores s ON o.store_id = s.id
            WHERE o.confirm_token = %s;
            """,
            (token,),
        )
        order = cur.fetchone()
        if not order:
            return HTMLResponse("<h2>Invalid or expired order link.</h2>", status_code=404)

        if order["status"] != "delivered":
            cur.execute("UPDATE orders SET status = 'delivered' WHERE id = %s;", (order["id"],))
            conn.commit()
            send_customer_delivered_email(order, order["store_name"])

        return HTMLResponse(
            f"""
            <html><body style="font-family:Arial,sans-serif;text-align:center;padding:50px;background:#f7f8fa;">
                <div style="max-width:420px;margin:auto;background:#fff;padding:30px;border-radius:14px;box-shadow:0 4px 12px rgba(0,0,0,0.08);">
                    <h1 style="color:#15803d;">Order #{order['id']} Delivered ✓</h1>
                    <p>Thank you, <b>{order['store_name']}</b>! The order has been marked as delivered.</p>
                    <p style="color:#6b7280;font-size:14px;">If the customer entered an email address, a thank-you confirmation has been sent to them.</p>
                </div>
            </body></html>
            """
        )
    finally:
        cur.close()
        conn.close()


# ==========================================
# BLOOD DONORS & URGENT REQUESTS APIs
# ==========================================
class BloodDonorIn(BaseModel):
    name: str
    mobile: str
    blood_group: str


class BloodRequestIn(BaseModel):
    patient_name: str
    blood_group: str
    units: Optional[str] = ""
    hospital_address: str
    mobile: str
    notes: Optional[str] = ""


@app.get("/api/public/blood/donors")
def list_blood_donors(blood_group: Optional[str] = None):
    conn = get_db()
    cur = conn.cursor()
    try:
        if blood_group:
            cur.execute(
                "SELECT * FROM blood_donors WHERE is_available = TRUE AND blood_group = %s ORDER BY id DESC;",
                (blood_group,),
            )
        else:
            cur.execute("SELECT * FROM blood_donors WHERE is_available = TRUE ORDER BY id DESC;")
        return {"donors": cur.fetchall()}
    finally:
        cur.close()
        conn.close()


@app.post("/api/public/blood/donors")
def add_blood_donor(payload: BloodDonorIn):
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            """
            INSERT INTO blood_donors (name, mobile, blood_group, is_available)
            VALUES (%s, %s, %s, TRUE) RETURNING id;
            """,
            (payload.name.strip(), payload.mobile.strip(), payload.blood_group.strip().upper()),
        )
        donor_id = cur.fetchone()["id"]
        conn.commit()
        return {"message": "Thank you! Your details are now listed.", "id": donor_id}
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
            SELECT * FROM blood_requests
            WHERE is_active = TRUE AND expires_at > NOW()
            ORDER BY created_at DESC;
            """
        )
        return {"requests": cur.fetchall()}
    finally:
        cur.close()
        conn.close()


@app.post("/api/public/blood/requests")
def create_blood_request(payload: BloodRequestIn):
    conn = get_db()
    cur = conn.cursor()
    try:
        settings = get_settings_dict(cur)
        expiry_hours = int(settings.get("blood_expiry_hours", "48"))
        expires_at = datetime.utcnow() + timedelta(hours=expiry_hours)

        cur.execute(
            """
            INSERT INTO blood_requests (
                patient_name, blood_group, units, hospital_address, mobile, notes, is_active, expires_at
            )
            VALUES (%s, %s, %s, %s, %s, %s, TRUE, %s) RETURNING id;
            """,
            (
                payload.patient_name.strip(),
                payload.blood_group.strip().upper(),
                (payload.units or "").strip(),
                payload.hospital_address.strip(),
                payload.mobile.strip(),
                (payload.notes or "").strip(),
                expires_at,
            ),
        )
        req_id = cur.fetchone()["id"]
        conn.commit()
        return {"message": "Urgent blood request posted to the top alert banner.", "id": req_id}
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
    identifier: str  # Mobile OR Email
    password: str


class ForgotPasswordIn(BaseModel):
    email: str


class ResetPasswordIn(BaseModel):
    email: str
    otp: str
    new_password: str
    confirm_password: str


@app.get("/api/owner/categories")
def owner_category_choices():
    """Returns all categories (including hidden ones) so shopkeepers can pick from dropdown or choose Other."""
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT id, name_en, name_ta FROM categories ORDER BY id ASC;")
        return {"categories": cur.fetchall()}
    finally:
        cur.close()
        conn.close()


@app.post("/api/owner/register")
def owner_register(payload: OwnerRegisterIn):
    if payload.password != payload.confirm_password:
        raise HTTPException(status_code=400, detail="Passwords do not match.")
    if len(payload.password) < 4:
        raise HTTPException(status_code=400, detail="Password must be at least 4 characters.")

    email = payload.email.strip().lower()
    mobile = payload.mobile.strip()
    pw_hash = hash_password(payload.password)

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT id, status FROM stores WHERE email = %s OR mobile = %s;", (email, mobile))
        existing = cur.fetchone()
        if existing:
            if existing["status"] == "pending_otp":
                cur.execute(
                    """
                    UPDATE stores
                    SET store_name=%s, owner_name=%s, address=%s, mobile=%s, email=%s,
                        password_hash=%s, category_id=%s, requested_category=%s, image_url=%s
                    WHERE id=%s;
                    """,
                    (
                        payload.store_name.strip(),
                        payload.owner_name.strip(),
                        payload.address.strip(),
                        mobile,
                        email,
                        pw_hash,
                        payload.category_id,
                        (payload.requested_category or "").strip(),
                        (payload.image_url or "").strip(),
                        existing["id"],
                    ),
                )
            else:
                raise HTTPException(status_code=400, detail="A store with this mobile number or email already exists.")
        else:
            cur.execute(
                """
                INSERT INTO stores (
                    store_name, owner_name, address, mobile, email, password_hash,
                    category_id, requested_category, image_url, status
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, 'pending_otp');
                """,
                (
                    payload.store_name.strip(),
                    payload.owner_name.strip(),
                    payload.address.strip(),
                    mobile,
                    email,
                    pw_hash,
                    payload.category_id,
                    (payload.requested_category or "").strip(),
                    (payload.image_url or "").strip(),
                ),
            )

        otp = str(random.randint(100000, 999999))
        expires_at = datetime.utcnow() + timedelta(minutes=15)
        cur.execute("DELETE FROM otp_codes WHERE email = %s AND purpose = 'signup';", (email,))
        cur.execute(
            "INSERT INTO otp_codes (email, otp, purpose, expires_at) VALUES (%s, %s, 'signup', %s);",
            (email, otp, expires_at),
        )
        conn.commit()

        send_email(
            email,
            f"Your Store Registration OTP: {otp}",
            f"<h2>Parthibanur Mart</h2><p>Your OTP to verify your store registration is: <b style='font-size:22px;'>{otp}</b></p><p>Valid for 15 minutes.</p>",
        )
        return {"message": "OTP sent to your email. Please enter it to submit your store for Admin approval."}
    finally:
        cur.close()
        conn.close()


@app.post("/api/owner/verify-otp")
def owner_verify_otp(payload: VerifyOtpIn):
    email = payload.email.strip().lower()
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            """
            SELECT id FROM otp_codes
            WHERE email = %s AND otp = %s AND purpose = 'signup' AND expires_at > NOW();
            """,
            (email, payload.otp.strip()),
        )
        if not cur.fetchone():
            raise HTTPException(status_code=400, detail="Invalid or expired OTP.")

        cur.execute("UPDATE stores SET status = 'pending_approval' WHERE email = %s;", (email,))
        cur.execute("DELETE FROM otp_codes WHERE email = %s AND purpose = 'signup';", (email,))
        conn.commit()
        return {"message": "Email verified! Your store has been sent to Admin for approval. Once approved, it will appear on the website."}
    finally:
        cur.close()
        conn.close()


@app.post("/api/owner/login")
def owner_login(payload: OwnerLoginIn):
    identifier = payload.identifier.strip()
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            "SELECT * FROM stores WHERE LOWER(email) = LOWER(%s) OR mobile = %s;",
            (identifier, identifier),
        )
        store = cur.fetchone()
        if not store or not verify_password(payload.password, store["password_hash"]):
            raise HTTPException(status_code=401, detail="Invalid mobile/email or password.")

        settings = get_settings_dict(cur)
        if store["status"] == "pending_otp":
            raise HTTPException(status_code=403, detail="Please complete your email OTP verification first.")
        if store["status"] == "pending_approval":
            raise HTTPException(
                status_code=403,
                detail=settings.get("admin_support_text", "Your store is still not approved by Admin."),
            )
        if store["status"] != "approved":
            raise HTTPException(status_code=403, detail=f"Store account status: {store['status']}. Please contact Admin.")

        token = create_token(
            {
                "role": "owner",
                "store_id": store["id"],
                "exp": (datetime.utcnow() + timedelta(days=7)).timestamp(),
            }
        )
        return {
            "token": token,
            "store": {
                "id": store["id"],
                "store_name": store["store_name"],
                "owner_name": store["owner_name"],
                "address": store["address"],
                "is_open": store["is_open"],
            },
        }
    finally:
        cur.close()
        conn.close()


@app.post("/api/owner/forgot-password")
def owner_forgot_password(payload: ForgotPasswordIn):
    email = payload.email.strip().lower()
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT id FROM stores WHERE LOWER(email) = %s;", (email,))
        if not cur.fetchone():
            raise HTTPException(status_code=404, detail="No store found with this email.")

        otp = str(random.randint(100000, 999999))
        expires_at = datetime.utcnow() + timedelta(minutes=15)
        cur.execute("DELETE FROM otp_codes WHERE email = %s AND purpose = 'forgot_password';", (email,))
        cur.execute(
            "INSERT INTO otp_codes (email, otp, purpose, expires_at) VALUES (%s, %s, 'forgot_password', %s);",
            (email, otp, expires_at),
        )
        conn.commit()

        send_email(
            email,
            f"Password Reset OTP: {otp}",
            f"<h2>Parthibanur Mart</h2><p>Your password reset OTP is: <b style='font-size:22px;'>{otp}</b></p><p>Valid for 15 minutes.</p>",
        )
        return {"message": "Password reset OTP sent to your email."}
    finally:
        cur.close()
        conn.close()


@app.post("/api/owner/reset-password")
def owner_reset_password(payload: ResetPasswordIn):
    if payload.new_password != payload.confirm_password:
        raise HTTPException(status_code=400, detail="Passwords do not match.")

    email = payload.email.strip().lower()
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            """
            SELECT id FROM otp_codes
            WHERE email = %s AND otp = %s AND purpose = 'forgot_password' AND expires_at > NOW();
            """,
            (email, payload.otp.strip()),
        )
        if not cur.fetchone():
            raise HTTPException(status_code=400, detail="Invalid or expired OTP.")

        cur.execute("UPDATE stores SET password_hash = %s WHERE LOWER(email) = %s;", (hash_password(payload.new_password), email))
        cur.execute("DELETE FROM otp_codes WHERE email = %s AND purpose = 'forgot_password';", (email,))
        conn.commit()
        return {"message": "Password updated successfully! You can now log in."}
    finally:
        cur.close()
        conn.close()


def _fetch_store_dashboard_items(cur, store_id: int, category_id: Optional[int]):
    """Returns this store's saved inventory rows PLUS unsaved master products in its category (default No Stock)."""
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
        ORDER BY name_en ASC, si.id ASC;
        """,
        (store_id,),
    )
    saved_rows = cur.fetchall()
    used_master_ids = {r["master_product_id"] for r in saved_rows if r["master_product_id"] is not None}

    items = []
    for r in saved_rows:
        items.append(
            {
                "inventory_id": r["inventory_id"],
                "master_product_id": r["master_product_id"],
                "name_en": r["name_en"],
                "name_ta": r["name_ta"],
                "unit": r["unit"],
                "price": float(r["price"]) if r["price"] is not None else None,
                "in_stock": r["in_stock"],
                "is_approved": r["is_approved"],
            }
        )

    if category_id:
        cur.execute(
            """
            SELECT id, name_en, name_ta, default_unit
            FROM master_products
            WHERE category_id = %s AND is_approved = TRUE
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
                        "name_ta": mp["name_ta"],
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
                   s.category_id, s.is_open, s.image_url, c.name_en AS category_name
            FROM stores s
            LEFT JOIN categories c ON s.category_id = c.id
            WHERE s.id = %s;
            """,
            (store_id,),
        )
        store = cur.fetchone()
        settings = get_settings_dict(cur)
        items = _fetch_store_dashboard_items(cur, store_id, store["category_id"])
        return {
            "store": store,
            "shopkeeper_caption": settings.get("shopkeeper_caption", ""),
            "items": items,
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
    """Saves a single product row (or creates a new [+] duplicate variant row) strictly for this store_id."""
    if payload.in_stock and (payload.price is None or payload.price <= 0):
        raise HTTPException(status_code=400, detail="Enter a valid price to mark item In Stock.")

    conn = get_db()
    cur = conn.cursor()
    try:
        if payload.inventory_id:
            cur.execute(
                """
                UPDATE store_inventory
                SET unit = %s, price = %s, in_stock = %s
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
    """Submits a missing product to Admin approval queue; hidden from customers until approved."""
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
        cur.execute(
            "SELECT * FROM orders WHERE store_id = %s ORDER BY created_at DESC LIMIT 50;",
            (store_id,),
        )
        orders = cur.fetchall()
        for o in orders:
            o["items"] = json.loads(o["items_json"])
            o["subtotal"] = float(o["subtotal"])
            o["delivery_fee"] = float(o["delivery_fee"])
            o["total_amount"] = float(o["total_amount"])
        return {"orders": orders}
    finally:
        cur.close()
        conn.close()


@app.post("/api/owner/orders/{order_id}/deliver")
def owner_mark_delivered(order_id: int, store_id: int = Depends(require_owner)):
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            """
            SELECT o.*, s.store_name FROM orders o
            JOIN stores s ON o.store_id = s.id
            WHERE o.id = %s AND o.store_id = %s;
            """,
            (order_id, store_id),
        )
        order = cur.fetchone()
        if not order:
            raise HTTPException(status_code=404, detail="Order not found.")
        if order["status"] != "delivered":
            cur.execute("UPDATE orders SET status = 'delivered' WHERE id = %s;", (order_id,))
            conn.commit()
            send_customer_delivered_email(order, order["store_name"])
        return {"message": "Order marked as delivered."}
    finally:
        cur.close()
        conn.close()


# ==========================================
# ADMIN PANEL APIs
# ==========================================
class AdminLoginIn(BaseModel):
    password: str


@app.post("/api/admin/login")
def admin_login(payload: AdminLoginIn):
    if not hmac.compare_digest(payload.password, ADMIN_PASSWORD):
        raise HTTPException(status_code=401, detail="Wrong Admin password.")
    token = create_token(
        {
            "role": "admin",
            "exp": (datetime.utcnow() + timedelta(hours=12)).timestamp(),
        }
    )
    return {"token": token}


@app.get("/api/admin/overview")
def admin_overview(_: bool = Depends(require_admin)):
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT COUNT(*) AS c FROM stores WHERE status = 'pending_approval';")
        pending_stores = cur.fetchone()["c"]
        cur.execute("SELECT COUNT(*) AS c FROM stores WHERE status = 'approved';")
        active_stores = cur.fetchone()["c"]
        cur.execute("SELECT COUNT(*) AS c FROM orders WHERE created_at::date = CURRENT_DATE;")
        today_orders = cur.fetchone()["c"]
        cur.execute("SELECT COUNT(*) AS c FROM orders;")
        total_orders = cur.fetchone()["c"]
        cur.execute("SELECT COUNT(*) AS c FROM blood_requests WHERE is_active = TRUE AND expires_at > NOW();")
        active_blood = cur.fetchone()["c"]
        cur.execute("SELECT COUNT(*) AS c FROM master_products WHERE is_approved = FALSE;")
        pending_products = cur.fetchone()["c"]

        return {
            "stats": {
                "pending_stores": pending_stores,
                "active_stores": active_stores,
                "today_orders": today_orders,
                "total_orders": total_orders,
                "active_blood": active_blood,
                "pending_products": pending_products,
            },
            "settings": get_settings_dict(cur),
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
            cur.execute(
                """
                INSERT INTO site_settings (key, value) VALUES (%s, %s)
                ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value;
                """,
                (k, str(v)),
            )
        conn.commit()
        return {"message": "Settings updated."}
    finally:
        cur.close()
        conn.close()


# --- Admin: Stores ---
@app.get("/api/admin/stores")
def admin_list_stores(_: bool = Depends(require_admin)):
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            """
            SELECT s.id, s.store_name, s.owner_name, s.address, s.mobile, s.email,
                   s.category_id, s.requested_category, s.image_url, s.status, s.is_open,
                   s.created_at, c.name_en AS category_name
            FROM stores s
            LEFT JOIN categories c ON s.category_id = c.id
            ORDER BY CASE WHEN s.status = 'pending_approval' THEN 0 ELSE 1 END, s.id DESC;
            """
        )
        return {"stores": cur.fetchall()}
    finally:
        cur.close()
        conn.close()


class AdminStoreUpdateIn(BaseModel):
    status: Optional[str] = None
    category_id: Optional[int] = None
    store_name: Optional[str] = None
    address: Optional[str] = None
    image_url: Optional[str] = None
    is_open: Optional[bool] = None


@app.put("/api/admin/stores/{store_id}")
def admin_update_store(store_id: int, payload: AdminStoreUpdateIn, _: bool = Depends(require_admin)):
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT * FROM stores WHERE id = %s;", (store_id,))
        store = cur.fetchone()
        if not store:
            raise HTTPException(status_code=404, detail="Store not found.")

        new_status = payload.status if payload.status is not None else store["status"]
        new_cat = payload.category_id if payload.category_id is not None else store["category_id"]
        new_name = payload.store_name if payload.store_name is not None else store["store_name"]
        new_addr = payload.address if payload.address is not None else store["address"]
        new_img = payload.image_url if payload.image_url is not None else store["image_url"]
        new_open = payload.is_open if payload.is_open is not None else store["is_open"]

        cur.execute(
            """
            UPDATE stores
            SET status=%s, category_id=%s, store_name=%s, address=%s, image_url=%s, is_open=%s
            WHERE id=%s;
            """,
            (new_status, new_cat, new_name, new_addr, new_img, new_open, store_id),
        )
        conn.commit()

        if store["status"] != "approved" and new_status == "approved":
            send_email(
                store["email"],
                f"Your Store '{new_name}' is Approved!",
                f"<h2>Congratulations!</h2><p>Your store <b>{new_name}</b> has been approved by Admin. You can now log in at <a href='{BASE_URL}/owner'>{BASE_URL}/owner</a> to set your product prices and start receiving orders.</p>",
            )
        return {"message": "Store updated."}
    finally:
        cur.close()
        conn.close()


class AdminResetPasswordIn(BaseModel):
    new_password: str


@app.post("/api/admin/stores/{store_id}/reset-password")
def admin_reset_store_password(store_id: int, payload: AdminResetPasswordIn, _: bool = Depends(require_admin)):
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("UPDATE stores SET password_hash = %s WHERE id = %s;", (hash_password(payload.new_password), store_id))
        conn.commit()
        return {"message": "Shopkeeper password reset successfully."}
    finally:
        cur.close()
        conn.close()


@app.delete("/api/admin/stores/{store_id}")
def admin_delete_store(store_id: int, _: bool = Depends(require_admin)):
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("DELETE FROM stores WHERE id = %s;", (store_id,))
        conn.commit()
        return {"message": "Store deleted."}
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


# --- Admin: Categories ---
class CategoryIn(BaseModel):
    name_en: str
    name_ta: Optional[str] = ""
    image_url: Optional[str] = ""
    is_active: bool = False


@app.get("/api/admin/categories")
def admin_list_categories(_: bool = Depends(require_admin)):
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT * FROM categories ORDER BY id ASC;")
        return {"categories": cur.fetchall()}
    finally:
        cur.close()
        conn.close()


@app.post("/api/admin/categories")
def admin_create_category(payload: CategoryIn, _: bool = Depends(require_admin)):
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            """
            INSERT INTO categories (name_en, name_ta, image_url, is_active)
            VALUES (%s, %s, %s, %s) RETURNING id;
            """,
            (payload.name_en.strip(), (payload.name_ta or "").strip(), (payload.image_url or "").strip(), payload.is_active),
        )
        cat_id = cur.fetchone()["id"]
        conn.commit()
        return {"message": "Category created.", "id": cat_id}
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
            UPDATE categories SET name_en=%s, name_ta=%s, image_url=%s, is_active=%s
            WHERE id=%s;
            """,
            (payload.name_en.strip(), (payload.name_ta or "").strip(), (payload.image_url or "").strip(), payload.is_active, cat_id),
        )
        conn.commit()
        return {"message": "Category updated."}
    finally:
        cur.close()
        conn.close()


@app.delete("/api/admin/categories/{cat_id}")
def admin_delete_category(cat_id: int, _: bool = Depends(require_admin)):
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("DELETE FROM categories WHERE id = %s;", (cat_id,))
        conn.commit()
        return {"message": "Category deleted."}
    finally:
        cur.close()
        conn.close()


# --- Admin: Master Products & Custom Product Approvals ---
class MasterProductIn(BaseModel):
    category_id: int
    name_en: str
    name_ta: Optional[str] = ""
    default_unit: str = "1 Pack"


@app.get("/api/admin/master-products")
def admin_list_master_products(_: bool = Depends(require_admin)):
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            """
            SELECT mp.*, c.name_en AS category_name, s.store_name AS submitted_by_store
            FROM master_products mp
            LEFT JOIN categories c ON mp.category_id = c.id
            LEFT JOIN stores s ON mp.submitted_by_store_id = s.id
            ORDER BY mp.is_approved ASC, c.name_en ASC, mp.name_en ASC;
            """
        )
        return {"products": cur.fetchall()}
    finally:
        cur.close()
        conn.close()


@app.post("/api/admin/master-products")
def admin_add_master_product(payload: MasterProductIn, _: bool = Depends(require_admin)):
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            """
            INSERT INTO master_products (category_id, name_en, name_ta, default_unit, is_approved)
            VALUES (%s, %s, %s, %s, TRUE) RETURNING id;
            """,
            (payload.category_id, payload.name_en.strip(), (payload.name_ta or "").strip(), payload.default_unit.strip()),
        )
        pid = cur.fetchone()["id"]
        conn.commit()
        return {"message": "Master product added.", "id": pid}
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
        return {"message": "Product approved and added to category catalog."}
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
        return {"message": "Product removed."}
    finally:
        cur.close()
        conn.close()


# --- Admin & Public: Ad Banners ---
MAX_AD_IMAGE_BYTES = 250 * 1024  # 250 KB safety cap
ALLOWED_AD_MIME_TYPES = {"image/jpeg", "image/png", "image/webp"}


def _decode_ad_image(image_base64: str, image_mime: Optional[str] = None):
    raw_input = image_base64.strip()
    mime = (image_mime or "").strip().lower()

    if raw_input.startswith("data:") and ";base64," in raw_input:
        header, b64_part = raw_input.split(";base64,", 1)
        mime = header[5:].split(";", 1)[0].strip().lower()
    else:
        b64_part = raw_input

    if mime not in ALLOWED_AD_MIME_TYPES:
        raise HTTPException(status_code=400, detail="Only JPEG, PNG, or WebP images are allowed.")

    if len(b64_part) > 360000:
        raise HTTPException(status_code=400, detail="Compressed image is too large (max 250 KB).")

    try:
        img_bytes = base64.b64decode(b64_part, validate=True)
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid image data.")

    if not img_bytes or len(img_bytes) > MAX_AD_IMAGE_BYTES:
        raise HTTPException(status_code=400, detail="Image must be smaller than 250 KB after compression.")

    is_valid_sig = (
        (mime == "image/jpeg" and img_bytes.startswith(b"\xff\xd8\xff"))
        or (mime == "image/png" and img_bytes.startswith(b"\x89PNG\r\n\x1a\n"))
        or (mime == "image/webp" and len(img_bytes) >= 12 and img_bytes[:4] == b"RIFF" and img_bytes[8:12] == b"WEBP")
    )
    if not is_valid_sig:
        raise HTTPException(status_code=400, detail="Uploaded file does not match a valid JPEG, PNG, or WebP image.")

    return img_bytes, mime


class AdIn(BaseModel):
    title: Optional[str] = ""
    image_url: Optional[str] = ""
    image_base64: Optional[str] = None
    image_mime: Optional[str] = None
    display_order: int = 0


@app.get("/api/public/ads/{ad_id}/image")
def public_ad_image(ad_id: int):
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT image_data, image_mime FROM ads WHERE id = %s;", (ad_id,))
        row = cur.fetchone()
        if not row or not row["image_data"]:
            raise HTTPException(status_code=404, detail="Ad image not found.")
        return Response(
            content=bytes(row["image_data"]),
            media_type=row["image_mime"] or "image/jpeg",
            headers={"Cache-Control": "public, max-age=31536000, immutable"},
        )
    finally:
        cur.close()
        conn.close()


@app.get("/api/admin/ads")
def admin_list_ads(_: bool = Depends(require_admin)):
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT id, title, image_url, display_order FROM ads ORDER BY display_order ASC, id DESC;")
        return {"ads": cur.fetchall()}
    finally:
        cur.close()
        conn.close()


@app.post("/api/admin/ads")
def admin_add_ad(payload: AdIn, _: bool = Depends(require_admin)):
    title = (payload.title or "").strip()
    img_bytes = None
    img_mime = None
    image_url = (payload.image_url or "").strip()

    if payload.image_base64:
        img_bytes, img_mime = _decode_ad_image(payload.image_base64, payload.image_mime)
        image_url = ""
    elif image_url:
        if not image_url.startswith(("https://", "http://", "/")):
            raise HTTPException(status_code=400, detail="Enter a valid http(s) image URL or upload a photo.")
    else:
        raise HTTPException(status_code=400, detail="Please attach an image photo or enter a banner image URL.")

    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            """
            INSERT INTO ads (title, image_url, display_order, image_data, image_mime)
            VALUES (%s, %s, %s, %s, %s)
            RETURNING id;
            """,
            (title, image_url, payload.display_order, img_bytes, img_mime),
        )
        ad_id = cur.fetchone()["id"]
        if img_bytes is not None:
            image_url = f"/api/public/ads/{ad_id}/image"
            cur.execute("UPDATE ads SET image_url = %s WHERE id = %s;", (image_url, ad_id))
        conn.commit()
        return {"message": "Ad published to homepage.", "id": ad_id, "image_url": image_url}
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
        return {"message": "Ad removed from homepage."}
    finally:
        cur.close()
        conn.close()


# --- Admin: Blood Requests & Donors ---
@app.get("/api/admin/blood")
def admin_list_blood(_: bool = Depends(require_admin)):
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT * FROM blood_requests ORDER BY created_at DESC;")
        reqs = cur.fetchall()
        cur.execute("SELECT * FROM blood_donors ORDER BY id DESC;")
        donors = cur.fetchall()
        return {"requests": reqs, "donors": donors}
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
        return {"message": "Blood request removed."}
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
        return {"message": "Donor removed."}
    finally:
        cur.close()
        conn.close()


# --- Admin: Orders ---
@app.get("/api/admin/orders")
def admin_list_orders(_: bool = Depends(require_admin)):
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            """
            SELECT o.*, s.store_name
            FROM orders o
            JOIN stores s ON o.store_id = s.id
            ORDER BY o.created_at DESC LIMIT 100;
            """
        )
        orders = cur.fetchall()
        for o in orders:
            o["items"] = json.loads(o["items_json"])
            o["subtotal"] = float(o["subtotal"])
            o["delivery_fee"] = float(o["delivery_fee"])
            o["total_amount"] = float(o["total_amount"])
        return {"orders": orders}
    finally:
        cur.close()
        conn.close()


@app.post("/api/admin/orders/{order_id}/deliver")
def admin_mark_delivered(order_id: int, _: bool = Depends(require_admin)):
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            """
            SELECT o.*, s.store_name FROM orders o
            JOIN stores s ON o.store_id = s.id
            WHERE o.id = %s;
            """,
            (order_id,),
        )
        order = cur.fetchone()
        if not order:
            raise HTTPException(status_code=404, detail="Order not found.")
        if order["status"] != "delivered":
            cur.execute("UPDATE orders SET status = 'delivered' WHERE id = %s;", (order_id,))
            conn.commit()
            send_customer_delivered_email(order, order["store_name"])
        return {"message": "Order marked as delivered."}
    finally:
        cur.close()
        conn.close()
