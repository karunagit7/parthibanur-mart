import os

# ==========================================
# SECRETS & ENVIRONMENT (SET IN RENDER ONLY)
# ==========================================
DATABASE_URL = os.getenv("DATABASE_URL", "").strip()
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "").strip()
BREVO_API_KEY = os.getenv("BREVO_API_KEY", "").strip()
SENDER_EMAIL = os.getenv("SENDER_EMAIL", "").strip()
SENDER_NAME = os.getenv("SENDER_NAME", "Ullurmart-Rmd").strip() or "Ullurmart-Rmd"
BASE_URL = os.getenv("BASE_URL", "http://localhost:8000").strip().rstrip("/")

# Optional minimal one-way Telegram ping (set in Render only; blank = disabled)
TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "").strip()

# ==========================================
# BRAND & SESSION RULES
# ==========================================
BRAND_NAME = "Ullurmart-Rmd"

ADMIN_COOKIE_NAME = "ullurmart_admin_sid"
OWNER_COOKIE_NAME = "ullurmart_owner_sid"
CUSTOMER_COOKIE_NAME = "ullurmart_cust_sid"
CITY_COOKIE_NAME = "ullurmart_city"

ADMIN_SESSION_IDLE_MINUTES = 30
OWNER_SESSION_IDLE_MINUTES = 30
CUSTOMER_SESSION_IDLE_MINUTES = 60 * 24 * 7  # 7 days
CUSTOMER_SESSION_MAX_HOURS = 24 * 30         # 30 days
SESSION_MAX_HOURS = 12
SESSION_TOUCH_INTERVAL_SECONDS = 120

# ==========================================
# ORDER SELF-SERVICE & OTP RULES
# ==========================================
CANCEL_WINDOW_MINUTES = 7
ADDON_WINDOW_MINUTES = 10
MAX_LOOKUP_ATTEMPTS = 5
OTP_EXPIRY_MINUTES = 15
MAX_OTP_ATTEMPTS = 5

CUSTOMER_OTP_EXPIRY_MINUTES = 10
CUSTOMER_OTP_COOLDOWN_SECONDS = 30
CUSTOMER_OTP_DAILY_LIMIT = 3
CUSTOMER_OTP_MAX_ATTEMPTS = 5

# ==========================================
# IMAGE UPLOAD CAPS (COMPRESSED BYTES IN DB)
# ==========================================
MAX_AD_IMAGE_BYTES = 250 * 1024       # 250 KB
MAX_STORE_IMAGE_BYTES = 80 * 1024     # 80 KB (storefront top strip)
MAX_CAT_IMAGE_BYTES = 80 * 1024       # 80 KB
MAX_PRODUCT_IMAGE_BYTES = 40 * 1024   # 40 KB (shared product thumbnail)

# ==========================================
# RESERVED URL SLUGS (BLOCKED FOR CITIES)
# ==========================================
RESERVED_SLUGS = frozenset({
    "admin",
    "owner",
    "api",
    "ping",
    "static",
    "robots.txt",
    "favicon.ico",
    "sitemap.xml",
    "health",
    "login",
    "logout",
    "sos",
    "emergency",
})