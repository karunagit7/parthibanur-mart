import os

DATABASE_URL = os.getenv("DATABASE_URL", "").strip()
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "Parthi@2026").strip()
BREVO_API_KEY = os.getenv("BREVO_API_KEY", "").strip()
SENDER_EMAIL = os.getenv("SENDER_EMAIL", "").strip()
SENDER_NAME = os.getenv("SENDER_NAME", "Parthibanur Mart").strip()
BASE_URL = os.getenv("BASE_URL", "http://localhost:8000").strip().rstrip("/")
