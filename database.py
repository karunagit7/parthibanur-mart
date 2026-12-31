import psycopg2
from psycopg2.extras import RealDictCursor
from config import (
    DATABASE_URL,
    BRAND_NAME,
    SENDER_EMAIL,
    CANCEL_WINDOW_MINUTES,
    ADDON_WINDOW_MINUTES,
)


def get_db():
    if not DATABASE_URL:
        raise RuntimeError("DATABASE_URL environment variable is not set.")
    return psycopg2.connect(
        DATABASE_URL,
        cursor_factory=RealDictCursor,
        connect_timeout=10,
    )


def _table_exists(cur, table_name: str) -> bool:
    cur.execute(
        """
        SELECT 1
        FROM information_schema.tables
        WHERE table_schema = 'public' AND table_name = %s
        LIMIT 1;
        """,
        (table_name,),
    )
    return cur.fetchone() is not None


def _column_exists(cur, table_name: str, column_name: str) -> bool:
    cur.execute(
        """
        SELECT 1
        FROM information_schema.columns
        WHERE table_schema = 'public'
          AND table_name = %s
          AND column_name = %s
        LIMIT 1;
        """,
        (table_name, column_name),
    )
    return cur.fetchone() is not None


def _drop_not_null_if_exists(cur, table_name: str, column_name: str):
    if _column_exists(cur, table_name, column_name):
        cur.execute(f"ALTER TABLE {table_name} ALTER COLUMN {column_name} DROP NOT NULL;")


def init_db():
    conn = get_db()
    cur = conn.cursor()
    try:
        had_ads_table = _table_exists(cur, "ads")
        had_ad_all_locations = had_ads_table and _column_exists(cur, "ads", "all_locations")

        # ------------------------------------------
        # 1. CREATE ALL TABLES (FK-SAFE ORDER)
        # ------------------------------------------
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS site_settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS site_media (
                key TEXT PRIMARY KEY,
                image_data BYTEA,
                image_mime TEXT,
                image_version INTEGER NOT NULL DEFAULT 1,
                updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            );

            CREATE TABLE IF NOT EXISTS locations (
                id SERIAL PRIMARY KEY,
                name_en TEXT NOT NULL,
                name_ta TEXT DEFAULT '',
                slug TEXT UNIQUE NOT NULL,
                delivery_fee NUMERIC(10, 2) NOT NULL DEFAULT 20,
                free_delivery_above NUMERIC(10, 2) NOT NULL DEFAULT 0,
                is_active BOOLEAN NOT NULL DEFAULT TRUE,
                display_order INTEGER NOT NULL DEFAULT 0,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            );

            CREATE TABLE IF NOT EXISTS categories (
                id SERIAL PRIMARY KEY,
                name_en TEXT NOT NULL,
                name_ta TEXT DEFAULT '',
                image_url TEXT DEFAULT '',
                image_data BYTEA,
                image_mime TEXT,
                image_version INTEGER NOT NULL DEFAULT 1,
                display_order INTEGER NOT NULL DEFAULT 0,
                is_active BOOLEAN NOT NULL DEFAULT FALSE
            );

            CREATE TABLE IF NOT EXISTS stores (
                id SERIAL PRIMARY KEY,
                location_id INTEGER REFERENCES locations(id) ON DELETE RESTRICT,
                store_name TEXT NOT NULL,
                owner_name TEXT NOT NULL,
                address TEXT NOT NULL,
                mobile TEXT UNIQUE NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                category_id INTEGER REFERENCES categories(id) ON DELETE SET NULL,
                requested_category TEXT DEFAULT '',
                fssai_number TEXT DEFAULT '',
                fssai_expiry_date DATE,
                fssai_expiry_warned_for DATE,
                image_url TEXT DEFAULT '',
                image_data BYTEA,
                image_mime TEXT,
                image_version INTEGER NOT NULL DEFAULT 1,
                status TEXT NOT NULL DEFAULT 'pending_otp',
                is_hidden BOOLEAN NOT NULL DEFAULT FALSE,
                is_open BOOLEAN NOT NULL DEFAULT TRUE,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            );

            CREATE TABLE IF NOT EXISTS users (
                id SERIAL PRIMARY KEY,
                full_name TEXT NOT NULL,
                mobile TEXT NOT NULL,
                email TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                email_verified BOOLEAN NOT NULL DEFAULT FALSE,
                saved_addresses JSONB NOT NULL DEFAULT '[]'::jsonb,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            );

            CREATE TABLE IF NOT EXISTS user_sessions (
                token_hash TEXT PRIMARY KEY,
                role TEXT NOT NULL,
                store_id INTEGER REFERENCES stores(id) ON DELETE CASCADE,
                user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                last_active_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                expires_at TIMESTAMPTZ NOT NULL
            );

            CREATE TABLE IF NOT EXISTS email_otps (
                id SERIAL PRIMARY KEY,
                user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
                email TEXT NOT NULL,
                purpose TEXT NOT NULL,
                otp_hash TEXT NOT NULL,
                pending_order_id INTEGER,
                attempts INTEGER NOT NULL DEFAULT 0,
                expires_at TIMESTAMPTZ NOT NULL,
                consumed_at TIMESTAMPTZ,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            );

            CREATE TABLE IF NOT EXISTS otp_codes (
                id SERIAL PRIMARY KEY,
                email TEXT NOT NULL,
                otp_hash TEXT DEFAULT '',
                purpose TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                expires_at TIMESTAMPTZ NOT NULL,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            );

            CREATE TABLE IF NOT EXISTS master_products (
                id SERIAL PRIMARY KEY,
                category_id INTEGER REFERENCES categories(id) ON DELETE RESTRICT,
                name_en TEXT NOT NULL,
                name_ta TEXT DEFAULT '',
                default_unit TEXT NOT NULL DEFAULT '1 Pack',
                image_data BYTEA,
                image_mime TEXT,
                image_version INTEGER NOT NULL DEFAULT 1,
                is_approved BOOLEAN NOT NULL DEFAULT TRUE,
                is_hidden BOOLEAN NOT NULL DEFAULT FALSE,
                submitted_by_store_id INTEGER REFERENCES stores(id) ON DELETE SET NULL,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            );

            CREATE TABLE IF NOT EXISTS store_inventory (
                id SERIAL PRIMARY KEY,
                store_id INTEGER NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
                master_product_id INTEGER REFERENCES master_products(id) ON DELETE CASCADE,
                custom_name_en TEXT DEFAULT '',
                custom_name_ta TEXT DEFAULT '',
                unit TEXT NOT NULL DEFAULT '1 Pack',
                price NUMERIC(10, 2),
                in_stock BOOLEAN NOT NULL DEFAULT FALSE,
                is_approved BOOLEAN NOT NULL DEFAULT TRUE,
                is_hidden BOOLEAN NOT NULL DEFAULT FALSE,
                updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            );

            CREATE TABLE IF NOT EXISTS orders (
                id SERIAL PRIMARY KEY,
                user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
                store_id INTEGER REFERENCES stores(id) ON DELETE SET NULL,
                store_name_snapshot TEXT NOT NULL DEFAULT '',
                location_id INTEGER REFERENCES locations(id) ON DELETE SET NULL,
                location_name_snapshot TEXT NOT NULL DEFAULT '',
                customer_name TEXT NOT NULL,
                customer_mobile TEXT NOT NULL,
                customer_address TEXT NOT NULL,
                subtotal NUMERIC(10, 2) NOT NULL DEFAULT 0,
                delivery_fee NUMERIC(10, 2) NOT NULL DEFAULT 0,
                delivery_discount NUMERIC(10, 2) NOT NULL DEFAULT 0,
                total_amount NUMERIC(10, 2) NOT NULL DEFAULT 0,
                status TEXT NOT NULL DEFAULT 'placed',
                order_token_hash TEXT NOT NULL DEFAULT '',
                addon_count INTEGER NOT NULL DEFAULT 0,
                canceled_by TEXT DEFAULT '',
                canceled_at TIMESTAMPTZ,
                delivered_at TIMESTAMPTZ,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            );

            CREATE TABLE IF NOT EXISTS order_items (
                id SERIAL PRIMARY KEY,
                order_id INTEGER NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
                batch_no INTEGER NOT NULL DEFAULT 0,
                store_inventory_id INTEGER REFERENCES store_inventory(id) ON DELETE SET NULL,
                master_product_id INTEGER REFERENCES master_products(id) ON DELETE SET NULL,
                name_en TEXT NOT NULL,
                name_ta TEXT DEFAULT '',
                unit TEXT DEFAULT '',
                qty INTEGER NOT NULL DEFAULT 1,
                unit_price NUMERIC(10, 2) NOT NULL,
                line_total NUMERIC(10, 2) NOT NULL,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            );

            CREATE TABLE IF NOT EXISTS ads (
                id SERIAL PRIMARY KEY,
                title TEXT DEFAULT '',
                image_url TEXT DEFAULT '',
                image_data BYTEA,
                image_mime TEXT,
                image_version INTEGER NOT NULL DEFAULT 1,
                redirect_store_id INTEGER REFERENCES stores(id) ON DELETE SET NULL,
                promo_headline TEXT DEFAULT '',
                promo_subtext TEXT DEFAULT '',
                cta_label TEXT DEFAULT '',
                all_locations BOOLEAN NOT NULL DEFAULT FALSE,
                is_active BOOLEAN NOT NULL DEFAULT TRUE,
                display_order INTEGER NOT NULL DEFAULT 0,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            );

            CREATE TABLE IF NOT EXISTS ad_locations (
                ad_id INTEGER NOT NULL REFERENCES ads(id) ON DELETE CASCADE,
                location_id INTEGER NOT NULL REFERENCES locations(id) ON DELETE CASCADE,
                PRIMARY KEY (ad_id, location_id)
            );

            CREATE TABLE IF NOT EXISTS greeting_quotes (
                id SERIAL PRIMARY KEY,
                quote_text TEXT NOT NULL,
                text_style TEXT NOT NULL DEFAULT '#FDE68A',
                all_locations BOOLEAN NOT NULL DEFAULT TRUE,
                is_active BOOLEAN NOT NULL DEFAULT TRUE,
                display_order INTEGER NOT NULL DEFAULT 0,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            );

            CREATE TABLE IF NOT EXISTS greeting_quote_locations (
                quote_id INTEGER NOT NULL REFERENCES greeting_quotes(id) ON DELETE CASCADE,
                location_id INTEGER NOT NULL REFERENCES locations(id) ON DELETE CASCADE,
                PRIMARY KEY (quote_id, location_id)
            );

            CREATE TABLE IF NOT EXISTS notifications (
                id SERIAL PRIMARY KEY,
                title TEXT NOT NULL,
                message TEXT NOT NULL,
                location_id INTEGER REFERENCES locations(id) ON DELETE CASCADE,
                is_active BOOLEAN NOT NULL DEFAULT TRUE,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            );

            CREATE TABLE IF NOT EXISTS emergency_numbers (
                id SERIAL PRIMARY KEY,
                label_en TEXT NOT NULL,
                label_ta TEXT DEFAULT '',
                phone TEXT NOT NULL,
                icon TEXT DEFAULT '📞',
                all_locations BOOLEAN NOT NULL DEFAULT FALSE,
                location_id INTEGER REFERENCES locations(id) ON DELETE CASCADE,
                is_active BOOLEAN NOT NULL DEFAULT TRUE,
                display_order INTEGER NOT NULL DEFAULT 0,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            );

            CREATE TABLE IF NOT EXISTS blood_donors (
                id SERIAL PRIMARY KEY,
                name TEXT NOT NULL,
                mobile TEXT NOT NULL,
                blood_group TEXT NOT NULL,
                location_id INTEGER REFERENCES locations(id) ON DELETE SET NULL,
                area_note TEXT DEFAULT '',
                is_available BOOLEAN NOT NULL DEFAULT TRUE,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            );

            CREATE TABLE IF NOT EXISTS blood_requests (
                id SERIAL PRIMARY KEY,
                patient_name TEXT NOT NULL,
                blood_group TEXT NOT NULL,
                units TEXT DEFAULT '',
                location_id INTEGER REFERENCES locations(id) ON DELETE SET NULL,
                hospital_city_text TEXT DEFAULT '',
                hospital_address TEXT NOT NULL,
                mobile TEXT NOT NULL,
                notes TEXT DEFAULT '',
                is_active BOOLEAN NOT NULL DEFAULT TRUE,
                expires_at TIMESTAMPTZ NOT NULL,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            );
            """
        )

        # ------------------------------------------
        # 2. SAFE COLUMN MIGRATIONS (IF OLD V1 EXISTS)
        # ------------------------------------------
        migrations = [
            "ALTER TABLE locations ADD COLUMN IF NOT EXISTS free_delivery_above NUMERIC(10, 2) NOT NULL DEFAULT 0;",
            "ALTER TABLE categories ADD COLUMN IF NOT EXISTS image_data BYTEA;",
            "ALTER TABLE categories ADD COLUMN IF NOT EXISTS image_mime TEXT;",
            "ALTER TABLE categories ADD COLUMN IF NOT EXISTS image_version INTEGER NOT NULL DEFAULT 1;",
            "ALTER TABLE categories ADD COLUMN IF NOT EXISTS display_order INTEGER NOT NULL DEFAULT 0;",
            "ALTER TABLE stores ADD COLUMN IF NOT EXISTS location_id INTEGER REFERENCES locations(id) ON DELETE RESTRICT;",
            "ALTER TABLE stores ADD COLUMN IF NOT EXISTS image_data BYTEA;",
            "ALTER TABLE stores ADD COLUMN IF NOT EXISTS image_mime TEXT;",
            "ALTER TABLE stores ADD COLUMN IF NOT EXISTS image_version INTEGER NOT NULL DEFAULT 1;",
            "ALTER TABLE stores ADD COLUMN IF NOT EXISTS is_hidden BOOLEAN NOT NULL DEFAULT FALSE;",
            "ALTER TABLE stores ADD COLUMN IF NOT EXISTS fssai_number TEXT DEFAULT '';",
            "ALTER TABLE stores ADD COLUMN IF NOT EXISTS fssai_expiry_date DATE;",
            "ALTER TABLE stores ADD COLUMN IF NOT EXISTS fssai_expiry_warned_for DATE;",
            "ALTER TABLE otp_codes ADD COLUMN IF NOT EXISTS otp_hash TEXT DEFAULT '';",
            "ALTER TABLE otp_codes ADD COLUMN IF NOT EXISTS attempts INTEGER NOT NULL DEFAULT 0;",
            "ALTER TABLE otp_codes ADD COLUMN IF NOT EXISTS created_at TIMESTAMPTZ NOT NULL DEFAULT NOW();",
            "ALTER TABLE master_products ADD COLUMN IF NOT EXISTS image_data BYTEA;",
            "ALTER TABLE master_products ADD COLUMN IF NOT EXISTS image_mime TEXT;",
            "ALTER TABLE master_products ADD COLUMN IF NOT EXISTS image_version INTEGER NOT NULL DEFAULT 1;",
            "ALTER TABLE master_products ADD COLUMN IF NOT EXISTS is_hidden BOOLEAN NOT NULL DEFAULT FALSE;",
            "ALTER TABLE master_products ADD COLUMN IF NOT EXISTS created_at TIMESTAMPTZ NOT NULL DEFAULT NOW();",
            "ALTER TABLE store_inventory ADD COLUMN IF NOT EXISTS is_hidden BOOLEAN NOT NULL DEFAULT FALSE;",
            "ALTER TABLE store_inventory ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW();",
            "ALTER TABLE orders ADD COLUMN IF NOT EXISTS store_name_snapshot TEXT NOT NULL DEFAULT '';",
            "ALTER TABLE orders ADD COLUMN IF NOT EXISTS location_id INTEGER REFERENCES locations(id) ON DELETE SET NULL;",
            "ALTER TABLE orders ADD COLUMN IF NOT EXISTS location_name_snapshot TEXT NOT NULL DEFAULT '';",
            "ALTER TABLE orders ADD COLUMN IF NOT EXISTS delivery_discount NUMERIC(10, 2) NOT NULL DEFAULT 0;",
            "ALTER TABLE orders ADD COLUMN IF NOT EXISTS order_token_hash TEXT NOT NULL DEFAULT '';",
            "ALTER TABLE orders ADD COLUMN IF NOT EXISTS addon_count INTEGER NOT NULL DEFAULT 0;",
            "ALTER TABLE orders ADD COLUMN IF NOT EXISTS canceled_by TEXT DEFAULT '';",
            "ALTER TABLE orders ADD COLUMN IF NOT EXISTS canceled_at TIMESTAMPTZ;",
            "ALTER TABLE orders ADD COLUMN IF NOT EXISTS delivered_at TIMESTAMPTZ;",
            "ALTER TABLE ads ADD COLUMN IF NOT EXISTS image_data BYTEA;",
            "ALTER TABLE ads ADD COLUMN IF NOT EXISTS image_mime TEXT;",
            "ALTER TABLE ads ADD COLUMN IF NOT EXISTS image_version INTEGER NOT NULL DEFAULT 1;",
            "ALTER TABLE ads ADD COLUMN IF NOT EXISTS redirect_store_id INTEGER REFERENCES stores(id) ON DELETE SET NULL;",
            "ALTER TABLE ads ADD COLUMN IF NOT EXISTS promo_headline TEXT DEFAULT '';",
            "ALTER TABLE ads ADD COLUMN IF NOT EXISTS promo_subtext TEXT DEFAULT '';",
            "ALTER TABLE ads ADD COLUMN IF NOT EXISTS cta_label TEXT DEFAULT '';",
            "ALTER TABLE ads ADD COLUMN IF NOT EXISTS all_locations BOOLEAN NOT NULL DEFAULT FALSE;",
            "ALTER TABLE ads ADD COLUMN IF NOT EXISTS is_active BOOLEAN NOT NULL DEFAULT TRUE;",
            "ALTER TABLE ads ADD COLUMN IF NOT EXISTS created_at TIMESTAMPTZ NOT NULL DEFAULT NOW();",
            "ALTER TABLE blood_donors ADD COLUMN IF NOT EXISTS location_id INTEGER REFERENCES locations(id) ON DELETE SET NULL;",
            "ALTER TABLE blood_donors ADD COLUMN IF NOT EXISTS area_note TEXT DEFAULT '';",
            "ALTER TABLE blood_donors ADD COLUMN IF NOT EXISTS created_at TIMESTAMPTZ NOT NULL DEFAULT NOW();",
            "ALTER TABLE blood_requests ADD COLUMN IF NOT EXISTS location_id INTEGER REFERENCES locations(id) ON DELETE SET NULL;",
            "ALTER TABLE blood_requests ADD COLUMN IF NOT EXISTS hospital_city_text TEXT DEFAULT '';",
            "ALTER TABLE user_sessions ADD COLUMN IF NOT EXISTS user_id INTEGER REFERENCES users(id) ON DELETE CASCADE;",
            "ALTER TABLE orders ADD COLUMN IF NOT EXISTS user_id INTEGER REFERENCES users(id) ON DELETE SET NULL;",
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS saved_addresses JSONB NOT NULL DEFAULT '[]'::jsonb;",
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW();",
            "ALTER TABLE email_otps ADD COLUMN IF NOT EXISTS pending_order_id INTEGER;",
            "ALTER TABLE email_otps ADD COLUMN IF NOT EXISTS consumed_at TIMESTAMPTZ;",
        ]
        for stmt in migrations:
            cur.execute(stmt)

        # Drop obsolete secret-code & V1 legacy columns if present
        obsolete_columns = [
            "ALTER TABLE orders DROP COLUMN IF EXISTS cancel_code_hash;",
            "ALTER TABLE orders DROP COLUMN IF EXISTS lookup_attempts;",
            "ALTER TABLE orders DROP COLUMN IF EXISTS lookup_locked;",
            "ALTER TABLE orders DROP COLUMN IF EXISTS confirm_token;",
            "ALTER TABLE orders DROP COLUMN IF EXISTS items_json;",
            "ALTER TABLE otp_codes DROP COLUMN IF EXISTS otp;",
        ]
        for stmt in obsolete_columns:
            cur.execute(stmt)

        _drop_not_null_if_exists(cur, "orders", "store_id")
        _drop_not_null_if_exists(cur, "ads", "image_url")

        if had_ads_table and not had_ad_all_locations:
            cur.execute("UPDATE ads SET all_locations = TRUE;")

        # ------------------------------------------
        # 3. PERFORMANCE INDEXES
        # ------------------------------------------
        cur.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_stores_loc_cat ON stores (location_id, category_id, status, is_hidden);
            CREATE INDEX IF NOT EXISTS idx_orders_status_created ON orders (status, created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_orders_store ON orders (store_id);
            CREATE INDEX IF NOT EXISTS idx_order_items_order_batch ON order_items (order_id, batch_no);
            CREATE INDEX IF NOT EXISTS idx_sessions_expires ON user_sessions (expires_at);
            CREATE INDEX IF NOT EXISTS idx_otp_email_purpose ON otp_codes (email, purpose);
            CREATE INDEX IF NOT EXISTS idx_inv_store ON store_inventory (store_id);
            CREATE INDEX IF NOT EXISTS idx_blood_req_active ON blood_requests (is_active, expires_at);
            CREATE INDEX IF NOT EXISTS idx_notifications_active ON notifications (is_active, location_id, created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_greeting_quotes_active ON greeting_quotes (is_active, display_order ASC, id DESC);
            CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email_lower ON users (LOWER(TRIM(email)));
            CREATE UNIQUE INDEX IF NOT EXISTS idx_users_mobile_unique ON users (mobile);
            CREATE INDEX IF NOT EXISTS idx_email_otps_email_purpose_created ON email_otps (LOWER(email), purpose, created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_orders_user_created ON orders (user_id, created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON user_sessions (user_id);
            """
        )

        # ------------------------------------------
        # 4. SEED LOCATIONS (IF EMPTY)
        # ------------------------------------------
        cur.execute("SELECT COUNT(*) AS c FROM locations;")
        if cur.fetchone()["c"] == 0:
            locations_seed = [
                ("Parthibanur", "பார்த்திபனூர்", "nammapnr", 20, True, 1),
                ("Paramakudi", "பரமக்குடி", "nammapmk", 20, True, 2),
                ("Ramanathapuram", "இராமநாதபுரம்", "nammarmd", 25, False, 3),
            ]
            for name_en, name_ta, slug, fee, active, order in locations_seed:
                cur.execute(
                    """
                    INSERT INTO locations (name_en, name_ta, slug, delivery_fee, is_active, display_order)
                    VALUES (%s, %s, %s, %s, %s, %s)
                    ON CONFLICT (slug) DO NOTHING;
                    """,
                    (name_en, name_ta, slug, fee, active, order),
                )

        cur.execute("SELECT id FROM locations WHERE slug = 'nammapnr' LIMIT 1;")
        default_loc = cur.fetchone()
        if not default_loc:
            cur.execute("SELECT id FROM locations ORDER BY display_order ASC, id ASC LIMIT 1;")
            default_loc = cur.fetchone()
        if default_loc:
            cur.execute("UPDATE stores SET location_id = %s WHERE location_id IS NULL;", (default_loc["id"],))
            cur.execute("UPDATE orders SET location_id = %s WHERE location_id IS NULL;", (default_loc["id"],))

        # ------------------------------------------
        # 5. SEED DEFAULT SITE SETTINGS
        # ------------------------------------------
        default_settings = {
            "brand_name": BRAND_NAME,
            "brand_logo_url": "",
            "hero_bg_style": "linear-gradient(135deg, #4C0519 0%, #881337 45%, #B45309 100%)",
            "hero_bg_image_url": "",
            "support_email": "ullurmartrmd@gmail.com",
            "support_mobile": "9876543210",
            "show_support_mobile": "true",
            "admin_order_email": SENDER_EMAIL if SENDER_EMAIL else "",
            "admin_order_whatsapp": "9876543210",
            "blood_expiry_hours": "48",
            "ad_slider_interval_sec": "6",
            "cancel_window_minutes": str(CANCEL_WINDOW_MINUTES),
            "addon_window_minutes": str(ADDON_WINDOW_MINUTES),
            "customer_cart_caption": "Cash on Delivery available! Shop owner delivers directly to your doorstep.",
            "shopkeeper_caption": "Note: Self-delivery by shop owner. You keep 100% of the delivery fee!",
            "admin_support_text": "Your store is still pending Admin approval. Please contact Admin to activate your store.",
        }
        for k, v in default_settings.items():
            cur.execute(
                "INSERT INTO site_settings (key, value) VALUES (%s, %s) ON CONFLICT (key) DO NOTHING;",
                (k, v),
            )

        # ------------------------------------------
        # 6. SEED CATEGORIES (IF EMPTY)
        # ------------------------------------------
        cur.execute("SELECT COUNT(*) AS c FROM categories;")
        if cur.fetchone()["c"] == 0:
            categories_seed = [
                ("Hotels / Food", "உணவகங்கள் / உணவு", "https://images.unsplash.com/photo-1589302168068-964664d93dc0?w=500", 1, True),
                ("Grocery", "மளிகை பொருட்கள்", "https://images.unsplash.com/photo-1542838132-92c53300491e?w=500", 2, False),
                ("Medicals", "மருந்தகம்", "https://images.unsplash.com/photo-1584308666744-24d5c474f2ae?w=500", 3, False),
                ("Bakery & Snacks", "பேக்கரி & தின்பண்டங்கள்", "https://images.unsplash.com/photo-1509440159596-0249088772ff?w=500", 4, False),
            ]
            for name_en, name_ta, img, order, active in categories_seed:
                cur.execute(
                    """
                    INSERT INTO categories (name_en, name_ta, image_url, display_order, is_active)
                    VALUES (%s, %s, %s, %s, %s);
                    """,
                    (name_en, name_ta, img, order, active),
                )

        # ------------------------------------------
        # 7. SEED MASTER PRODUCTS (IF EMPTY)
        # ------------------------------------------
        cur.execute("SELECT COUNT(*) AS c FROM master_products;")
        if cur.fetchone()["c"] == 0:
            cur.execute("SELECT id, name_en FROM categories;")
            cat_map = {row["name_en"]: row["id"] for row in cur.fetchall()}

            food_id = cat_map.get("Hotels / Food")
            if food_id:
                food_items = [
                    ("Idli (2 Nos)", "இட்லி (2)", "1 Set"),
                    ("Plain Dosa", "சாதா தோசை", "1 No"),
                    ("Masala Dosa", "மசாலா தோசை", "1 No"),
                    ("Parotta (2 Nos)", "பரோட்டா (2)", "1 Set"),
                    ("Chicken Biryani", "சிக்கன் பிரியாணி", "1 Plate"),
                    ("Plain Biryani (Kuska)", "குஸ்கா", "1 Plate"),
                    ("Chicken Fried Rice", "சிக்கன் ஃப்ரைடு ரைஸ்", "1 Plate"),
                    ("Egg Fried Rice", "முட்டை ஃப்ரைடு ரைஸ்", "1 Plate"),
                    ("Veg Meals", "சைவ சாப்பாடு", "1 Full"),
                    ("Chappathi (2 Nos)", "சப்பாத்தி (2)", "1 Set"),
                    ("Pongal", "பொங்கல்", "1 Plate"),
                    ("Poori Masala", "பூரி மசாலா", "1 Set"),
                    ("Tea", "டீ", "1 Cup"),
                    ("Coffee", "காபி", "1 Cup"),
                ]
                for en, ta, unit in food_items:
                    cur.execute(
                        """
                        INSERT INTO master_products (category_id, name_en, name_ta, default_unit, is_approved)
                        VALUES (%s, %s, %s, %s, TRUE);
                        """,
                        (food_id, en, ta, unit),
                    )

            groc_id = cat_map.get("Grocery")
            if groc_id:
                groc_items = [
                    ("Ponni Rice", "பொன்னி அரிசி", "1 kg"),
                    ("Idli Rice", "இட்லி அரிசி", "1 kg"),
                    ("Toor Dal", "துவரம் பருப்பு", "1 kg"),
                    ("Mustard", "கடுகு", "100 g"),
                    ("Sunflower Oil", "சூரியகாந்தி எண்ணெய்", "1 Ltr"),
                    ("Sugar", "சர்க்கரை", "1 kg"),
                    ("Crystal Salt", "கல் உப்பு", "1 kg"),
                    ("Fresh Milk", "பால்", "500 ml"),
                    ("Curd", "தயிர்", "500 ml"),
                    ("Egg", "முட்டை", "1 No"),
                    ("Onion", "வெங்காயம்", "1 kg"),
                    ("Tomato", "தக்காளி", "1 kg"),
                    ("Potato", "உருளைக்கிழங்கு", "1 kg"),
                ]
                for en, ta, unit in groc_items:
                    cur.execute(
                        """
                        INSERT INTO master_products (category_id, name_en, name_ta, default_unit, is_approved)
                        VALUES (%s, %s, %s, %s, TRUE);
                        """,
                        (groc_id, en, ta, unit),
                    )

        # ------------------------------------------
        # 8. SEED COMMON EMERGENCY NUMBERS (IF EMPTY)
        # ------------------------------------------
        cur.execute("SELECT COUNT(*) AS c FROM emergency_numbers;")
        if cur.fetchone()["c"] == 0:
            emergency_seed = [
                ("Ambulance", "ஆம்புலன்ஸ்", "108", "🚑", True, 1),
                ("National Emergency", "தேசிய அவசர உதவி", "112", "🚨", True, 2),
                ("Police", "காவல் துறை", "100", "👮", True, 3),
                ("Fire & Rescue", "தீயணைப்பு & மீட்பு", "101", "🚒", True, 4),
            ]
            for en, ta, phone, icon, all_loc, order in emergency_seed:
                cur.execute(
                    """
                    INSERT INTO emergency_numbers
                        (label_en, label_ta, phone, icon, all_locations, location_id, is_active, display_order)
                    VALUES (%s, %s, %s, %s, %s, NULL, TRUE, %s);
                    """,
                    (en, ta, phone, icon, all_loc, order),
                )

        # ------------------------------------------
        # 9. SEED DEFAULT GREETING QUOTE (IF EMPTY)
        # ------------------------------------------
        cur.execute("SELECT COUNT(*) AS c FROM greeting_quotes;")
        if cur.fetchone()["c"] == 0:
            cur.execute(
                """
                INSERT INTO greeting_quotes (quote_text, text_style, all_locations, is_active, display_order)
                VALUES (%s, %s, TRUE, TRUE, 0);
                """,
                ("Don't Wait, Order Your Food! 🍔", "#FDE68A"),
            )

        conn.commit()
    finally:
        cur.close()
        conn.close()