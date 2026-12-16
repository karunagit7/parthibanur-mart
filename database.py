import psycopg2
from psycopg2.extras import RealDictCursor
from config import DATABASE_URL


def get_db():
    if not DATABASE_URL:
        raise RuntimeError("DATABASE_URL environment variable is not set.")
    return psycopg2.connect(DATABASE_URL, cursor_factory=RealDictCursor)


def init_db():
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS site_settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS categories (
                id SERIAL PRIMARY KEY,
                name_en TEXT NOT NULL,
                name_ta TEXT DEFAULT '',
                image_url TEXT DEFAULT '',
                is_active BOOLEAN DEFAULT FALSE
            );

            CREATE TABLE IF NOT EXISTS stores (
                id SERIAL PRIMARY KEY,
                store_name TEXT NOT NULL,
                owner_name TEXT NOT NULL,
                address TEXT NOT NULL,
                mobile TEXT UNIQUE NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                category_id INTEGER REFERENCES categories(id) ON DELETE SET NULL,
                requested_category TEXT DEFAULT '',
                image_url TEXT DEFAULT '',
                status TEXT DEFAULT 'pending_otp',
                is_open BOOLEAN DEFAULT TRUE,
                created_at TIMESTAMP DEFAULT NOW()
            );

            CREATE TABLE IF NOT EXISTS otp_codes (
                id SERIAL PRIMARY KEY,
                email TEXT NOT NULL,
                otp TEXT NOT NULL,
                purpose TEXT NOT NULL,
                expires_at TIMESTAMP NOT NULL
            );

            CREATE TABLE IF NOT EXISTS master_products (
                id SERIAL PRIMARY KEY,
                category_id INTEGER REFERENCES categories(id) ON DELETE CASCADE,
                name_en TEXT NOT NULL,
                name_ta TEXT DEFAULT '',
                default_unit TEXT DEFAULT '1 Pack',
                is_approved BOOLEAN DEFAULT TRUE,
                submitted_by_store_id INTEGER REFERENCES stores(id) ON DELETE SET NULL
            );

            CREATE TABLE IF NOT EXISTS store_inventory (
                id SERIAL PRIMARY KEY,
                store_id INTEGER NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
                master_product_id INTEGER REFERENCES master_products(id) ON DELETE CASCADE,
                custom_name_en TEXT DEFAULT '',
                custom_name_ta TEXT DEFAULT '',
                unit TEXT DEFAULT '1 Pack',
                price NUMERIC(10, 2),
                in_stock BOOLEAN DEFAULT FALSE,
                is_approved BOOLEAN DEFAULT TRUE
            );

            CREATE TABLE IF NOT EXISTS orders (
                id SERIAL PRIMARY KEY,
                store_id INTEGER NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
                customer_name TEXT NOT NULL,
                customer_mobile TEXT NOT NULL,
                customer_address TEXT NOT NULL,
                customer_email TEXT DEFAULT '',
                items_json TEXT NOT NULL,
                subtotal NUMERIC(10, 2) NOT NULL,
                delivery_fee NUMERIC(10, 2) NOT NULL,
                total_amount NUMERIC(10, 2) NOT NULL,
                status TEXT DEFAULT 'placed',
                confirm_token TEXT UNIQUE NOT NULL,
                created_at TIMESTAMP DEFAULT NOW()
            );

            CREATE TABLE IF NOT EXISTS ads (
                id SERIAL PRIMARY KEY,
                title TEXT DEFAULT '',
                image_url TEXT NOT NULL,
                display_order INTEGER DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS blood_donors (
                id SERIAL PRIMARY KEY,
                name TEXT NOT NULL,
                mobile TEXT NOT NULL,
                blood_group TEXT NOT NULL,
                is_available BOOLEAN DEFAULT TRUE
            );

            CREATE TABLE IF NOT EXISTS blood_requests (
                id SERIAL PRIMARY KEY,
                patient_name TEXT NOT NULL,
                blood_group TEXT NOT NULL,
                units TEXT DEFAULT '',
                hospital_address TEXT NOT NULL,
                mobile TEXT NOT NULL,
                notes TEXT DEFAULT '',
                is_active BOOLEAN DEFAULT TRUE,
                expires_at TIMESTAMP NOT NULL,
                created_at TIMESTAMP DEFAULT NOW()
            );
            """
        )

        # Default Global Settings
        default_settings = {
            "delivery_fee": "20",
            "blood_expiry_hours": "48",
            "ad_contact_email": "parthibanurmart@gmail.com",
            "ad_contact_mobile": "9876543210",
            "customer_cart_caption": "Cash on Delivery available! Shop owner delivers directly to your doorstep in Parthibanur (623608).",
            "shopkeeper_caption": "Note: Self-delivery by shop owner within Parthibanur (623608). You keep 100% of the ₹20 delivery fee!",
            "admin_support_text": "Your store is still pending Admin approval. Please contact Admin to activate your store.",
        }
        for k, v in default_settings.items():
            cur.execute(
                "INSERT INTO site_settings (key, value) VALUES (%s, %s) ON CONFLICT (key) DO NOTHING;",
                (k, v),
            )

        # Seed Default Categories if empty
        cur.execute("SELECT COUNT(*) AS c FROM categories;")
        if cur.fetchone()["c"] == 0:
            categories_seed = [
                ("Hotels / Food", "உணவகங்கள் / உணவு", "https://images.unsplash.com/photo-1589302168068-964664d93dc0?w=500", True),
                ("Grocery", "மளிகை பொருட்கள்", "https://images.unsplash.com/photo-1542838132-92c53300491e?w=500", False),
                ("Medicals", "மருந்தகம்", "https://images.unsplash.com/photo-1584308666744-24d5c474f2ae?w=500", False),
                ("Bakery & Snacks", "பேக்கரி & தின்பண்டங்கள்", "https://images.unsplash.com/photo-1509440159596-0249088772ff?w=500", False),
            ]
            for name_en, name_ta, img, active in categories_seed:
                cur.execute(
                    "INSERT INTO categories (name_en, name_ta, image_url, is_active) VALUES (%s, %s, %s, %s);",
                    (name_en, name_ta, img, active),
                )

        # Seed Default Bilingual Products if empty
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
                        "INSERT INTO master_products (category_id, name_en, name_ta, default_unit, is_approved) VALUES (%s, %s, %s, %s, TRUE);",
                        (food_id, en, ta, unit),
                    )

            groc_id = cat_map.get("Grocery")
            if groc_id:
                groc_items = [
                    ("Ponni Rice", "பொன்னி அரிசி", "1 kg"),
                    ("Idli Rice", "இட்லி அரிசி", "1 kg"),
                    ("Toor Dal", "துவரம் பருப்பு", "1 kg"),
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
                        "INSERT INTO master_products (category_id, name_en, name_ta, default_unit, is_approved) VALUES (%s, %s, %s, %s, TRUE);",
                        (groc_id, en, ta, unit),
                    )

        conn.commit()
    finally:
        cur.close()
        conn.close()
