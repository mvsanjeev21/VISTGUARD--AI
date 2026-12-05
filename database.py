import sqlite3
import os

# ==========================================
# DATABASE CONFIGURATION
# ==========================================

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

DATABASE_PATH = os.path.join(
    BASE_DIR,
    "database",
    "visitguard.db"
)


# ==========================================
# DATABASE CONNECTION
# ==========================================

def get_connection():

    os.makedirs(
        os.path.dirname(DATABASE_PATH),
        exist_ok=True
    )

    connection = sqlite3.connect(DATABASE_PATH)

    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")

    return connection


# ==========================================
# INITIALIZE DATABASE
# ==========================================

def initialize_database():

    connection = get_connection()
    cursor = connection.cursor()

    try:

        # --------------------------------------
        # 1. VISITOR RECORDS
        # --------------------------------------

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS visitors (

                id INTEGER PRIMARY KEY AUTOINCREMENT,

                name TEXT NOT NULL,

                mobile TEXT NOT NULL,

                purpose TEXT NOT NULL,

                host TEXT NOT NULL,

                credential_type TEXT DEFAULT 'QR',

                credential_id TEXT UNIQUE NOT NULL,

                approval_status TEXT DEFAULT 'Approved',

                current_status TEXT DEFAULT 'OUTSIDE',

                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        # --------------------------------------
        # 2. ACCESS LOGS
        # --------------------------------------

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS access_logs (

                id INTEGER PRIMARY KEY AUTOINCREMENT,

                visitor_id INTEGER,

                action TEXT NOT NULL,

                identification_method TEXT,

                timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,

                FOREIGN KEY(visitor_id)
                REFERENCES visitors(id)
            )
        """)

        # --------------------------------------
        # 3. HARDWARE DEVICE STATUS
        # --------------------------------------

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS device_status (

                id INTEGER PRIMARY KEY AUTOINCREMENT,

                device_name TEXT UNIQUE NOT NULL,

                status TEXT DEFAULT 'NOT CONNECTED',

                last_updated TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        # --------------------------------------
        # 4. SECURITY ALERTS
        # --------------------------------------

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS alerts (

                id INTEGER PRIMARY KEY AUTOINCREMENT,

                message TEXT NOT NULL,

                severity TEXT DEFAULT 'INFO',

                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        # --------------------------------------
        # 5. AUTHORIZED ID RECORDS
        # --------------------------------------

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS authorized_persons (

                id INTEGER PRIMARY KEY AUTOINCREMENT,

                name TEXT NOT NULL,

                credential_id TEXT UNIQUE NOT NULL,

                internal_group TEXT DEFAULT '',

                current_status TEXT DEFAULT 'OUTSIDE',

                is_active INTEGER DEFAULT 1,

                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        # --------------------------------------
        # 6. SCANNING HISTORY
        # --------------------------------------

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS scan_events (

                id INTEGER PRIMARY KEY AUTOINCREMENT,

                source_type TEXT NOT NULL,

                source_id INTEGER,

                person_name TEXT,

                credential_value TEXT,

                internal_group TEXT,

                action TEXT NOT NULL,

                result TEXT NOT NULL,

                scanned_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        # --------------------------------------
        # 7. ESP32 HARDWARE EVENTS
        # --------------------------------------

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS hardware_events (

                id INTEGER PRIMARY KEY AUTOINCREMENT,

                device_id TEXT NOT NULL,

                payload TEXT NOT NULL,

                received_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        # --------------------------------------
        # 8. INITIAL DEVICE RECORDS
        # --------------------------------------

        devices = [
            "ESP32",
            "RC522 RFID Reader",
            "Servo Motor",
            "LCD Display",
            "Green LED",
            "Red LED",
            "Buzzer",
            "Laptop Camera"
        ]

        for device in devices:

            cursor.execute("""
                INSERT OR IGNORE INTO device_status
                (device_name, status)
                VALUES (?, 'NOT CONNECTED')
            """, (device,))

        connection.commit()

        print("VISITGUARD AI database initialized successfully.")

        print("All required database tables are ready.")

    except Exception:

        connection.rollback()

        raise

    finally:

        connection.close()


# ==========================================
# RUN DATABASE INITIALIZATION
# ==========================================

if __name__ == "__main__":

    initialize_database()