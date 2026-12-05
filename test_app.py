import os
import tempfile
import unittest
from unittest.mock import patch

os.environ["VISITGUARD_ADMIN_USERNAME"] = "admin"
os.environ["VISITGUARD_ADMIN_PASSWORD"] = "test-password"
os.environ["VISITGUARD_SECRET_KEY"] = "test-secret-key"

import database
from app import app


class VisitGuardSmokeTests(unittest.TestCase):
    def setUp(self):
        app.config.update(TESTING=True)
        self.client = app.test_client()

    def test_home_redirects_to_login(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.headers["Location"].endswith("/login"))

    def test_protected_page_requires_login(self):
        response = self.client.get("/dashboard")
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.headers["Location"].endswith("/login"))

    def test_mutating_request_requires_csrf_token(self):
        response = self.client.post(
            "/toggle_status/1",
            follow_redirects=False,
        )
        self.assertEqual(response.status_code, 403)

    def test_login_and_logout(self):
        login_page = self.client.get("/login")
        self.assertEqual(login_page.status_code, 200)

        with self.client.session_transaction() as session:
            csrf_token = session["csrf_token"]

        response = self.client.post(
            "/login",
            data={
                "username": "admin",
                "password": "test-password",
                "_csrf_token": csrf_token,
            },
        )
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.headers["Location"].endswith("/dashboard"))

        with self.client.session_transaction() as session:
            csrf_token = session["csrf_token"]

        response = self.client.post(
            "/logout",
            data={"_csrf_token": csrf_token},
        )
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.headers["Location"].endswith("/login"))


class ESP32ApiTests(unittest.TestCase):
    def setUp(self):
        app.config.update(TESTING=True, ESP32_API_TOKEN="test-device-token")
        self.client = app.test_client()
        self.temp_dir = tempfile.TemporaryDirectory()
        self.database_path_patch = patch.object(
            database,
            "DATABASE_PATH",
            os.path.join(self.temp_dir.name, "test.db"),
        )
        self.database_path_patch.start()
        database.initialize_database()
        self.connection_patch = patch("app.get_connection", database.get_connection)
        self.connection_patch.start()

    def tearDown(self):
        self.connection_patch.stop()
        self.database_path_patch.stop()
        self.temp_dir.cleanup()

    def test_device_token_is_required(self):
        response = self.client.post(
            "/api/hardware/esp32",
            json={"heartbeat": True},
        )
        self.assertEqual(response.status_code, 401)

    def test_esp32_payload_is_saved_without_browser_csrf(self):
        response = self.client.post(
            "/api/hardware/esp32",
            headers={"X-Device-Token": "test-device-token"},
            json={
                "device_id": "esp32-entry",
                "heartbeat": True,
                "rfid_uid": "A1B2C3D4",
                "access_event": "ENTRY",
                "servo_status": "OPEN",
                "system_active": True,
                "sensors": {"temperature_c": 24.5},
            },
        )
        self.assertEqual(response.status_code, 200)

        connection = database.get_connection()
        try:
            event = connection.execute(
                "SELECT device_id, payload FROM hardware_events"
            ).fetchone()
            esp32 = connection.execute(
                "SELECT status FROM device_status WHERE device_name = 'ESP32'"
            ).fetchone()
            rfid = connection.execute(
                "SELECT status FROM device_status WHERE device_name = 'RC522 RFID Reader'"
            ).fetchone()
            servo = connection.execute(
                "SELECT status FROM device_status WHERE device_name = 'Servo Motor'"
            ).fetchone()
        finally:
            connection.close()

        self.assertEqual(event["device_id"], "esp32-entry")
        self.assertIn('"rfid_uid": "A1B2C3D4"', event["payload"])
        self.assertEqual(esp32["status"], "CONNECTED")
        self.assertEqual(rfid["status"], "CONNECTED")
        self.assertEqual(servo["status"], "CONNECTED")

    def test_invalid_sensor_value_is_rejected(self):
        response = self.client.post(
            "/api/hardware/esp32",
            headers={"X-Device-Token": "test-device-token"},
            json={"sensors": {"temperature": {"value": 24}}},
        )
        self.assertEqual(response.status_code, 400)


if __name__ == "__main__":
    unittest.main()
