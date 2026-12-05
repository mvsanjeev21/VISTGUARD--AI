# VISITGUARD AI

Flask-based campus visitor and access monitoring application.

## Run locally

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
$env:VISITGUARD_ADMIN_USERNAME = "admin"
$env:VISITGUARD_ADMIN_PASSWORD = "choose-a-strong-password"
$env:VISITGUARD_SECRET_KEY = "replace-with-a-long-random-secret"
$env:VISITGUARD_ESP32_TOKEN = "use-a-separate-long-random-device-token"
$env:VISITGUARD_HOST = "0.0.0.0"
python app.py
```

Open <http://127.0.0.1:5000>.

For production-style HTTPS deployment, set `VISITGUARD_COOKIE_SECURE=true`.
Set `VISITGUARD_HOST` to `0.0.0.0` only when the ESP32 needs to reach this
computer over the local network, and allow the server port through the local
firewall only for that network. Keep the device token private and use HTTPS
when sending data over an untrusted network.

## ESP32 input endpoint

The ESP32 sends authenticated JSON `POST` requests to
`http://<server-ip>:5000/api/hardware/esp32` with the token in the
`X-Device-Token` header. The API records each payload and updates device
statuses; it does not itself authorize RFID access or actuate the servo.

Example request body:

```json
{
  "device_id": "esp32-entry",
  "heartbeat": true,
  "rfid_uid": "A1B2C3D4",
  "access_event": "ENTRY",
  "servo_status": "OPEN",
  "system_active": true,
  "sensors": {
    "temperature_c": 24.5,
    "custom_sensor": 1
  }
}
```

`rfid_uid`, `access_event` (`ENTRY` or `EXIT`), `servo_status`,
`system_active`, and `sensors` are optional. Sensor values must be scalar JSON
values under names containing letters, numbers, `.`, `_`, or `-`. Authenticated
requests are saved and displayed in Hardware Monitoring. The ESP32 and RFID
reader/servo are marked connected when they report data; a connection is
marked stale after 60 seconds without a heartbeat.

The application generates a temporary admin password and prints it at startup if
`VISITGUARD_ADMIN_PASSWORD` is not configured.