import base64
import hashlib
import hmac
import os

# For local development, uses an environment variable if set, or falls back to a local dev secret.
# In production, always set EVENT_CHECKIN_SECRET in your environment variables.
SECRET_KEY = os.getenv("EVENT_CHECKIN_SECRET", "dev-secret-change-me-in-prod").encode("utf-8")


def generate_ticket_token(event_id: int, reg_no: str) -> str:
    """
    Create a deterministic, HMAC-signed ticket token in the format:
    <base64_payload>.<hmac_hex_signature>
    """
    normalized_reg = reg_no.strip().upper()
    raw_payload = f"{event_id}:{normalized_reg}".encode("utf-8")
    payload_b64 = base64.urlsafe_b64encode(raw_payload).decode("utf-8").rstrip("=")

    signature = hmac.new(SECRET_KEY, payload_b64.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{payload_b64}.{signature}"


def verify_ticket_token(token: str) -> dict | None:
    """
    Verify the HMAC signature and extract event_id and reg_no.
    Returns a dictionary if valid, or None if forged/corrupted.
    """
    if not token or "." not in token:
        return None

    payload_b64, provided_sig = token.rsplit(".", 1)
    expected_sig = hmac.new(SECRET_KEY, payload_b64.encode("utf-8"), hashlib.sha256).hexdigest()

    if not hmac.compare_digest(provided_sig, expected_sig):
        return None

    try:
        padded = payload_b64 + "=" * (-len(payload_b64) % 4)
        decoded = base64.urlsafe_b64decode(padded.encode("utf-8")).decode("utf-8")
        event_id_str, reg_no = decoded.split(":", 1)
        return {
            "event_id": int(event_id_str),
            "reg_no": reg_no.strip().upper(),
        }
    except Exception:
        return None