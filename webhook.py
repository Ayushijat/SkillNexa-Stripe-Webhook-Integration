"""Secure local Stripe-compatible Checkout webhook receiver.

Uses only the Python standard library. The signature is verified against the
exact raw request bytes before the body is decoded or parsed as JSON.
"""
import hashlib
import hmac
import json
import os
import re
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MAX_BODY_BYTES = 65_536
SIGNATURE_TOLERANCE_SECONDS = 300
FORWARD_TIMEOUT_SECONDS = 5
CURRENCY_RE = re.compile(r"^[a-z]{3}$")


class InvalidRequest(Exception):
    """The incoming webhook is invalid and should receive HTTP 400."""


class ForwardingError(Exception):
    """The internal logging service could not accept the event."""


def verify_signature(raw_body, signature_header, secret):
    """Verify Stripe-style t=...,v1=... HMAC-SHA256 signatures.

    Returns True only when at least one v1 signature matches and the timestamp
    is within the allowed tolerance. Malformed headers fail closed.
    """
    if not isinstance(raw_body, bytes) or not isinstance(secret, str) or not secret:
        return False
    if not isinstance(signature_header, str) or not signature_header:
        return False

    timestamp = None
    signatures = []

    try:
        parts = signature_header.split(",")
        for part in parts:
            if "=" not in part:
                return False
            key, value = part.strip().split("=", 1)
            if not key or not value:
                return False
            if key == "t":
                if timestamp is not None or not value.isdigit():
                    return False
                timestamp = int(value)
            elif key == "v1":
                # A SHA-256 hex digest is exactly 64 hexadecimal characters.
                if not re.fullmatch(r"[0-9a-fA-F]{64}", value):
                    return False
                signatures.append(value.lower())

        if timestamp is None or not signatures:
            return False
        if abs(time.time() - timestamp) > SIGNATURE_TOLERANCE_SECONDS:
            return False

        signed_payload = str(timestamp).encode("ascii") + b"." + raw_body
        expected = hmac.new(
            secret.encode("utf-8"), signed_payload, hashlib.sha256
        ).hexdigest()

        # Evaluate all v1 values; any valid matching signature is accepted.
        matched = False
        for supplied in signatures:
            matched = hmac.compare_digest(expected, supplied) or matched
        return matched
    except (ValueError, TypeError, UnicodeError, OverflowError):
        return False


def _required_string(value, field_name):
    if not isinstance(value, str) or not value.strip():
        raise InvalidRequest(f"missing or invalid {field_name}")
    return value


def map_payment(event):
    """Return the seven-field contract payload, or None for ignored events.

    Raises InvalidRequest when a paid checkout completion lacks required data.
    """
    if not isinstance(event, dict):
        raise InvalidRequest("event must be a JSON object")

    if event.get("type") != "checkout.session.completed":
        return None

    data = event.get("data")
    session = data.get("object") if isinstance(data, dict) else None
    if not isinstance(session, dict):
        raise InvalidRequest("missing checkout session")

    # Unpaid sessions are intentionally acknowledged without forwarding.
    if session.get("payment_status") != "paid":
        return None

    event_id = _required_string(event.get("id"), "event id")
    session_id = _required_string(session.get("id"), "session id")

    amount_total = session.get("amount_total")
    # bool is a subclass of int in Python, so reject it explicitly.
    if type(amount_total) is not int or amount_total < 0:
        raise InvalidRequest("missing or invalid amount_total")

    currency = _required_string(session.get("currency"), "currency")
    if not CURRENCY_RE.fullmatch(currency):
        raise InvalidRequest("currency must be a lowercase three-letter code")

    customer_details = session.get("customer_details")
    customer_details = customer_details if isinstance(customer_details, dict) else {}
    customer_email = _required_string(
        customer_details.get("email"), "customer email"
    )

    metadata = session.get("metadata")
    metadata = metadata if isinstance(metadata, dict) else {}
    plan = _required_string(metadata.get("plan"), "plan")

    return {
        "event_id": event_id,
        "session_id": session_id,
        "amount_total": amount_total,
        "currency": currency,
        "payment_status": "paid",
        "customer_email": customer_email,
        "plan": plan,
    }


def forward_payment(payload, url):
    """POST the mapped JSON to the internal logger with a bounded timeout."""
    if not isinstance(url, str) or not url.startswith(("http://", "https://")):
        raise ForwardingError("logging endpoint is not configured correctly")

    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    request = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    try:
        with urllib.request.urlopen(request, timeout=FORWARD_TIMEOUT_SECONDS) as response:
            if not 200 <= response.status < 300:
                raise ForwardingError("logging service returned an unsuccessful status")
            return response.status
    except urllib.error.HTTPError as exc:
        # Do not include response bodies or credentials in logs/responses.
        raise ForwardingError("logging service rejected the request") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise ForwardingError("logging service is unavailable") from exc


class Handler(BaseHTTPRequestHandler):
    def reply(self, status, data):
        body = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        # Keep request bodies, signatures, emails and secrets out of console logs.
        # Log only the standard server message without request headers/body.
        super().log_message(format, *args)

    def do_GET(self):
        if self.path == "/health":
            self.reply(200, {"status": "ok"})
        else:
            self.reply(404, {"error": "not found"})

    def do_POST(self):
        if self.path != "/webhook":
            self.reply(404, {"error": "not found"})
            return

        # Validate Content-Length before reading to keep request size bounded.
        content_length = self.headers.get("Content-Length")
        if (content_length is None or len(content_length) > 10
                or not content_length.isascii() or not content_length.isdigit()):
            self.reply(400, {"error": "invalid content length"})
            return
        body_size = int(content_length)
        if not 0 < body_size <= MAX_BODY_BYTES:
            self.reply(400, {"error": "invalid request size"})
            return

        raw_body = self.rfile.read(body_size)
        if len(raw_body) != body_size:
            self.reply(400, {"error": "incomplete request body"})
            return

        secret = os.environ.get("STRIPE_WEBHOOK_SECRET", "")
        signature = self.headers.get("Stripe-Signature")
        if not verify_signature(raw_body, signature, secret):
            self.reply(400, {"error": "invalid webhook signature"})
            return

        # Parse JSON only after authenticating the exact raw bytes.
        try:
            event = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self.reply(400, {"error": "malformed JSON"})
            return

        try:
            payload = map_payment(event)
        except InvalidRequest:
            self.reply(400, {"error": "invalid paid checkout event"})
            return

        if payload is None:
            self.reply(200, {"received": True, "forwarded": False})
            return

        try:
            forward_payment(payload, os.environ.get("LOG_ENDPOINT", ""))
        except ForwardingError:
            self.reply(502, {"error": "payment logging service unavailable"})
            return

        self.reply(200, {"received": True, "forwarded": True})


if __name__ == "__main__":
    if not os.environ.get("STRIPE_WEBHOOK_SECRET") or not os.environ.get("LOG_ENDPOINT"):
        raise SystemExit("Set STRIPE_WEBHOOK_SECRET and LOG_ENDPOINT before startup")
    port = int(os.getenv("WEBHOOK_PORT", "8000"))
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
