"""Stripe Checkout over plain HTTPS. Card details never touch this server."""
import hashlib, hmac, time
import requests
from flask import current_app

API = "https://api.stripe.com/v1"

class PaymentError(Exception):
    pass

def _call(method, path, data=None):
    key = current_app.config["STRIPE_SECRET_KEY"]
    if not key:
        raise PaymentError("Online payment is not set up yet.")
    try:
        r = requests.request(method, API + path, data=data, auth=(key, ""), timeout=15)
    except requests.RequestException:
        raise PaymentError("Could not reach the payment provider. Try again.")
    if not r.ok:
        current_app.logger.error("Stripe %s: %s", r.status_code, r.text)
        raise PaymentError("The payment provider rejected the request.")
    return r.json()

def checkout_url(order):
    """Reuse an open session so one order can't be paid twice in two tabs."""
    if order["stripe_session"]:
        s = _call("GET", f"/checkout/sessions/{order['stripe_session']}")
        if s["status"] == "open":
            return s["id"], s["url"]
        if s["status"] == "complete":
            raise PaymentError("This payment is already being processed.")
    base = current_app.config["BASE_URL"]
    page = f"{base}/pay/{order['token']}"
    s = _call("POST", "/checkout/sessions", {
        "mode": "payment",
        "success_url": page,
        "cancel_url": page,
        "client_reference_id": order["token"],
        "line_items[0][quantity]": 1,
        "line_items[0][price_data][currency]": current_app.config["CURRENCY"],
        "line_items[0][price_data][unit_amount]": order["total"],
        "line_items[0][price_data][product_data][name]": f"Mitikuwa order #{order['id']}",
    })
    return s["id"], s["url"]

def expire(session_id):
    if session_id:
        try:
            _call("POST", f"/checkout/sessions/{session_id}/expire")
        except PaymentError:
            pass  # already expired or completed

def verify_webhook(payload: bytes, header: str, secret: str, tolerance=300):
    if not secret:
        return False
    pairs = [p.split("=", 1) for p in header.split(",") if "=" in p]
    stamp = next((v for k, v in pairs if k == "t"), "")
    if not stamp.isdigit() or abs(time.time() - int(stamp)) > tolerance:
        return False
    expected = hmac.new(secret.encode(), stamp.encode() + b"." + payload, hashlib.sha256).hexdigest()
    return any(k == "v1" and hmac.compare_digest(v.encode(), expected.encode()) for k, v in pairs)
