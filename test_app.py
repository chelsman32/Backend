import hashlib, hmac, json, re, time
from werkzeug.security import generate_password_hash
import payments
from app import create_app

def test_flow(tmp_path, monkeypatch):
    app = create_app(dict(SECRET_KEY="t", DATABASE=str(tmp_path / "t.db"), TESTING=True,
        OWNER_PASSWORD_HASH=generate_password_hash("correct-horse-battery"),
        STRIPE_WEBHOOK_SECRET="whsec_t", CURRENCY="usd"))
    monkeypatch.setattr(payments, "checkout_url", lambda o: ("cs_1", "https://pay.example"))
    monkeypatch.setattr(payments, "expire", lambda s: None)
    c = app.test_client()
    csrf = lambda: re.search(r'name="csrf" value="([^"]+)"', c.get("/admin/login").text).group(1)

    assert c.get("/admin").status_code == 302
    assert c.get("/admin/menu").status_code == 302
    assert c.post("/admin/login", data={"password": "x"}).status_code == 400  # no CSRF
    t = csrf()
    assert c.post("/admin/login", data={"password": "correct-horse-battery", "csrf": t}).status_code == 302
    t = re.search(r'name="csrf" value="([^"]+)"', c.get("/admin").text).group(1)
    c.post("/admin/menu", data={"name": "Ramen", "price": "12.50", "csrf": t})

    r = c.post("/api/orders", json={"name": "A", "phone": "1", "items": [{"id": 1, "qty": 2, "price": 1}]})
    assert r.status_code == 201 and r.json["total"] == 2500
    token = r.json["pay_url"].rsplit("/", 1)[1]
    assert c.post(f"/pay/{token}").status_code == 303
    assert "Ramen" in c.get("/admin").text

    def hook(amount, secret="whsec_t"):
        body = json.dumps({"type": "checkout.session.completed", "data": {"object": {
            "id": "cs_1", "payment_status": "paid", "client_reference_id": token,
            "amount_total": amount, "currency": "usd", "payment_intent": "pi_1"}}}).encode()
        ts = str(int(time.time()))
        sig = hmac.new(secret.encode(), ts.encode() + b"." + body, hashlib.sha256).hexdigest()
        return c.post("/webhooks/stripe", data=body, content_type="application/json",
                      headers={"Stripe-Signature": f"t={ts},v1={sig}"})

    assert hook(2500, "wrong").status_code == 400
    hook(1)
    assert "Payment received" not in c.get(f"/pay/{token}").text
    assert hook(2500).status_code == 200
    assert "Payment received" in c.get(f"/pay/{token}").text

    r = c.post("/api/private-orders", json={"name": "B", "phone": "2", "details": "Party of 20"})
    assert r.status_code == 201
    c.post(f"/admin/orders/{r.json['order_id']}/quote", data={"total": "300", "csrf": t})
    assert "USD 300.00" in c.get("/admin?kind=private").text
    assert c.post("/api/orders", json=[1]).status_code == 400
