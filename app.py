import os, secrets, time
from datetime import timedelta
from decimal import Decimal, InvalidOperation
from functools import wraps
from flask import (Flask, abort, flash, jsonify, redirect, render_template,
                   request, session, url_for)
from werkzeug.security import check_password_hash
import db as database
import payments
from db import db

STATUSES = ["new", "accepted", "preparing", "ready", "completed", "cancelled"]
ZERO_DECIMAL = {"jpy", "krw", "vnd"}

def create_app(overrides=None):
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=os.environ.get("SECRET_KEY"),
        DATABASE=os.environ.get("DATABASE", "mitikuwa.db"),
        OWNER_PASSWORD_HASH=os.environ.get("OWNER_PASSWORD_HASH", ""),
        STRIPE_SECRET_KEY=os.environ.get("STRIPE_SECRET_KEY", ""),
        STRIPE_WEBHOOK_SECRET=os.environ.get("STRIPE_WEBHOOK_SECRET", ""),
        BASE_URL=os.environ.get("BASE_URL", "http://localhost:5000").rstrip("/"),
        CURRENCY=os.environ.get("CURRENCY", "usd").lower(),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("BASE_URL", "").startswith("https"),
        PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
        MAX_CONTENT_LENGTH=256 * 1024,
    )
    app.config.update(overrides or {})
    if not app.config["SECRET_KEY"]:
        raise RuntimeError("Set SECRET_KEY before starting.")
    database.init(app)
    failures = {}

    def factor():
        return 1 if app.config["CURRENCY"] in ZERO_DECIMAL else 100

    def to_minor(text):
        try:
            value = Decimal(text) * factor()
            if value != value.to_integral_value() or not 0 < value <= 99_999_999:
                return None
            return int(value)
        except (InvalidOperation, ValueError, TypeError):
            return None

    @app.template_filter("money")
    def money(v):
        if v is None:
            return "Not quoted"
        places = 0 if factor() == 1 else 2
        return f"{app.config['CURRENCY'].upper()} {v / factor():,.{places}f}"

    def csrf_token():
        return session.setdefault("csrf", secrets.token_urlsafe(24))
    app.jinja_env.globals["csrf_token"] = csrf_token

    @app.before_request
    def csrf():
        if request.method == "POST" and request.path.startswith("/admin"):
            sent = request.form.get("csrf", "")
            if not sent or not secrets.compare_digest(sent.encode(), session.get("csrf", "").encode()):
                abort(400)

    def owner_only(view):
        @wraps(view)
        def wrapped(*a, **kw):
            if not session.get("owner"):
                return redirect(url_for("login"))
            return view(*a, **kw)
        return wrapped

    def clean(data, key, limit):
        v = data.get(key, "")
        return v.strip()[:limit] if isinstance(v, str) else ""

    def add_order(kind, name, phone, details, total):
        token = secrets.token_urlsafe(24)
        cur = db().execute(
            "INSERT INTO orders(token,kind,name,phone,details,total) VALUES(?,?,?,?,?,?)",
            (token, kind, name, phone, details, total))
        return cur.lastrowid, token

    def pay_link(token):
        return f"{app.config['BASE_URL']}/pay/{token}"

    # ---------- public API ----------
    @app.get("/api/menu")
    def menu():
        rows = db().execute("SELECT id,name,price FROM menu WHERE available=1 ORDER BY name")
        return jsonify(currency=app.config["CURRENCY"], items=[dict(r) for r in rows])

    @app.post("/api/orders")
    def create_order():
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify(error="Send JSON."), 400
        name, phone = clean(data, "name", 80), clean(data, "phone", 30)
        items = data.get("items")
        if not name or not phone or not isinstance(items, list) or not 0 < len(items) <= 50:
            return jsonify(error="name, phone and items are required."), 400
        lines = []
        for it in items:
            if not isinstance(it, dict):
                return jsonify(error="Invalid item."), 400
            qty, item_id = it.get("qty"), it.get("id")
            if type(qty) is not int or type(item_id) is not int or not 0 < qty <= 50 or not 0 < item_id < 2**31:
                return jsonify(error="Invalid item."), 400
            # price always comes from the database, never from the customer
            row = db().execute("SELECT name,price FROM menu WHERE id=? AND available=1", (item_id,)).fetchone()
            if not row:
                return jsonify(error="An item is unavailable."), 400
            lines.append((row["name"], row["price"], qty))
        total = sum(p * q for _, p, q in lines)
        if total > 99_999_999:
            return jsonify(error="Order is too large. Send a private order request."), 400
        oid, token = add_order("regular", name, phone, clean(data, "note", 500), total)
        db().executemany("INSERT INTO order_items VALUES(?,?,?,?)", [(oid, *l) for l in lines])
        db().commit()
        return jsonify(order_id=oid, total=total, pay_url=pay_link(token)), 201

    @app.post("/api/private-orders")
    def create_private():
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify(error="Send JSON."), 400
        name, phone, details = clean(data, "name", 80), clean(data, "phone", 30), clean(data, "details", 2000)
        if not (name and phone and details):
            return jsonify(error="name, phone and details are required."), 400
        oid, token = add_order("private", name, phone, details, None)
        db().commit()
        return jsonify(order_id=oid, status_url=pay_link(token)), 201

    # ---------- customer payment ----------
    def by_token(token):
        return db().execute("SELECT * FROM orders WHERE token=?", (token,)).fetchone() or abort(404)

    @app.get("/pay/<token>")
    def pay_page(token):
        return render_template("pay.html", o=by_token(token))

    @app.post("/pay/<token>")
    def pay_start(token):
        o = by_token(token)
        if o["paid"] or o["total"] is None or o["status"] == "cancelled":
            return redirect(url_for("pay_page", token=token))
        try:
            sid, url = payments.checkout_url(o)
        except payments.PaymentError as e:
            flash(str(e))
            return redirect(url_for("pay_page", token=token))
        db().execute("UPDATE orders SET stripe_session=? WHERE id=?", (sid, o["id"]))
        db().commit()
        return redirect(url, code=303)

    @app.post("/webhooks/stripe")
    def webhook():
        if not payments.verify_webhook(request.get_data(), request.headers.get("Stripe-Signature", ""),
                                       app.config["STRIPE_WEBHOOK_SECRET"]):
            return "bad signature", 400
        event = request.get_json()
        if event["type"] in ("checkout.session.completed", "checkout.session.async_payment_succeeded"):
            s = event["data"]["object"]
            if s.get("payment_status") == "paid":
                o = db().execute("SELECT * FROM orders WHERE token=?", (s.get("client_reference_id"),)).fetchone()
                if o and s.get("amount_total") == o["total"] and s.get("currency") == app.config["CURRENCY"]:
                    db().execute("UPDATE orders SET paid=1, payment_ref=? WHERE id=? AND paid=0",
                                 (s.get("payment_intent"), o["id"]))
                    db().commit()
                else:
                    app.logger.error("Payment does not match any order, check Stripe: %s", s.get("id"))
        return "ok"

    # ---------- owner admin ----------
    @app.route("/admin/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            ip, now = request.remote_addr, time.time()
            recent = [t for t in failures.get(ip, []) if now - t < 900]
            if len(recent) >= 5:
                flash("Too many attempts. Wait 15 minutes.")
                return render_template("login.html"), 429
            stored = app.config["OWNER_PASSWORD_HASH"]
            if stored and check_password_hash(stored, request.form.get("password", "")):
                session.clear()
                session["owner"] = True
                session.permanent = True
                failures.pop(ip, None)
                return redirect(url_for("orders"))
            failures[ip] = recent + [now]
            flash("Wrong password.")
        return render_template("login.html")

    @app.post("/admin/logout")
    @owner_only
    def logout():
        session.clear()
        return redirect(url_for("login"))

    @app.get("/admin")
    @owner_only
    def orders():
        kind = "private" if request.args.get("kind") == "private" else "regular"
        rows = db().execute("SELECT * FROM orders WHERE kind=? ORDER BY id DESC LIMIT 200", (kind,)).fetchall()
        items = {r["id"]: db().execute("SELECT * FROM order_items WHERE order_id=?", (r["id"],)).fetchall()
                 for r in rows}
        return render_template("orders.html", orders=rows, items=items, kind=kind,
                               statuses=STATUSES, pay_link=pay_link)

    def back(o):
        return redirect(url_for("orders", kind=o["kind"]))

    def by_id(oid):
        return db().execute("SELECT * FROM orders WHERE id=?", (oid,)).fetchone() or abort(404)

    @app.post("/admin/orders/<int:oid>/status")
    @owner_only
    def set_status(oid):
        o, status = by_id(oid), request.form.get("status")
        if status not in STATUSES:
            abort(400)
        if status == "cancelled" and not o["paid"]:
            payments.expire(o["stripe_session"])
        db().execute("UPDATE orders SET status=? WHERE id=?", (status, oid))
        db().commit()
        return back(o)

    @app.post("/admin/orders/<int:oid>/quote")
    @owner_only
    def quote(oid):
        o, total = by_id(oid), to_minor(request.form.get("total"))
        if o["kind"] != "private" or o["paid"] or total is None:
            flash("Enter a valid price for an unpaid private order.")
            return back(o)
        payments.expire(o["stripe_session"])  # old price must no longer be payable
        db().execute("UPDATE orders SET total=?, stripe_session=NULL WHERE id=?", (total, oid))
        db().commit()
        return back(o)

    @app.route("/admin/menu", methods=["GET", "POST"])
    @owner_only
    def admin_menu():
        if request.method == "POST":
            name, price = clean(request.form, "name", 80), to_minor(request.form.get("price"))
            if name and price:
                db().execute("INSERT INTO menu(name,price) VALUES(?,?)", (name, price))
                db().commit()
            else:
                flash("Enter a dish name and a price above zero.")
            return redirect(url_for("admin_menu"))
        return render_template("menu.html", items=db().execute("SELECT * FROM menu ORDER BY name").fetchall())

    @app.post("/admin/menu/<int:item_id>/toggle")
    @owner_only
    def toggle(item_id):
        db().execute("UPDATE menu SET available=1-available WHERE id=?", (item_id,))
        db().commit()
        return redirect(url_for("admin_menu"))

    return app
