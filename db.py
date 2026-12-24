import sqlite3
from flask import g, current_app

SCHEMA = """
CREATE TABLE IF NOT EXISTS menu(
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, price INTEGER NOT NULL CHECK(price>0),
  available INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS orders(
  id INTEGER PRIMARY KEY, token TEXT UNIQUE NOT NULL,
  kind TEXT NOT NULL CHECK(kind IN ('regular','private')),
  name TEXT NOT NULL, phone TEXT NOT NULL, details TEXT NOT NULL DEFAULT '',
  total INTEGER, status TEXT NOT NULL DEFAULT 'new',
  paid INTEGER NOT NULL DEFAULT 0, stripe_session TEXT, payment_ref TEXT,
  created TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS order_items(
  order_id INTEGER NOT NULL REFERENCES orders(id),
  name TEXT NOT NULL, price INTEGER NOT NULL, qty INTEGER NOT NULL);
"""

def db():
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys=ON")
    return g.db

def init(app):
    con = sqlite3.connect(app.config["DATABASE"])
    con.executescript(SCHEMA)
    con.close()

    @app.teardown_appcontext
    def close(_):
        con = g.pop("db", None)
        if con:
            con.close()
