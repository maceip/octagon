"""Intentionally vulnerable sample for local defensive demos (DO NOT DEPLOY)."""

from flask import Flask, request
import sqlite3

app = Flask(__name__)

@app.get("/search")
def search():
    q = request.args.get("q", "")
    # SQL injection sink (intentional fixture)
    conn = sqlite3.connect(":memory:")
    cur = conn.cursor()
    cur.execute(f"SELECT * FROM users WHERE name = '{q}'")
    return str(cur.fetchall())

@app.get("/greet")
def greet():
    name = request.args.get("name", "")
    # XSS sink (intentional fixture)
    return f"<html><body>Hello {name}</body></html>"
