"""
Portfolio visit tracker (Flask backend)

What it does
- Saves every visit and click from your portfolio website in a database
- Sends a Telegram notification to your phone
- Shows a password-protected dashboard at /admin

Privacy: IP addresses are NOT stored. Visitors are identified only by a random ID.
"""
import os
import re
import hmac
import time
import hashlib
import sqlite3
import threading
from collections import defaultdict, deque
from datetime import datetime
from zoneinfo import ZoneInfo

import requests
from flask import Flask, request, jsonify, Response

# ------------------------------------------------------------------ settings
TZ = ZoneInfo("Asia/Kolkata")  # change if you want another time zone
DATABASE_URL = os.environ.get("DATABASE_URL")          # Neon / Supabase (PostgreSQL)
_RAW_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN") or ""
# keep only characters a Telegram token can contain (removes spaces, line breaks, hidden characters)
TG_TOKEN = re.sub(r"[^0-9A-Za-z:_-]", "", _RAW_TOKEN)
TG_CHAT_ID = re.sub(r"[^0-9-]", "", os.environ.get("TELEGRAM_CHAT_ID") or "")
ADMIN_USER = os.environ.get("ADMIN_USER", "admin")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD")      # required to open /admin
ALLOWED_ORIGIN = os.environ.get("ALLOWED_ORIGIN", "*")  # e.g. https://yourname.github.io
NOTIFY_RETURNING = os.environ.get("NOTIFY_RETURNING", "false").lower() == "true"

app = Flask(__name__)

# ------------------------------------------------------------------ database
if DATABASE_URL:
    import psycopg2  # only needed when using PostgreSQL

    PH, PK = "%s", "SERIAL PRIMARY KEY"

    def get_conn():
        return psycopg2.connect(DATABASE_URL)
else:  # local testing: a simple file database (NOT permanent on Render free)
    PH, PK = "?", "INTEGER PRIMARY KEY AUTOINCREMENT"

    def get_conn():
        return sqlite3.connect("portfolio.db")


def run(sql, params=(), fetch=False):
    conn = get_conn()
    try:
        cur = conn.cursor()
        cur.execute(sql.replace("?", PH), params)
        rows = cur.fetchall() if fetch else None
        conn.commit()
        return rows
    finally:
        conn.close()


def init_db():
    run(f"""CREATE TABLE IF NOT EXISTS events (
        id {PK}, ts TEXT, day TEXT, type TEXT, vid TEXT, src TEXT,
        page TEXT, target TEXT, device TEXT, browser TEXT,
        referrer TEXT, is_new INTEGER)""")
    run(f"""CREATE TABLE IF NOT EXISTS messages (
        id {PK}, ts TEXT, name TEXT, email TEXT, message TEXT)""")


init_db()

# ------------------------------------------------------------------ helpers
BOT_RE = re.compile(r"bot|crawl|spider|slurp|preview|headless|facebookexternalhit", re.I)


def clean(value, limit=100):
    return str(value or "").strip()[:limit]


def parse_ua(ua):
    u = ua.lower()
    if "ipad" in u or "tablet" in u:
        device = "Tablet"
    elif "mobi" in u or "android" in u or "iphone" in u:
        device = "Mobile"
    else:
        device = "Desktop"
    browser = "Other"
    for key, name in [("edg/", "Edge"), ("opr/", "Opera"), ("chrome", "Chrome"),
                      ("firefox", "Firefox"), ("safari", "Safari")]:
        if key in u:
            browser = name
            break
    return device, browser


def detect_source(src, ua):
    src = clean(src, 20).lower()
    if re.fullmatch(r"[a-z0-9_-]{1,20}", src):
        return src
    u = ua.lower()  # in-app browsers tell us where the visitor came from
    if "instagram" in u:
        return "instagram"
    if "linkedin" in u:
        return "linkedin"
    return "direct"


# very small rate limiter (in memory, IP is hashed and never saved)
_hits = defaultdict(deque)


def rate_limited(bucket="track", limit=60, window=60):
    ip = request.headers.get("X-Forwarded-For", request.remote_addr or "").split(",")[0].strip()
    key = bucket + hashlib.sha256(ip.encode()).hexdigest()
    now = time.time()
    q = _hits[key]
    while q and now - q[0] > window:
        q.popleft()
    if len(q) >= limit:
        return True
    q.append(now)
    return False


def notify(text):
    """Send a Telegram message in the background so the website never waits."""
    if not (TG_TOKEN and TG_CHAT_ID):
        print("Telegram not configured:", text)
        return

    def _send():
        try:
            r = requests.post(
                f"https://api.telegram.org/bot{TG_TOKEN}/sendMessage",
                json={"chat_id": TG_CHAT_ID, "text": text},
                timeout=10,
            )
            if r.status_code != 200:  # now failures show up in the Render logs
                print("Telegram rejected the message:", r.status_code, r.text[:200])
        except Exception as exc:  # never crash because of a notification
            print("Telegram error:", str(exc).replace(TG_TOKEN, "<token>"))

    threading.Thread(target=_send, daemon=True).start()


_last_notified = {}


@app.after_request
def add_cors(resp):
    resp.headers["Access-Control-Allow-Origin"] = ALLOWED_ORIGIN
    resp.headers["Access-Control-Allow-Headers"] = "Content-Type"
    resp.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
    return resp


# ------------------------------------------------------------------ public routes
@app.get("/")
def home():
    return "Portfolio tracker is running."


@app.get("/health")
def health():
    return jsonify(status="ok")


@app.route("/track", methods=["POST", "OPTIONS"])
def track():
    if request.method == "OPTIONS":
        return ("", 204)
    if rate_limited():
        return jsonify(ok=False), 429

    ua = request.headers.get("User-Agent", "")
    if BOT_RE.search(ua):  # ignore Googlebot and other robots
        return jsonify(ok=True)

    data = request.get_json(force=True, silent=True) or {}
    etype = data.get("type")
    if etype not in ("visit", "click"):
        return jsonify(ok=False, error="bad type"), 400

    vid = clean(data.get("vid"), 40) or "unknown"
    src = detect_source(data.get("src"), ua)
    device, browser = parse_ua(ua)
    target = clean(data.get("target"), 60)
    now = datetime.now(TZ)
    is_new = 0

    if etype == "visit":
        seen = run("SELECT COUNT(*) FROM events WHERE vid=? AND type='visit'", (vid,), fetch=True)[0][0]
        is_new = 1 if seen == 0 else 0

    run("""INSERT INTO events (ts, day, type, vid, src, page, target, device, browser, referrer, is_new)
           VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
        (now.isoformat(timespec="seconds"), now.strftime("%Y-%m-%d"), etype, vid, src,
         clean(data.get("page"), 80), target, device, browser,
         clean(data.get("referrer"), 120), is_new))

    # ---- notifications
    if etype == "visit":
        should = is_new or (NOTIFY_RETURNING and time.time() - _last_notified.get(vid, 0) > 1800)
        if should:
            _last_notified[vid] = time.time()
            total = run("SELECT COUNT(*) FROM events WHERE type='visit'", fetch=True)[0][0]
            today = run("SELECT COUNT(*) FROM events WHERE type='visit' AND day=?",
                        (now.strftime("%Y-%m-%d"),), fetch=True)[0][0]
            people = run("SELECT COUNT(DISTINCT vid) FROM events WHERE type='visit'", fetch=True)[0][0]
            label = "New visitor" if is_new else "Returning visitor"
            notify(f"👀 {label}\nFrom: {src}\nDevice: {device}, {browser}\n"
                   f"Total visits: {total} | Today: {today} | People: {people}")
    else:
        notify(f"🖱️ Click: {target or 'link'}\nFrom: {src}\nDevice: {device}, {browser}")

    return jsonify(ok=True)


@app.route("/contact", methods=["POST", "OPTIONS"])
def contact():
    if request.method == "OPTIONS":
        return ("", 204)
    if rate_limited("contact", limit=5, window=600):
        return jsonify(ok=False, error="Too many messages. Try again later."), 429

    data = request.get_json(force=True, silent=True) or {}
    if data.get("website"):  # hidden "honeypot" field: only bots fill it
        return jsonify(ok=True)

    name, email = clean(data.get("name"), 80), clean(data.get("email"), 120)
    message = clean(data.get("message"), 1000)
    if not name or len(message) < 5 or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        return jsonify(ok=False, error="Please fill all fields correctly."), 400

    run("INSERT INTO messages (ts, name, email, message) VALUES (?,?,?,?)",
        (datetime.now(TZ).isoformat(timespec="seconds"), name, email, message))
    notify(f"✉️ New message\nName: {name}\nEmail: {email}\n\n{message[:300]}")
    return jsonify(ok=True)


# ------------------------------------------------------------------ admin dashboard
def is_admin():
    auth = request.authorization
    if not ADMIN_PASSWORD or not auth:
        return False
    user_ok = hmac.compare_digest((auth.username or "").encode(), ADMIN_USER.encode())
    pass_ok = hmac.compare_digest((auth.password or "").encode(), ADMIN_PASSWORD.encode())
    return user_ok and pass_ok


def need_login():
    return Response("Login required", 401, {"WWW-Authenticate": 'Basic realm="Admin"'})


@app.get("/admin/data")
def admin_data():
    if not is_admin():
        return need_login()
    today = datetime.now(TZ).strftime("%Y-%m-%d")
    one = lambda sql, p=(): run(sql, p, fetch=True)[0][0]
    data = {
        "total_visits": one("SELECT COUNT(*) FROM events WHERE type='visit'"),
        "today_visits": one("SELECT COUNT(*) FROM events WHERE type='visit' AND day=?", (today,)),
        "unique_visitors": one("SELECT COUNT(DISTINCT vid) FROM events WHERE type='visit'"),
        "total_clicks": one("SELECT COUNT(*) FROM events WHERE type='click'"),
        "by_source": run("SELECT src, COUNT(*) FROM events WHERE type='visit' GROUP BY src ORDER BY 2 DESC", fetch=True),
        "by_device": run("SELECT device, COUNT(*) FROM events WHERE type='visit' GROUP BY device ORDER BY 2 DESC", fetch=True),
        "by_day": run("SELECT day, COUNT(*) FROM events WHERE type='visit' GROUP BY day ORDER BY day DESC LIMIT 14", fetch=True),
        "recent": run("SELECT ts, type, src, target, device, browser, is_new FROM events ORDER BY id DESC LIMIT 50", fetch=True),
        "messages": run("SELECT ts, name, email, message FROM messages ORDER BY id DESC LIMIT 20", fetch=True),
    }
    return jsonify(data)


@app.get("/admin/test-telegram")
def test_telegram():
    """Open this page after logging in to send yourself a test message and see Telegram's answer."""
    if not is_admin():
        return need_login()
    if not (TG_TOKEN and TG_CHAT_ID):
        return jsonify(ok=False, problem="TELEGRAM_BOT_TOKEN or TELEGRAM_CHAT_ID is missing in Render")
    try:
        r = requests.post(
            f"https://api.telegram.org/bot{TG_TOKEN}/sendMessage",
            json={"chat_id": TG_CHAT_ID, "text": "Test message from your portfolio backend"},
            timeout=10,
        )
        return jsonify(
            status_code=r.status_code,
            telegram_answer=r.json(),
            token_length_before_cleaning=len(_RAW_TOKEN),
            token_length_after_cleaning=len(TG_TOKEN),
            token_shape_ok=bool(re.fullmatch(r"\d{6,12}:[A-Za-z0-9_-]{30,40}", TG_TOKEN)),
            chat_id_length=len(TG_CHAT_ID),
        )
    except Exception as exc:
        return jsonify(ok=False, problem=str(exc).replace(TG_TOKEN, "<token>"))


ADMIN_HTML = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Portfolio dashboard</title>
<style>
body{font:16px/1.5 system-ui,sans-serif;margin:0;padding:16px;background:#f6f8f5;color:#14213d}
h1{font-size:1.4rem}h2{font-size:1.1rem;margin-top:28px}
.stats{display:grid;grid-template-columns:repeat(2,1fr);gap:10px}
@media(min-width:700px){.stats{grid-template-columns:repeat(4,1fr)}}
.stat{background:#fff;border:1px solid #d3e0da;border-radius:8px;padding:12px}
.stat b{display:block;font-size:1.8rem}
.wrap{overflow-x:auto}table{border-collapse:collapse;width:100%;background:#fff}
th,td{border:1px solid #d3e0da;padding:6px 8px;text-align:left;font-size:.9rem;white-space:nowrap}
td.msg{white-space:normal;min-width:200px}
</style></head><body>
<h1>Portfolio dashboard</h1><div class="stats" id="stats"></div>
<h2>Visits by source</h2><div class="wrap"><table id="src"></table></div>
<h2>Visits by device</h2><div class="wrap"><table id="dev"></table></div>
<h2>Last 14 days</h2><div class="wrap"><table id="day"></table></div>
<h2>Recent activity</h2><div class="wrap"><table id="recent"></table></div>
<h2>Messages</h2><div class="wrap"><table id="msgs"></table></div>
<script>
function table(id, head, rows){
  const t=document.getElementById(id); t.textContent='';
  const hr=t.insertRow(); head.forEach(h=>{const c=document.createElement('th');c.textContent=h;hr.appendChild(c)});
  rows.forEach(r=>{const tr=t.insertRow(); r.forEach((v,i)=>{const c=tr.insertCell();c.textContent=v;
    if(id==='msgs'&&i===3)c.className='msg'})});
}
fetch('/admin/data').then(r=>r.json()).then(d=>{
  const s=document.getElementById('stats');
  [['Total visits',d.total_visits],['Today',d.today_visits],['Unique visitors',d.unique_visitors],['Clicks',d.total_clicks]]
   .forEach(([k,v])=>{const el=document.createElement('div');el.className='stat';
     const b=document.createElement('b');b.textContent=v;el.appendChild(b);el.append(k);s.appendChild(el)});
  table('src',['Source','Visits'],d.by_source);
  table('dev',['Device','Visits'],d.by_device);
  table('day',['Day','Visits'],d.by_day);
  table('recent',['Time','Type','Source','Target','Device','Browser','New?'],
        d.recent.map(r=>[r[0].replace('T',' ').slice(0,19),r[1],r[2],r[3]||'-',r[4],r[5],r[6]?'yes':'']));
  table('msgs',['Time','Name','Email','Message'],d.messages.map(r=>[r[0].replace('T',' ').slice(0,16),r[1],r[2],r[3]]));
});
</script></body></html>"""


@app.get("/admin")
def admin():
    if not is_admin():
        return need_login()
    return Response(ADMIN_HTML, mimetype="text/html")


if __name__ == "__main__":
    app.run(debug=True, port=5000)
