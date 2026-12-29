import os
import hmac
import secrets
import hashlib
import psycopg
from psycopg.rows import dict_row
import json
import logging
import re
import urllib.request
from urllib.parse import parse_qs
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Literal, Optional
from fastapi import APIRouter, Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field

DATABASE_URL = os.getenv("DATABASE_URL") or os.getenv("POSTGRES_URL")
DEFAULT_SESSION_SECRET = "dekking-session-secret"
SESSION_SECRET = os.getenv("SESSION_SECRET", DEFAULT_SESSION_SECRET).strip()

# ---------- Admin auth ----------
ADMIN_USERNAME = os.getenv("ADMIN_USERNAME", "admin").strip()
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "").strip()
MIN_PASSWORD_LEN = 12
COOKIE_NAME = "gx_admin"
COOKIE_SECURE = os.getenv("COOKIE_SECURE", "1") != "0"  # ตั้ง 0 เฉพาะตอนทดสอบบนเครื่องตัวเอง (http)
SESSION_TTL = 8 * 3600
LOGIN_WINDOW = 15 * 60
MAX_FAILS_PER_IP = 5
MAX_FAILS_TOTAL = 50

log = logging.getLogger("uvicorn.error")
if len(ADMIN_PASSWORD) < MIN_PASSWORD_LEN:
    log.warning("ADMIN_PASSWORD is missing or shorter than %d chars: admin login is DISABLED", MIN_PASSWORD_LEN)
if SESSION_SECRET == DEFAULT_SESSION_SECRET:
    log.warning("SESSION_SECRET is using the public default value")

app = FastAPI(title="GOATX KeyGen Studio", version="9.1.0", docs_url=None, redoc_url=None, openapi_url=None)

@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    return response

def token_id(token: str) -> str:
    return hmac.new(ADMIN_PASSWORD.encode(), token.encode(), hashlib.sha256).hexdigest()  # เปลี่ยนรหัส = ออกจากระบบทุกเครื่อง

def is_admin(request: Request) -> bool:
    token = request.cookies.get(COOKIE_NAME)
    if not token:
        return False
    with db() as conn:
        return conn.execute("SELECT 1 FROM admin_sessions WHERE token = ? AND expires > ?", (token_id(token), time.time())).fetchone() is not None

def require_admin(request: Request):
    if not is_admin(request):
        raise HTTPException(status_code=401, detail="กรุณาเข้าสู่ระบบ")

admin = APIRouter(prefix="/admin", dependencies=[Depends(require_admin)])

def client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-real-ip") or request.headers.get("x-forwarded-for", "").split(",")[0]
    return forwarded.strip() or (request.client.host if request.client else "?")

class Db:
    """แปลง ? เป็น %s ให้ใช้กับ Postgres"""
    def __init__(self, conn):
        self.conn = conn
    def execute(self, sql, params=()):
        return self.conn.execute(sql.replace("?", "%s"), params)
    def executemany(self, sql, rows):
        with self.conn.cursor() as cur:
            cur.executemany(sql.replace("?", "%s"), rows)

@contextmanager
def db():
    """commit เมื่อสำเร็จ, rollback เมื่อผิดพลาด, แล้วปิด connection"""
    if not DATABASE_URL:
        raise RuntimeError("DATABASE_URL is not set")
    with psycopg.connect(DATABASE_URL, row_factory=dict_row, prepare_threshold=None, connect_timeout=10) as conn:
        yield Db(conn)

def parse_time(value: str) -> datetime:
    dt = datetime.fromisoformat(value)
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)

def live_status(activated_at, expires_at, is_lifetime) -> str:
    if not activated_at:
        return "unused"
    if not is_lifetime and expires_at and datetime.now(timezone.utc) > parse_time(expires_at):
        return "expired"
    return "active"

def init_db():
    with db() as conn:
        conn.execute("SELECT pg_advisory_xact_lock(1)")
        conn.execute("CREATE TABLE IF NOT EXISTS admin_sessions (token TEXT PRIMARY KEY, expires DOUBLE PRECISION NOT NULL)")
        conn.execute("CREATE TABLE IF NOT EXISTS login_fails (t DOUBLE PRECISION NOT NULL, ip TEXT NOT NULL)")
        conn.execute("CREATE TABLE IF NOT EXISTS programs (id BIGSERIAL PRIMARY KEY, name TEXT UNIQUE NOT NULL, enabled INTEGER NOT NULL DEFAULT 1, min_version TEXT NOT NULL DEFAULT '', message TEXT NOT NULL DEFAULT '')")
        conn.execute("CREATE TABLE IF NOT EXISTS api_keys (id BIGSERIAL PRIMARY KEY, name TEXT NOT NULL, key_hash TEXT UNIQUE NOT NULL, prefix TEXT NOT NULL, created_at TEXT NOT NULL, last_used TEXT)")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS licenses (
                id BIGSERIAL PRIMARY KEY,
                key_hash TEXT UNIQUE NOT NULL,
                key_prefix TEXT NOT NULL,
                key_value TEXT NOT NULL DEFAULT '',
                plan_name TEXT NOT NULL DEFAULT 'pro',
                status TEXT NOT NULL DEFAULT 'unused',
                is_lifetime INTEGER NOT NULL DEFAULT 0,
                duration_seconds BIGINT NOT NULL DEFAULT 86400,
                activated_at TEXT,
                expires_at TEXT,
                max_devices INTEGER NOT NULL DEFAULT 1,
                hwid_resets_used INTEGER NOT NULL DEFAULT 0,
                hwid_resets_limit INTEGER NOT NULL DEFAULT 3,
                bound_hwids TEXT NOT NULL DEFAULT '[]',
                blacklist_hwids TEXT NOT NULL DEFAULT '[]',
                last_hwid TEXT DEFAULT '',
                note TEXT DEFAULT '',
                created_at TEXT NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS logs (
                id BIGSERIAL PRIMARY KEY,
                key_prefix TEXT NOT NULL,
                event_type TEXT NOT NULL,
                hwid TEXT DEFAULT '',
                detail TEXT DEFAULT '',
                created_at TEXT NOT NULL
            )
        """)
        conn.execute("ALTER TABLE licenses ADD COLUMN IF NOT EXISTS program_id BIGINT")
        for col in ("paused_at", "last_seen", "app_version", "last_ip"):
            conn.execute(f"ALTER TABLE licenses ADD COLUMN IF NOT EXISTS {col} TEXT")
        conn.execute("ALTER TABLE programs ADD COLUMN IF NOT EXISTS download_url TEXT NOT NULL DEFAULT ''")
        conn.execute("CREATE TABLE IF NOT EXISTS users (id BIGSERIAL PRIMARY KEY, program_id BIGINT NOT NULL, username TEXT NOT NULL, password TEXT NOT NULL, key_value TEXT UNIQUE NOT NULL, created_at TEXT NOT NULL, UNIQUE (program_id, username))")
        conn.execute("CREATE TABLE IF NOT EXISTS variables (program_id BIGINT NOT NULL, name TEXT NOT NULL, value TEXT NOT NULL, PRIMARY KEY (program_id, name))")
        conn.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS banned INTEGER NOT NULL DEFAULT 0")
        conn.execute("ALTER TABLE programs ADD COLUMN IF NOT EXISTS hwid_lock INTEGER NOT NULL DEFAULT 1")
        conn.execute("ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS quota INTEGER")
        conn.execute("ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS max_days INTEGER")
        conn.execute("CREATE TABLE IF NOT EXISTS verify_fails (t DOUBLE PRECISION NOT NULL, ip TEXT NOT NULL)")
        conn.execute("CREATE TABLE IF NOT EXISTS banned_hwids (hwid TEXT PRIMARY KEY, reason TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL)")
        conn.execute("ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS program_id BIGINT")
        conn.execute("ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS scope TEXT NOT NULL DEFAULT 'verify'")

db_ready = False

@app.middleware("http")
async def ensure_db(request: Request, call_next):
    """สร้างตารางตอนมี request แรก ถ้าฐานข้อมูลมีปัญหาให้บอกสาเหตุแทนการล่ม"""
    global db_ready
    if not db_ready:
        if not DATABASE_URL:
            return PlainTextResponse("ยังไม่ได้ตั้ง DATABASE_URL: เชื่อม Neon ในแท็บ Storage แล้วกด Redeploy", status_code=503)
        try:
            init_db()
            db_ready = True
        except Exception:
            log.exception("Database init failed")
            return PlainTextResponse("เชื่อมต่อฐานข้อมูลไม่ได้: ตรวจค่า DATABASE_URL และดู Logs ใน Vercel", status_code=503)
    return await call_next(request)

class GenerateReq(BaseModel):
    days: int = Field(default=7, ge=0, le=3650)
    hours: int = Field(default=0, ge=0, le=23)
    minutes: int = Field(default=0, ge=0, le=59)
    lifetime: bool = False
    count: int = Field(default=10, ge=1, le=1000)
    max_devices: int = Field(default=1, ge=1, le=20)
    hwid_resets_limit: int = Field(default=3, ge=0, le=1000000)
    plan_name: str = "pro"
    note: str = ""
    program_id: Optional[int] = None
    prefix: str = Field(default="GOATX", pattern=r"^[A-Za-z0-9]{2,12}$")

class ActionReq(BaseModel):
    id: int
    action: Literal["reset_hwid", "make_lifetime", "extend_1d", "pause", "resume", "revoke"]
    add_seconds: int = Field(default=86400, ge=60, le=315360000)
    force: bool = False

class LoginReq(BaseModel):
    username: str = Field(max_length=100)
    password: str = Field(max_length=200)

class ImportReq(BaseModel):
    snapshot: dict

class VerifyReq(BaseModel):
    key: str = Field(max_length=100)
    hwid: str = Field(max_length=256)
    app_version: str = "1.0.0"

@app.get("/health")
def health():
    return {"ok": True, "ts": datetime.now(timezone.utc).isoformat()}

with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "dashboard.html"), encoding="utf-8") as f:
    DASHBOARD_HTML = f.read()

LOGIN_HTML = """<!doctype html>
<html lang="th">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Admin Login</title>
  <style>
    body{margin:0;min-height:100vh;display:grid;place-items:center;background:#07080d;color:#f4f6fb;font-family:system-ui,sans-serif}
    form{width:min(340px,90vw);background:#11131d;border:1px solid #262a3d;border-radius:24px;padding:24px;display:grid;gap:12px}
    input,button{border-radius:14px;padding:12px;font-size:14px;border:1px solid #262a3d;background:#181b29;color:#f4f6fb}
    button{background:#7c3aed;border:none;font-weight:700;cursor:pointer}
    #msg{color:#fca5a5;font-size:13px;min-height:1em}
  </style>
</head>
<body>
  <form id="f">
    <b>GOATX Admin</b>
    <input id="u" placeholder="ชื่อผู้ใช้" autocomplete="username" required />
    <input id="p" type="password" placeholder="รหัสผ่าน" autocomplete="current-password" required />
    <button>เข้าสู่ระบบ</button>
    <div id="msg"></div>
  </form>
  <script nonce="__NONCE__">
    document.getElementById("f").addEventListener("submit", async e => {
      e.preventDefault();
      const msg = document.getElementById("msg");
      try {
        const r = await fetch("/auth/login", { method: "POST", headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ username: document.getElementById("u").value, password: document.getElementById("p").value }) });
        if (r.ok) return location.reload();
        const d = await r.json();
        msg.textContent = typeof d.detail === "string" ? d.detail : "เข้าสู่ระบบไม่สำเร็จ";
      } catch (err) { msg.textContent = "เชื่อมต่อไม่ได้"; }
    });
  </script>
</body>
</html>"""

@app.get("/", response_class=HTMLResponse)
def ui(request: Request):
    nonce = secrets.token_urlsafe(16)
    html = DASHBOARD_HTML if is_admin(request) else LOGIN_HTML
    csp = (f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'unsafe-inline'; "
           "connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
    return HTMLResponse(html.replace("__NONCE__", nonce), headers={"Content-Security-Policy": csp})

@app.post("/auth/login")
def login(req: LoginReq, request: Request, response: Response):
    if len(ADMIN_PASSWORD) < MIN_PASSWORD_LEN:
        raise HTTPException(status_code=503, detail="ยังไม่ได้ตั้ง ADMIN_PASSWORD (อย่างน้อย 12 ตัว)")
    now, ip = time.time(), client_ip(request)
    with db() as conn:
        conn.execute("SELECT pg_advisory_xact_lock(2)")
        conn.execute("DELETE FROM login_fails WHERE t <= ?", (now - LOGIN_WINDOW,))
        n = conn.execute("SELECT COUNT(*) AS total, COUNT(*) FILTER (WHERE ip = ?) AS mine FROM login_fails", (ip,)).fetchone()
        if n["total"] >= MAX_FAILS_TOTAL or n["mine"] >= MAX_FAILS_PER_IP:
            raise HTTPException(status_code=429, detail="ลองผิดหลายครั้งเกินไป รอ 15 นาที")
    user_ok = hmac.compare_digest(req.username.encode(), ADMIN_USERNAME.encode())
    pass_ok = hmac.compare_digest(req.password.encode(), ADMIN_PASSWORD.encode())
    if not (user_ok and pass_ok):
        with db() as conn:
            conn.execute("INSERT INTO login_fails (t, ip) VALUES (?, ?)", (now, ip))
        raise HTTPException(status_code=401, detail="ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง")
    token = secrets.token_urlsafe(32)
    with db() as conn:
        conn.execute("DELETE FROM admin_sessions WHERE expires <= ?", (now,))
        conn.execute("INSERT INTO admin_sessions (token, expires) VALUES (?, ?)", (token_id(token), now + SESSION_TTL))
    response.set_cookie(COOKIE_NAME, token, max_age=SESSION_TTL, httponly=True, secure=COOKIE_SECURE, samesite="strict")
    return {"ok": True}

@app.post("/auth/logout")
def logout(request: Request, response: Response):
    token = request.cookies.get(COOKIE_NAME)
    if token:
        with db() as conn:
            conn.execute("DELETE FROM admin_sessions WHERE token = ?", (token_id(token),))
    response.delete_cookie(COOKIE_NAME)
    return {"ok": True}

@admin.post("/keys/generate")
def generate_keys(req: GenerateReq):
    count = min(max(int(req.count), 1), 1000)
    duration = req.days * 86400 + req.hours * 3600 + req.minutes * 60
    if not req.lifetime and duration < 60:
        raise HTTPException(status_code=400, detail="Duration must be >= 60s")
    now = datetime.now(timezone.utc).isoformat()
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    created, lic_rows, log_rows = [], [], []
    is_life = 1 if req.lifetime else 0
    # รหัสอายุในคีย์: LT = ถาวร, D = วัน, H = ชั่วโมง, M = นาที
    if req.lifetime:
        tag = "LT"
    else:
        size, unit = next((n, u) for n, u in ((86400, "D"), (3600, "H"), (60, "M")) if duration % n == 0)
        tag = f"{duration // size}{unit}"
    for _ in range(count):
        b = secrets.token_bytes(12)
        s1 = "".join(alphabet[b[i] % len(alphabet)] for i in range(0, 4))
        s1 = tag + s1[len(tag):]  # แทนต้นกลุ่มแรก ที่เหลือยังสุ่ม
        s2 = "".join(alphabet[b[i] % len(alphabet)] for i in range(4, 8))
        s3 = "".join(alphabet[b[i] % len(alphabet)] for i in range(8, 12))
        raw = f"{req.prefix.upper()}-{s1}-{s2}-{s3}"
        kh = hashlib.sha256(raw.encode("utf-8")).hexdigest()
        lic_rows.append((kh, raw, raw, req.plan_name, is_life, duration, req.max_devices, req.hwid_resets_limit, req.note, now, req.program_id))
        log_rows.append((raw, "generate", "", f"life={req.lifetime}", now))
        created.append({"key": raw})
    with db() as conn:
        check_program(conn, req.program_id)
        conn.executemany(
            "INSERT INTO licenses (key_hash, key_prefix, key_value, plan_name, status, is_lifetime, duration_seconds, max_devices, hwid_resets_limit, note, created_at, program_id) VALUES (?, ?, ?, ?, 'unused', ?, ?, ?, ?, ?, ?, ?)",
            lic_rows,
        )
        conn.executemany("INSERT INTO logs (key_prefix, event_type, hwid, detail, created_at) VALUES (?, ?, ?, ?, ?)", log_rows)
    return {"keys": created}

@admin.get("/keys")
def list_keys():
    with db() as conn:
        items = [dict(r) for r in conn.execute("SELECT * FROM licenses ORDER BY id DESC").fetchall()]
    for x in items:
        if x["status"] == "active" and live_status(x["activated_at"] or x["created_at"], x["expires_at"], x["is_lifetime"]) == "expired":
            x["status"] = "expired"
    return {"items": items}

@admin.post("/keys/action")
def action_key(req: ActionReq):
    with db() as conn:
        row = conn.execute("SELECT * FROM licenses WHERE id = ? FOR UPDATE", (req.id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="ไม่พบคีย์")
        held = row["status"] in ("paused", "revoked")  # สถานะที่การแก้อายุต้องไม่ปลดให้เอง
        changes = {}
        if req.action == "reset_hwid":
            if row["hwid_resets_used"] >= row["hwid_resets_limit"] and not req.force:
                raise HTTPException(status_code=409, detail="ใช้โควตารี HWID ครบแล้ว")
            changes = {"bound_hwids": "[]", "last_hwid": "", "hwid_resets_used": row["hwid_resets_used"] + 1}
        elif req.action == "make_lifetime":
            changes = {"is_lifetime": 1, "expires_at": None}
            if not held:
                changes["status"] = live_status(row["activated_at"], None, True)
        elif req.action == "extend_1d":
            if row["is_lifetime"]:
                raise HTTPException(status_code=400, detail="คีย์ถาวรไม่ต้องต่ออายุ")
            if not row["activated_at"]:
                # ยังไม่เริ่มนับเวลา: เพิ่มระยะเวลาของคีย์ ไม่ใช่กำหนดวันหมดอายุ
                changes = {"duration_seconds": row["duration_seconds"] + req.add_seconds}
            else:
                now = datetime.now(timezone.utc)
                base = parse_time(row["expires_at"]) if row["expires_at"] else now
                changes = {"expires_at": (max(base, parse_time(row["paused_at"]) if row["paused_at"] else now) + timedelta(seconds=req.add_seconds)).isoformat()}
                if not held:
                    changes["status"] = "active"
        elif req.action == "pause":
            if row["status"] == "revoked":
                raise HTTPException(status_code=400, detail="คีย์ถูกระงับอยู่")
            changes = {"status": "paused", "paused_at": row["paused_at"] or datetime.now(timezone.utc).isoformat()}
        elif req.action == "resume":
            expires = row["expires_at"]
            if row["paused_at"] and expires:  # คืนเวลาที่ถูกพักไว้
                expires = (parse_time(expires) + (datetime.now(timezone.utc) - parse_time(row["paused_at"]))).isoformat()
            changes = {"status": live_status(row["activated_at"], expires, row["is_lifetime"]), "expires_at": expires, "paused_at": None}
        elif req.action == "revoke":
            changes = {"status": "revoked", "paused_at": None}
        # ชื่อคอลัมน์มาจากโค้ดด้านบนเท่านั้น
        sets = ", ".join(f"{k} = ?" for k in changes)
        conn.execute(f"UPDATE licenses SET {sets} WHERE id = ?", (*changes.values(), req.id))
        add_log(conn, row["key_prefix"], req.action)
    return {"ok": True}

@admin.get("/backup/export")
def export_backup():
    with db() as conn:
        lics = [dict(r) for r in conn.execute("SELECT * FROM licenses").fetchall()]
        programs = conn.execute("SELECT * FROM programs").fetchall()
        banned = conn.execute("SELECT * FROM banned_hwids").fetchall()
        users = conn.execute("SELECT * FROM users").fetchall()
        variables = conn.execute("SELECT * FROM variables").fetchall()
    payload = {"users": users, "variables": variables, "banned_hwids": banned, "programs": programs, "exported_at": datetime.now(timezone.utc).isoformat(), "licenses": lics}
    return {"snapshot": payload}

@admin.post("/backup/import")
def import_backup(req: ImportReq):
    data = req.snapshot
    if isinstance(data.get("snapshot"), dict):  # รับไฟล์ที่ได้จาก Export ตรง ๆ
        data = data["snapshot"]
    lics = data.get("licenses")
    if not isinstance(lics, list) or not lics:
        raise HTTPException(status_code=400, detail="ไม่พบรายการ licenses ในไฟล์สำรอง")
    try:
        with db() as conn:
            for p in data.get("programs", []):
                conn.execute("INSERT INTO programs (id, name, enabled, min_version, message) VALUES (?, ?, ?, ?, ?) ON CONFLICT (id) DO NOTHING",
                             (int(p["id"]), p["name"], int(p["enabled"]), p["min_version"], p["message"]))
                conn.execute("SELECT setval(pg_get_serial_sequence('programs','id'), (SELECT MAX(id) FROM programs))")
                conn.execute("UPDATE programs SET hwid_lock = ? WHERE id = ?", (p.get("hwid_lock", 1), int(p["id"])))
                conn.execute("UPDATE programs SET download_url = ? WHERE id = ? AND download_url = ''", (p.get("download_url", ""), int(p["id"])))
            for u in data.get("users", []):
                conn.execute("INSERT INTO users (program_id, username, password, key_value, created_at, banned) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING",
                             (u["program_id"], u["username"], u["password"], u["key_value"], u["created_at"], u.get("banned", 0)))
            for x in data.get("variables", []):
                conn.execute("INSERT INTO variables (program_id, name, value) VALUES (?, ?, ?) ON CONFLICT DO NOTHING", (x["program_id"], x["name"], x["value"]))
            for b in data.get("banned_hwids", []):
                conn.execute("INSERT INTO banned_hwids (hwid, reason, created_at) VALUES (?, ?, ?) ON CONFLICT (hwid) DO NOTHING", (b["hwid"], b["reason"], b["created_at"]))
            for r in lics:
                if not isinstance(json.loads(r.get("bound_hwids", "[]")), list) or not isinstance(json.loads(r.get("blacklist_hwids", "[]")), list):
                    raise ValueError("bad hwid list")
                pid = r.get("program_id")
                conn.execute(
                "INSERT INTO licenses (key_hash, key_prefix, key_value, plan_name, status, is_lifetime, duration_seconds, activated_at, expires_at, max_devices, hwid_resets_used, hwid_resets_limit, bound_hwids, blacklist_hwids, last_hwid, note, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (key_hash) DO UPDATE SET key_prefix = excluded.key_prefix, key_value = excluded.key_value, plan_name = excluded.plan_name, status = excluded.status, is_lifetime = excluded.is_lifetime, duration_seconds = excluded.duration_seconds, activated_at = excluded.activated_at, expires_at = excluded.expires_at, max_devices = excluded.max_devices, hwid_resets_used = excluded.hwid_resets_used, hwid_resets_limit = excluded.hwid_resets_limit, bound_hwids = excluded.bound_hwids, blacklist_hwids = excluded.blacklist_hwids, last_hwid = excluded.last_hwid, note = excluded.note, created_at = excluded.created_at",
                (r["key_hash"], r["key_prefix"], r.get("key_value", r["key_prefix"]), r.get("plan_name","pro"), r.get("status","unused"), int(r.get("is_lifetime",0)), int(r.get("duration_seconds",86400)), r.get("activated_at"), r.get("expires_at"), int(r.get("max_devices",1)), int(r.get("hwid_resets_used",0)), int(r.get("hwid_resets_limit",3)), r.get("bound_hwids","[]"), r.get("blacklist_hwids","[]"), r.get("last_hwid",""), r.get("note",""), r.get("created_at", datetime.now(timezone.utc).isoformat())),
            )
                conn.execute("UPDATE licenses SET program_id = ?, paused_at = ?, last_seen = ?, app_version = ? WHERE key_hash = ?", (pid, r.get("paused_at"), r.get("last_seen"), r.get("app_version"), r["key_hash"]))
    except (KeyError, TypeError, ValueError, AttributeError, psycopg.Error):
        raise HTTPException(status_code=400, detail="ไฟล์สำรองไม่ถูกต้อง")
    return {"ok": True, "imported": len(lics)}

def add_log(conn, key: str, event: str, hwid: str = "", detail: str = ""):
    conn.execute("INSERT INTO logs (key_prefix, event_type, hwid, detail, created_at) VALUES (?, ?, ?, ?, ?)",
                 (key, event, hwid, detail, datetime.now(timezone.utc).isoformat()))
    conn.execute("DELETE FROM logs WHERE id <= (SELECT MAX(id) FROM logs) - 5000")

def check_program(conn, program_id):
    if program_id is not None and not conn.execute("SELECT 1 FROM programs WHERE id = ?", (program_id,)).fetchone():
        raise HTTPException(status_code=404, detail="ไม่พบโปรแกรม")

def find_key(conn, key_id: int):
    row = conn.execute("SELECT * FROM licenses WHERE id = ? FOR UPDATE", (key_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="ไม่พบคีย์")
    return row

class DeleteReq(BaseModel):
    ids: list[int] = Field(min_length=1, max_length=500)

class UpdateReq(BaseModel):
    id: int
    note: str = Field(max_length=500)
    max_devices: int = Field(ge=1, le=20)

class BanReq(BaseModel):
    id: int
    hwid: str = Field(min_length=1, max_length=256)
    banned: bool

@admin.post("/keys/delete")
def delete_keys(req: DeleteReq):
    marks = ",".join("?" * len(req.ids))
    with db() as conn:
        rows = conn.execute(f"SELECT key_value, key_prefix FROM licenses WHERE id IN ({marks})", req.ids).fetchall()
        conn.execute(f"DELETE FROM licenses WHERE id IN ({marks})", req.ids)
        for r in rows:
            add_log(conn, r["key_value"] or r["key_prefix"], "delete")
    return {"deleted": len(rows)}

@admin.post("/keys/update")
def update_key(req: UpdateReq):
    with db() as conn:
        row = find_key(conn, req.id)
        conn.execute("UPDATE licenses SET note = ?, max_devices = ? WHERE id = ?", (req.note, req.max_devices, req.id))
        add_log(conn, row["key_prefix"], "update")
    return {"ok": True}

@admin.post("/keys/ban")
def ban_hwid(req: BanReq):
    with db() as conn:
        row = find_key(conn, req.id)
        banned = [h for h in json.loads(row["blacklist_hwids"] or "[]") if h != req.hwid]
        bound = json.loads(row["bound_hwids"] or "[]")
        if req.banned:
            banned.append(req.hwid)
            bound = [h for h in bound if h != req.hwid]
        last = "" if req.banned and row["last_hwid"] == req.hwid else row["last_hwid"]
        conn.execute("UPDATE licenses SET blacklist_hwids = ?, bound_hwids = ?, last_hwid = ? WHERE id = ?",
                     (json.dumps(banned), json.dumps(bound), last, req.id))
        add_log(conn, row["key_prefix"], "ban" if req.banned else "unban", req.hwid)
    return {"ok": True}

@admin.post("/logout-all")
def logout_all():
    with db() as conn:
        conn.execute("DELETE FROM admin_sessions")
    return {"ok": True}

@admin.get("/logs")
def list_logs():
    with db() as conn:
        rows = conn.execute("SELECT * FROM logs ORDER BY id DESC LIMIT 1000").fetchall()
    return {"items": [dict(r) for r in rows]}

class ApiKeyReq(BaseModel):
    name: str = Field(min_length=1, max_length=60)
    program_id: int
    scope: Literal["verify", "generate"] = "verify"

class IdReq(BaseModel):
    id: int

class ProgramReq(BaseModel):
    id: Optional[int] = None
    name: str = Field(min_length=1, max_length=60)
    enabled: bool = True
    min_version: str = Field(default="", max_length=20)
    message: str = Field(default="", max_length=300)
    download_url: str = Field(default="", max_length=500, pattern=r"^(https?://\S+)?$")
    hwid_lock: bool = True

class MoveReq(BaseModel):
    ids: list[int] = Field(min_length=1, max_length=500)
    program_id: Optional[int] = None

@admin.get("/programs")
def list_programs():
    with db() as conn:
        return {"items": conn.execute("SELECT * FROM programs ORDER BY id").fetchall()}

@admin.post("/programs")
def save_program(req: ProgramReq):
    values = (req.name.strip(), int(req.enabled), req.min_version.strip(), req.message, req.download_url)
    try:
        with db() as conn:
            if req.id is not None:
                conn.execute("UPDATE programs SET hwid_lock = ? WHERE id = ?", (int(req.hwid_lock), req.id))
            if req.id is None:
                conn.execute("INSERT INTO programs (name, enabled, min_version, message, download_url) VALUES (?, ?, ?, ?, ?)", values)
            else:
                conn.execute("UPDATE programs SET name = ?, enabled = ?, min_version = ?, message = ?, download_url = ? WHERE id = ?", (*values, req.id))
    except psycopg.errors.UniqueViolation:
        raise HTTPException(status_code=400, detail="มีโปรแกรมชื่อนี้แล้ว")
    return {"ok": True}

@admin.post("/programs/delete")
def delete_program(req: IdReq):
    with db() as conn:
        if conn.execute("SELECT 1 FROM licenses WHERE program_id = ? LIMIT 1", (req.id,)).fetchone():
            raise HTTPException(status_code=400, detail="ยังมีคีย์ในโปรแกรมนี้ ให้ย้ายหรือลบคีย์ก่อน")
        for table in ("api_keys", "users", "variables"):
            conn.execute(f"DELETE FROM {table} WHERE program_id = ?", (req.id,))
        conn.execute("DELETE FROM programs WHERE id = ?", (req.id,))
    return {"ok": True}

@admin.post("/keys/move")
def move_keys(req: MoveReq):
    with db() as conn:
        check_program(conn, req.program_id)
        conn.execute(f"UPDATE licenses SET program_id = ? WHERE id IN ({','.join('?' * len(req.ids))})", (req.program_id, *req.ids))
    return {"ok": True}

@admin.get("/apikeys")
def list_api_keys():
    with db() as conn:
        rows = conn.execute("SELECT id, name, prefix, created_at, last_used, program_id, scope FROM api_keys ORDER BY id DESC").fetchall()
    return {"items": rows}

@admin.post("/apikeys")
def create_api_key(req: ApiKeyReq):
    token = "gxapi_" + secrets.token_urlsafe(32)
    with db() as conn:  # เก็บเฉพาะ hash จึงแสดงคีย์เต็มได้ครั้งเดียว
        check_program(conn, req.program_id)
        conn.execute("INSERT INTO api_keys (name, key_hash, prefix, created_at, program_id, scope) VALUES (?, ?, ?, ?, ?, ?)",
                     (req.name, hashlib.sha256(token.encode()).hexdigest(), token[:12], datetime.now(timezone.utc).isoformat(), req.program_id, req.scope))
    return {"api_key": token}

@admin.post("/apikeys/delete")
def delete_api_key(req: IdReq):
    with db() as conn:
        conn.execute("DELETE FROM api_keys WHERE id = ?", (req.id,))
    return {"ok": True}

def require_api_key(request: Request, scope: str):
    token = request.headers.get("x-api-key", "")
    with db() as conn:
        row = conn.execute("UPDATE api_keys SET last_used = ? WHERE key_hash = ? AND scope = ? RETURNING program_id",
                           (datetime.now(timezone.utc).isoformat(), hashlib.sha256(token.encode()).hexdigest(), scope)).fetchone()
    if not row:
        raise HTTPException(status_code=401, detail="API key ไม่ถูกต้อง")
    return row["program_id"]

@app.post("/api/v1/verify")
def api_verify(req: VerifyReq, request: Request):
    return verify_license(req, require_api_key(request, "verify"), client_ip(request))

@app.post("/api/v1/keys")
def api_generate(req: GenerateReq, request: Request):
    program_id = require_api_key(request, "generate")
    if program_id is None or req.count > 100:
        raise HTTPException(status_code=400, detail="สร้างผ่าน API ได้ครั้งละไม่เกิน 100 คีย์")
    req.program_id = program_id  # โปรแกรมกำหนดจาก API key เท่านั้น
    return generate_keys(req)

class BanDeviceReq(BaseModel):
    hwid: str = Field(min_length=1, max_length=256)
    reason: str = Field(default="", max_length=200)
    banned: bool = True

@admin.get("/banned")
def list_banned():
    with db() as conn:
        return {"items": conn.execute("SELECT * FROM banned_hwids ORDER BY created_at DESC").fetchall()}

@admin.post("/banned")
def ban_device(req: BanDeviceReq):
    with db() as conn:
        if req.banned:
            conn.execute("INSERT INTO banned_hwids (hwid, reason, created_at) VALUES (?, ?, ?) ON CONFLICT (hwid) DO NOTHING",
                         (req.hwid.strip(), req.reason, datetime.now(timezone.utc).isoformat()))
        else:
            conn.execute("DELETE FROM banned_hwids WHERE hwid = ?", (req.hwid,))
        add_log(conn, "-", "ban_all" if req.banned else "unban_all", req.hwid)
    return {"ok": True}

# URL ไม่ระบุโปรแกรม: รับเฉพาะคีย์ที่ไม่ได้อยู่ในโปรแกรมใด
@app.post("/client/verify")
def client_verify(req: VerifyReq, request: Request):
    if os.getenv("REQUIRE_API_KEY") == "1":
        return verify_license(req, require_api_key(request, "verify"), client_ip(request))
    return verify_license(req, None, client_ip(request))

# URL แยกโปรแกรม: รับเฉพาะคีย์ของโปรแกรมนั้น
@app.post("/client/verify/{program_id}")
def client_verify_program(program_id: int, req: VerifyReq, request: Request):
    if os.getenv("REQUIRE_API_KEY") == "1" and require_api_key(request, "verify") != program_id:
        raise HTTPException(status_code=401, detail="API key ไม่ตรงกับโปรแกรม")
    return verify_license(req, program_id, client_ip(request))

def version_tuple(text: str):
    return ([int(n) for n in re.findall(r"\d+", text)] + [0, 0, 0, 0])[:4]

DISCORD_WEBHOOK = os.getenv("DISCORD_WEBHOOK_URL", "").strip()
VERIFY_WINDOW, VERIFY_MAX_FAILS = 600, 30

def notify(text: str):
    if not DISCORD_WEBHOOK.startswith("https://discord.com/api/webhooks/"):
        return
    body = json.dumps({"content": text[:1900], "allowed_mentions": {"parse": []}}).encode()
    try:
        urllib.request.urlopen(urllib.request.Request(DISCORD_WEBHOOK, body, {"Content-Type": "application/json", "User-Agent": "goatx-keygen"}), timeout=3).close()
    except Exception:
        log.warning("Discord notification failed")  # ห้าม log URL เพราะมี token

def verify_license(req: VerifyReq, program_id: Optional[int], ip: str = ""):
    raw_key, hwid = req.key.strip(), req.hwid.strip()
    if not raw_key or not hwid:
        raise HTTPException(status_code=400, detail="Missing key or hwid")
    kh = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()
    now = datetime.now(timezone.utc)
    new_device = None
    with db() as conn:
        since = time.time() - VERIFY_WINDOW
        if conn.execute("SELECT COUNT(*) AS n FROM verify_fails WHERE ip = ? AND t > ?", (ip, since)).fetchone()["n"] >= VERIFY_MAX_FAILS:
            raise HTTPException(status_code=429, detail="too_many_attempts")
        row = conn.execute("SELECT * FROM licenses WHERE key_hash = ? FOR UPDATE", (kh,)).fetchone()
        if not row or row["program_id"] != program_id:
            conn.execute("DELETE FROM verify_fails WHERE t <= ?", (since,))
            conn.execute("INSERT INTO verify_fails (t, ip) VALUES (?, ?)", (time.time(), ip))
            return {"valid": False, "reason": "invalid_key"}
        program_id = row["program_id"]
        program = conn.execute("SELECT * FROM programs WHERE id = ?", (program_id,)).fetchone() if program_id else None
        if conn.execute("SELECT 1 FROM banned_hwids WHERE hwid = ?", (hwid,)).fetchone():
            return {"valid": False, "reason": "hwid_banned"}
        if program and not program["enabled"]:
            return {"valid": False, "reason": "program_disabled", "message": program["message"]}
        if program and program["min_version"] and version_tuple(req.app_version) < version_tuple(program["min_version"]):
            return {"valid": False, "reason": "update_required", "min_version": program["min_version"], "message": program["message"], "download_url": program["download_url"]}
        def reject(reason):
            add_log(conn, row["key_prefix"], "reject", hwid, f"{reason} {ip}")
        if row["status"] in ("revoked", "paused"):
            reject(row["status"])
            return {"valid": False, "reason": row["status"]}
        if hwid in json.loads(row["blacklist_hwids"] or "[]"):
            return {"valid": False, "reason": "hwid_banned"}
        is_life = bool(row["is_lifetime"])
        activated_at, expires_at, status = row["activated_at"], row["expires_at"], row["status"]
        if not activated_at or status == "unused":
            activated_at, status = now.isoformat(), "active"
            expires_at = None if is_life else (now + timedelta(seconds=int(row["duration_seconds"]))).isoformat()
        elif not is_life and expires_at and now > parse_time(expires_at):
            conn.execute("UPDATE licenses SET status = 'expired' WHERE id = ?", (row["id"],))
            return {"valid": False, "reason": "expired"}
        hwids = json.loads(row["bound_hwids"] or "[]")
        if hwid not in hwids and not (program and not program["hwid_lock"]):
            if len(hwids) >= int(row["max_devices"]):
                reject("hwid_limit_reached")
                return {"valid": False, "reason": "hwid_limit_reached"}
            hwids.append(hwid)
            add_log(conn, row["key_prefix"], "bind", hwid)
            new_device = f"🔑 เครื่องใหม่ผูกคีย์ {row['key_prefix']}\nHWID: {hwid}\nIP: {ip}"
        conn.execute("UPDATE licenses SET status=?, activated_at=?, expires_at=?, bound_hwids=?, last_hwid=? WHERE id=?", (status, activated_at, expires_at, json.dumps(hwids), hwid, row["id"]))
        conn.execute("UPDATE licenses SET last_seen = ?, app_version = ?, last_ip = ? WHERE id = ?", (now.isoformat(), req.app_version[:30], ip, row["id"]))
    with db() as conn:
        variables = {r["name"]: r["value"] for r in conn.execute("SELECT name, value FROM variables WHERE program_id = ?", (program_id or 0,)).fetchall()}
    if new_device:
        notify(new_device)
    exp_token = "LIFETIME" if is_life else (expires_at or "")
    sig = hmac.new(SESSION_SECRET.encode("utf-8"), f"{kh}:{hwid}:{exp_token}".encode("utf-8"), hashlib.sha256).hexdigest()
    rem = -1 if is_life else max(0, int((parse_time(expires_at) - now).total_seconds()))
    return {"valid": True, "lifetime": is_life, "expires_at": expires_at, "remaining_seconds": rem, "session_sig": sig,
            "program": program["name"] if program else None, "message": program["message"] if program else "",
            "variables": variables, "level": row["plan_name"],
            "download_url": program["download_url"] if program else ""}

# ให้หน้าเว็บโดเมนอื่นเรียกได้เฉพาะ API ตรวจคีย์ (ไม่เปิดให้ /admin และ API สร้างคีย์)
@app.middleware("http")
async def verify_cors(request: Request, call_next):
    path = request.url.path
    if not (path == "/client/verify" or path.startswith(("/client/verify/", "/client/register/", "/client/login/")) or path == "/api/v1/verify"):
        return await call_next(request)
    if request.method == "OPTIONS":
        response = Response(status_code=204)
    else:
        response = await call_next(request)
    response.headers["Access-Control-Allow-Origin"] = "*"
    response.headers["Access-Control-Allow-Methods"] = "GET, POST"
    response.headers["Access-Control-Allow-Headers"] = "Content-Type, X-API-Key"
    return response

class RegisterReq(BaseModel):
    username: str = Field(pattern=r"^[A-Za-z0-9_.-]{3,32}$")
    password: str = Field(min_length=8, max_length=128)
    key: str = Field(max_length=100)

class UserLoginReq(BaseModel):
    username: str = Field(max_length=32)
    password: str = Field(max_length=128)
    hwid: str = Field(max_length=256)
    app_version: str = "1.0.0"

def hash_password(password: str, salt: str = "") -> str:
    salt = salt or secrets.token_hex(16)
    return salt + "$" + hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=2**14, r=8, p=1).hex()

def too_many(conn, ip):
    if conn.execute("SELECT COUNT(*) AS n FROM verify_fails WHERE ip = ? AND t > ?", (ip, time.time() - VERIFY_WINDOW)).fetchone()["n"] >= VERIFY_MAX_FAILS:
        raise HTTPException(status_code=429, detail="too_many_attempts")

def fail(conn, ip, reason):
    conn.execute("INSERT INTO verify_fails (t, ip) VALUES (?, ?)", (time.time(), ip))
    return {"valid": False, "reason": reason}

@app.post("/client/register/{program_id}")
def register(program_id: int, req: RegisterReq, request: Request):
    ip, key, name = client_ip(request), req.key.strip(), req.username.lower()
    with db() as conn:
        too_many(conn, ip)
        row = conn.execute("SELECT * FROM licenses WHERE key_hash = ? FOR UPDATE", (hashlib.sha256(key.encode()).hexdigest(),)).fetchone()
        if not row or row["program_id"] != program_id:
            return fail(conn, ip, "invalid_key")
        if row["status"] in ("revoked", "paused"):
            return {"valid": False, "reason": row["status"]}
        if conn.execute("SELECT 1 FROM users WHERE key_value = ?", (key,)).fetchone():
            return fail(conn, ip, "key_used")
        done = conn.execute("INSERT INTO users (program_id, username, password, key_value, created_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT DO NOTHING RETURNING id",
                            (program_id, name, hash_password(req.password), key, datetime.now(timezone.utc).isoformat())).fetchone()
        if not done:
            return fail(conn, ip, "username_taken")
        add_log(conn, row["key_prefix"], "register", "", name)
    return {"valid": True}

async def login_params(request: Request) -> dict:
    """อ่านจาก query (GET), JSON หรือฟอร์ม urlencoded (POST)"""
    if request.method == "GET":
        return dict(request.query_params)
    body = (await request.body())[:4096].decode("utf-8", "replace")
    if "json" in request.headers.get("content-type", ""):
        try:
            data = json.loads(body)
        except ValueError:
            return {}
        return data if isinstance(data, dict) else {}
    return {k: v[0] for k, v in parse_qs(body).items()}

@app.api_route("/client/login/{program_id}", methods=["GET", "POST"])
def user_login(program_id: int, request: Request, params: dict = Depends(login_params)):
    username, password, hwid, version = (str(params.get(k) or "") for k in ("username", "password", "hwid", "app_version"))
    hwid = hwid.strip()
    if not username or not password or len(username) > 32 or len(password) > 128 or len(hwid) > 256:
        return JSONResponse({"success": False, "valid": False, "reason": "missing_or_invalid_fields"}, status_code=400)
    ip = client_ip(request)
    with db() as conn:
        too_many(conn, ip)
        user = conn.execute("SELECT * FROM users WHERE program_id = ? AND username = ?", (program_id, username.lower())).fetchone()
        if not user or not hmac.compare_digest(user["password"], hash_password(password, user["password"].split("$")[0])):
            return {"success": False, **fail(conn, ip, "invalid_login")}
        if user["banned"]:
            return {"success": False, "valid": False, "reason": "user_banned"}
        program = conn.execute("SELECT hwid_lock FROM programs WHERE id = ?", (program_id,)).fetchone()
    if not hwid:
        if not program or program["hwid_lock"]:  # ไม่ให้ข้ามการล็อกเครื่องด้วยการไม่ส่ง hwid
            return {"success": False, "valid": False, "reason": "hwid_required"}
        hwid = "no-hwid"
    result = verify_license(VerifyReq(key=user["key_value"], hwid=hwid, app_version=version or "1.0.0"), program_id, ip)
    return {"success": result["valid"], **result, "username": user["username"]}

class VariableReq(BaseModel):
    program_id: int
    name: str = Field(min_length=1, max_length=50)
    value: Optional[str] = Field(default=None, max_length=2000)

@admin.get("/users")
def list_users():
    with db() as conn:
        return {"items": conn.execute("SELECT id, program_id, username, key_value, created_at, banned FROM users ORDER BY id DESC").fetchall()}

@admin.post("/users/delete")
def delete_user(req: IdReq):
    with db() as conn:
        conn.execute("DELETE FROM users WHERE id = ?", (req.id,))
    return {"ok": True}

@admin.post("/users/password")
def set_password(req: dict):
    password = str(req.get("password", ""))
    if not 8 <= len(password) <= 128:
        raise HTTPException(status_code=400, detail="รหัสผ่านต้องยาว 8-128 ตัว")
    with db() as conn:
        conn.execute("UPDATE users SET password = ? WHERE id = ?", (hash_password(password), int(req["id"])))
    return {"ok": True}

@admin.get("/variables")
def list_variables():
    with db() as conn:
        return {"items": conn.execute("SELECT * FROM variables ORDER BY program_id, name").fetchall()}

@admin.post("/variables")
def save_variable(req: VariableReq):
    with db() as conn:
        check_program(conn, req.program_id)
        if req.value is None:
            conn.execute("DELETE FROM variables WHERE program_id = ? AND name = ?", (req.program_id, req.name))
        else:
            conn.execute("INSERT INTO variables (program_id, name, value) VALUES (?, ?, ?) ON CONFLICT (program_id, name) DO UPDATE SET value = excluded.value",
                         (req.program_id, req.name, req.value))
    return {"ok": True}

class ResellerReq(BaseModel):
    name: str = Field(min_length=1, max_length=40)
    program_id: int
    quota: int = Field(ge=0, le=100000)
    max_days: int = Field(ge=1, le=3650)

class QuotaReq(BaseModel):
    id: int
    add: int = Field(ge=-100000, le=100000)

class SellReq(BaseModel):
    count: int = Field(default=1, ge=1, le=50)
    days: int = Field(ge=1, le=3650)

@admin.post("/users/ban")
def ban_user(req: IdReq):
    with db() as conn:
        conn.execute("UPDATE users SET banned = 1 - banned WHERE id = ?", (req.id,))
    return {"ok": True}

@admin.get("/resellers")
def list_resellers():
    with db() as conn:
        return {"items": conn.execute("SELECT id, name, program_id, quota, max_days, last_used FROM api_keys WHERE scope = 'reseller' ORDER BY id DESC").fetchall()}

@admin.post("/resellers")
def create_reseller(req: ResellerReq):
    token = "gxr_" + secrets.token_urlsafe(32)
    with db() as conn:
        check_program(conn, req.program_id)
        conn.execute("INSERT INTO api_keys (name, key_hash, prefix, created_at, program_id, scope, quota, max_days) VALUES (?, ?, ?, ?, ?, 'reseller', ?, ?)",
                     (req.name, hashlib.sha256(token.encode()).hexdigest(), token[:8], datetime.now(timezone.utc).isoformat(), req.program_id, req.quota, req.max_days))
    return {"token": token}

@admin.post("/resellers/quota")
def change_quota(req: QuotaReq):
    with db() as conn:
        conn.execute("UPDATE api_keys SET quota = GREATEST(quota + ?, 0) WHERE id = ? AND scope = 'reseller'", (req.add, req.id))
    return {"ok": True}

def reseller_row(conn, request: Request):
    digest = hashlib.sha256(request.headers.get("x-api-key", "").encode()).hexdigest()
    row = conn.execute("SELECT * FROM api_keys WHERE key_hash = ? AND scope = 'reseller' FOR UPDATE", (digest,)).fetchone()
    if not row:
        raise HTTPException(status_code=401, detail="รหัสตัวแทนไม่ถูกต้อง")
    return row

@app.get("/reseller/info")
def reseller_info(request: Request):
    with db() as conn:
        me = reseller_row(conn, request)
        keys = conn.execute("SELECT key_value, status, created_at FROM licenses WHERE note = ? ORDER BY id DESC LIMIT 200", (f"reseller#{me['id']}",)).fetchall()
    return {"name": me["name"], "quota": me["quota"], "max_days": me["max_days"], "keys": keys}

@app.post("/reseller/generate")
def reseller_generate(req: SellReq, request: Request):
    with db() as conn:
        me = reseller_row(conn, request)
        if req.days > me["max_days"] or req.count > me["quota"]:
            raise HTTPException(status_code=400, detail="เกินโควตาหรือจำนวนวันที่กำหนด")
        conn.execute("UPDATE api_keys SET quota = quota - ?, last_used = ? WHERE id = ?", (req.count, datetime.now(timezone.utc).isoformat(), me["id"]))
    return generate_keys(GenerateReq(count=req.count, days=req.days, program_id=me["program_id"], note=f"reseller#{me['id']}"))

RESELLER_HTML = """<!doctype html><html lang="th"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Reseller</title>
<style>body{background:#000;color:#f5f5f7;font:14px system-ui;max-width:520px;margin:auto;padding:20px}input,button,textarea{font:inherit;width:100%;box-sizing:border-box;margin:5px 0;padding:10px;background:#141417;color:#fff;border:1px solid #232328;border-radius:8px}</style>
<h2>ตัวแทนขาย</h2><input id="t" type="password" placeholder="รหัสตัวแทน"><button id="in">เข้าใช้งาน</button><p id="info"></p>
<input id="count" type="number" value="1" min="1" aria-label="จำนวนคีย์"><input id="days" type="number" value="30" min="1" aria-label="จำนวนวัน"><button id="gen">สร้างคีย์ (จำนวน / วัน)</button><textarea id="out" rows="12" readonly></textarea>
<script nonce="__NONCE__">
const $=id=>document.getElementById(id);
async function call(url,body){const r=await fetch(url,{method:body?"POST":"GET",headers:{"Content-Type":"application/json","X-API-Key":$("t").value.trim()},body:body&&JSON.stringify(body)});const d=await r.json();if(!r.ok)throw new Error(typeof d.detail==="string"?d.detail:"ข้อมูลไม่ถูกต้อง");return d}
async function info(){const d=await call("/reseller/info");$("info").textContent=d.name+" | เหลือ "+d.quota+" คีย์ | สูงสุด "+d.max_days+" วัน";$("out").value=d.keys.map(k=>k.key_value+"  "+k.status).join("\\n")}
$("in").onclick=()=>info().catch(e=>$("info").textContent=e.message);
$("gen").onclick=async()=>{$("gen").disabled=true;try{await call("/reseller/generate",{count:+$("count").value,days:+$("days").value});await info()}catch(e){$("info").textContent=e.message}$("gen").disabled=false};
</script></html>"""

@app.get("/reseller", response_class=HTMLResponse)
def reseller_page():
    nonce = secrets.token_urlsafe(16)
    csp = f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'"
    return HTMLResponse(RESELLER_HTML.replace("__NONCE__", nonce), headers={"Content-Security-Policy": csp})

app.include_router(admin)
