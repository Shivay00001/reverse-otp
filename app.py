#!/usr/bin/env python3
"""Reverse OTP via WhatsApp — clean-room module (stdlib only).

Flow: user enters phone -> POST /verify/start returns a wa.me link with a
prefilled unique code -> user sends it from WhatsApp to the business number
-> Meta WhatsApp Cloud API webhook POST /webhook/whatsapp delivers sender
number + code -> match + expiry + single-use check -> phone verified.
Outbound SMS cost: zero. This proves control of the WhatsApp account for
that number, NOT SIM ownership.

Config (env only, never hardcode):
  WHATSAPP_BUSINESS_NUMBER  business number, digits with country code
  WHATSAPP_APP_SECRET       Meta app secret for X-Hub-Signature-256 HMAC
  WHATSAPP_VERIFY_TOKEN     webhook GET verification token (Meta handshake)
  REVERSE_OTP_DB            sqlite path (default ./reverse_otp.db)
  REVERSE_OTP_PEPPER        optional extra secret mixed into code hashes

Without the WhatsApp config the service honestly reports NEEDS-CONFIG
(/health) and refuses webhook/start with 503 — it never fakes a success.
"""
import hashlib, hmac, json, os, re, secrets, sqlite3, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import quote, urlparse, parse_qs

CODE_TTL_SECONDS = 300          # 5-minute expiry
RATE_LIMIT_PER_NUMBER = 3       # starts per window
RATE_LIMIT_PER_IP = 10
RATE_WINDOW_SECONDS = 600
PHONE_RE = re.compile(r"^\+?[1-9]\d{9,14}$")
CODE_RE = re.compile(r"VQ-([A-Z2-9]{6})")

SCHEMA = """
CREATE TABLE IF NOT EXISTS verifications(
  id TEXT PRIMARY KEY, phone TEXT NOT NULL, code_hash TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending', created_at REAL NOT NULL,
  expires_at REAL NOT NULL, verified_at REAL, used INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS start_attempts(
  phone TEXT NOT NULL, ip TEXT NOT NULL, ts REAL NOT NULL);
CREATE TABLE IF NOT EXISTS seen_messages(message_id TEXT PRIMARY KEY, ts REAL NOT NULL);
"""


def normalize_phone(raw):
    p = re.sub(r"[\s\-()]", "", str(raw or ""))
    if not PHONE_RE.match(p):
        return None
    return p.lstrip("+")


class Store:
    def __init__(self, path):
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.executescript(SCHEMA)
        self.db.commit()

    def _hash(self, vid, code):
        pepper = os.environ.get("REVERSE_OTP_PEPPER", "")
        return hashlib.sha256(f"{vid}:{code}:{pepper}".encode()).hexdigest()

    def rate_limited(self, phone, ip, now):
        since = now - RATE_WINDOW_SECONDS
        n_phone = self.db.execute(
            "SELECT COUNT(*) FROM start_attempts WHERE phone=? AND ts>?", (phone, since)).fetchone()[0]
        n_ip = self.db.execute(
            "SELECT COUNT(*) FROM start_attempts WHERE ip=? AND ts>?", (ip, since)).fetchone()[0]
        return n_phone >= RATE_LIMIT_PER_NUMBER or n_ip >= RATE_LIMIT_PER_IP

    def start(self, phone, ip, now=None):
        now = now or time.time()
        if self.rate_limited(phone, ip, now):
            return None, "rate_limited"
        self.db.execute("INSERT INTO start_attempts VALUES(?,?,?)", (phone, ip, now))
        vid = secrets.token_urlsafe(16)
        code = "VQ-" + "".join(secrets.choice("ABCDEFGHJKMNPQRSTUVWXYZ23456789") for _ in range(6))
        self.db.execute(
            "INSERT INTO verifications(id,phone,code_hash,created_at,expires_at) VALUES(?,?,?,?,?)",
            (vid, phone, self._hash(vid, code), now, now + CODE_TTL_SECONDS))
        self.db.commit()
        return {"id": vid, "code": code, "expires_at": now + CODE_TTL_SECONDS}, None

    def status(self, vid, now=None):
        now = now or time.time()
        row = self.db.execute(
            "SELECT phone,status,expires_at FROM verifications WHERE id=?", (vid,)).fetchone()
        if not row:
            return None
        phone, status, expires = row
        if status == "pending" and now > expires:
            status = "expired"
            self.db.execute("UPDATE verifications SET status='expired' WHERE id=?", (vid,))
            self.db.commit()
        return {"id": vid, "phone": phone, "status": status, "expires_at": expires}

    def redeem(self, sender, code, message_id, now=None):
        """Match sender+code, enforce expiry + single-use + replay guard."""
        now = now or time.time()
        if message_id:
            seen = self.db.execute(
                "SELECT 1 FROM seen_messages WHERE message_id=?", (message_id,)).fetchone()
            if seen:
                return "replay"
            self.db.execute("INSERT INTO seen_messages VALUES(?,?)", (message_id, now))
            self.db.commit()
        rows = self.db.execute(
            "SELECT id,phone,code_hash,status,expires_at,used FROM verifications "
            "WHERE status='pending' ORDER BY created_at DESC LIMIT 50").fetchall()
        for vid, phone, code_hash, status, expires, used in rows:
            if not hmac.compare_digest(code_hash, self._hash(vid, code)):
                continue
            if used:
                return "already_used"
            if now > expires:
                self.db.execute("UPDATE verifications SET status='expired' WHERE id=?", (vid,))
                self.db.commit()
                return "expired"
            if not hmac.compare_digest(phone, sender):
                return "sender_mismatch"
            self.db.execute(
                "UPDATE verifications SET status='verified',used=1,verified_at=? WHERE id=?",
                (now, vid))
            self.db.commit()
            return "verified"
        # Code matched nothing pending: check if it was already redeemed.
        rows = self.db.execute(
            "SELECT id,used FROM verifications WHERE used=1 ORDER BY created_at DESC LIMIT 50").fetchall()
        for vid, used in rows:
            if hmac.compare_digest(self._hash(vid, code),
                                   self.db.execute("SELECT code_hash FROM verifications WHERE id=?",
                                                   (vid,)).fetchone()[0]):
                return "already_used"
        return "no_match"


def config_state():
    missing = [k for k in ("WHATSAPP_BUSINESS_NUMBER", "WHATSAPP_APP_SECRET")
               if not os.environ.get(k)]
    return missing


def verify_signature(raw_body, header, secret):
    if not header or not header.startswith("sha256=") or not secret:
        return False
    expected = hmac.new(secret.encode(), raw_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, header[len("sha256="):])


def make_handler(store):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _json(self, code, obj):
            body = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            parsed = urlparse(self.path)
            if parsed.path == "/health":
                missing = config_state()
                return self._json(200, {"ok": True, "service": "reverse-otp",
                                        "state": "NEEDS-CONFIG" if missing else "READY",
                                        "missing_config": missing})
            if parsed.path == "/webhook/whatsapp":  # Meta handshake
                q = parse_qs(parsed.query)
                token = os.environ.get("WHATSAPP_VERIFY_TOKEN", "")
                if token and q.get("hub.mode") == ["subscribe"] and \
                        hmac.compare_digest(q.get("hub.verify_token", [""])[0], token):
                    body = q.get("hub.challenge", [""])[0].encode()
                    self.send_response(200); self.send_header("Content-Length", str(len(body)))
                    self.end_headers(); self.wfile.write(body); return
                return self._json(403, {"error": "verify_token_mismatch"})
            if parsed.path.startswith("/verify/status/"):
                result = store.status(parsed.path.rsplit("/", 1)[-1])
                return self._json(200, result) if result else self._json(404, {"error": "not_found"})
            return self._json(404, {"error": "not_found"})

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b""
            if self.path == "/verify/start":
                missing = config_state()
                if missing:
                    return self._json(503, {"error": "NEEDS-CONFIG", "missing_config": missing})
                try:
                    phone = normalize_phone(json.loads(raw or b"{}").get("phone"))
                except Exception:
                    phone = None
                if not phone:
                    return self._json(400, {"error": "invalid_phone_e164_required"})
                result, err = store.start(phone, self.client_address[0])
                if err:
                    return self._json(429, {"error": err})
                biz = normalize_phone(os.environ["WHATSAPP_BUSINESS_NUMBER"])
                text = quote(f"Verify my number: {result['code']}")
                return self._json(200, {"id": result["id"], "status": "pending",
                                        "expires_at": result["expires_at"],
                                        "wa_link": f"https://wa.me/{biz}?text={text}"})
            if self.path == "/webhook/whatsapp":
                secret = os.environ.get("WHATSAPP_APP_SECRET", "")
                if not secret:
                    return self._json(503, {"error": "NEEDS-CONFIG"})
                if not verify_signature(raw, self.headers.get("X-Hub-Signature-256"), secret):
                    return self._json(401, {"error": "bad_signature"})
                try:
                    payload = json.loads(raw or b"{}")
                except Exception:
                    return self._json(400, {"error": "bad_json"})
                outcomes = []
                for entry in payload.get("entry", []):
                    for change in entry.get("changes", []):
                        for msg in change.get("value", {}).get("messages", []):
                            sender = normalize_phone(msg.get("from"))
                            body = (msg.get("text") or {}).get("body", "")
                            m = CODE_RE.search(body or "")
                            if sender and m:
                                outcomes.append(store.redeem(sender, "VQ-" + m.group(1),
                                                             msg.get("id")))
                return self._json(200, {"received": True, "outcomes": outcomes})
            return self._json(404, {"error": "not_found"})
    return Handler


if __name__ == "__main__":
    store = Store(os.environ.get("REVERSE_OTP_DB", "reverse_otp.db"))
    port = int(os.environ.get("PORT", "8787"))
    print(f"reverse-otp on :{port} state={'NEEDS-CONFIG' if config_state() else 'READY'}")
    ThreadingHTTPServer(("0.0.0.0", port), make_handler(store)).serve_forever()
