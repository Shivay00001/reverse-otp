#!/usr/bin/env python3
"""Tests use SIMULATED webhook payloads only — no live WhatsApp involved."""
import hashlib, hmac, json, os, threading, time, unittest, urllib.request, urllib.error
os.environ["WHATSAPP_BUSINESS_NUMBER"] = "919999999999"   # test fixture, not a real business number
os.environ["WHATSAPP_APP_SECRET"] = "test-secret-fixture"
os.environ["WHATSAPP_VERIFY_TOKEN"] = "test-verify-token"
import app
from http.server import ThreadingHTTPServer

BASE = None

def req(method, path, body=None, headers=None):
    data = json.dumps(body).encode() if isinstance(body, dict) else body
    r = urllib.request.Request(BASE + path, data=data, method=method,
                               headers={"Content-Type": "application/json", **(headers or {})})
    try:
        with urllib.request.urlopen(r) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")

def webhook(sender, code, msg_id, secret="test-secret-fixture"):
    payload = {"entry": [{"changes": [{"value": {"messages": [
        {"from": sender, "id": msg_id, "text": {"body": f"Verify my number: {code}"}}]}}]}]}
    raw = json.dumps(payload).encode()
    sig = "sha256=" + hmac.new(secret.encode(), raw, hashlib.sha256).hexdigest()
    return req("POST", "/webhook/whatsapp", raw, {"X-Hub-Signature-256": sig})

def code_from_link(link):
    import urllib.parse
    return app.CODE_RE.search(urllib.parse.unquote(link)).group(0)

class ReverseOTPTest(unittest.TestCase):
    def start(self, phone):
        status, body = req("POST", "/verify/start", {"phone": phone})
        self.assertEqual(status, 200, body)
        return body["id"], code_from_link(body["wa_link"])

    def test_health_ready(self):
        status, body = req("GET", "/health")
        self.assertEqual((status, body["state"]), (200, "READY"))

    def test_happy_path(self):
        vid, code = self.start("+919876543210")
        status, body = webhook("919876543210", code, "wamid.happy1")
        self.assertEqual(body["outcomes"], ["verified"])
        _, st = req("GET", f"/verify/status/{vid}")
        self.assertEqual(st["status"], "verified")

    def test_wrong_sender(self):
        vid, code = self.start("+919876543211")
        _, body = webhook("919111111111", code, "wamid.wrong1")
        self.assertEqual(body["outcomes"], ["sender_mismatch"])
        _, st = req("GET", f"/verify/status/{vid}")
        self.assertEqual(st["status"], "pending")

    def test_expired(self):
        store = app.Store(":memory:")
        result, _ = store.start("919876543212", "127.0.0.1", now=time.time() - 400)
        outcome = store.redeem("919876543212", result["code"], "wamid.exp1")
        self.assertEqual(outcome, "expired")

    def test_reused_code_and_replay(self):
        vid, code = self.start("+919876543213")
        _, body = webhook("919876543213", code, "wamid.reuse1")
        self.assertEqual(body["outcomes"], ["verified"])
        _, body = webhook("919876543213", code, "wamid.reuse2")   # same code, new message
        self.assertEqual(body["outcomes"], ["already_used"])
        _, body = webhook("919876543213", code, "wamid.reuse1")   # replayed message id
        self.assertEqual(body["outcomes"], ["replay"])

    def test_bad_signature(self):
        vid, code = self.start("+919876543214")
        status, body = webhook("919876543214", code, "wamid.bad1", secret="wrong-secret")
        self.assertEqual(status, 401)
        _, st = req("GET", f"/verify/status/{vid}")
        self.assertEqual(st["status"], "pending")

    def test_rate_limit(self):
        for _ in range(app.RATE_LIMIT_PER_NUMBER):
            status, _ = req("POST", "/verify/start", {"phone": "+919876543215"})
            self.assertEqual(status, 200)
        status, body = req("POST", "/verify/start", {"phone": "+919876543215"})
        self.assertEqual((status, body["error"]), (429, "rate_limited"))

    def test_invalid_phone(self):
        status, _ = req("POST", "/verify/start", {"phone": "123"})
        self.assertEqual(status, 400)

if __name__ == "__main__":
    server = ThreadingHTTPServer(("127.0.0.1", 0), app.make_handler(app.Store(":memory:")))
    BASE = f"http://127.0.0.1:{server.server_address[1]}"
    threading.Thread(target=server.serve_forever, daemon=True).start()
    unittest.main(verbosity=2)
