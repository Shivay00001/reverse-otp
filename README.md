# Reverse OTP

**Verify a phone number by making the user send YOU a WhatsApp code — zero outbound SMS cost.**

![License: MIT](https://img.shields.io/badge/license-MIT-green)
![Python](https://img.shields.io/badge/python-3.9%2B-blue)
![Dependencies](https://img.shields.io/badge/dependencies-none%20(stdlib%20only)-brightgreen)
![Tests](https://img.shields.io/badge/tests-8%2F8%20passing-brightgreen)

Normal OTP: you pay an SMS provider to send a code, the user types it back.
Reverse OTP flips it: the user taps a `wa.me` link with a prefilled unique
code, sends it from their own WhatsApp to your business number, and Meta's
WhatsApp Cloud API webhook tells you who sent what. Match = verified.
Your outbound messaging cost is zero, and there is no SMS to intercept,
delay, or pay for per attempt.

## Quickstart (under 5 minutes)

No dependencies. Python 3.9+ standard library only.

```bash
git clone https://github.com/Shivay00001/reverse-otp.git
cd reverse-otp
python3 test_app.py        # 8 tests, simulated webhook payloads

WHATSAPP_BUSINESS_NUMBER=91XXXXXXXXXX \
WHATSAPP_APP_SECRET=<your-meta-app-secret> \
WHATSAPP_VERIFY_TOKEN=<your-verify-token> \
python3 app.py             # listens on :8787
```

Then point your Meta app's webhook at `https://your-host/webhook/whatsapp`
and subscribe to `messages`.

## How it works

```
User enters phone
  → POST /verify/start            returns wa.me link with prefilled code VQ-XXXXXX
  → user taps, sends from WhatsApp to your business number
  → Meta webhook POST /webhook/whatsapp   (HMAC signature verified)
  → code hash + sender + expiry + single-use checked
  → GET /verify/status/:id        → verified
```

## Endpoints

| Method | Path | Purpose |
|---|---|---|
| POST | `/verify/start` | Start verification, returns wa.me deep link |
| GET | `/verify/status/:id` | Poll verification status |
| GET/POST | `/webhook/whatsapp` | Meta webhook handshake + message delivery |
| GET | `/health` | `READY` or honest `NEEDS-CONFIG` |

## Security, done properly

- Codes are stored **hashed** (SHA-256 + optional pepper), never plaintext
- **5-minute expiry**, **single-use**, replayed message IDs rejected
- Webhook payloads verified with **HMAC-SHA256** (`X-Hub-Signature-256`),
  constant-time comparison
- Rate limits per phone number and per IP
- Secrets come from environment variables only — nothing hardcoded
- Without config the service reports `NEEDS-CONFIG` and refuses with 503.
  It never fakes a successful verification.

## Honest limits — read this

This proves the user **controls the WhatsApp account** for that number.
It does **not** prove SIM ownership, and it is not a replacement for
KYC-grade verification. WhatsApp accounts can exist on numbers the user
no longer holds as a SIM, and a determined attacker with account access
passes. Use it where "this person can message me from this number" is the
actual question — lead verification, order confirmation, booking checks,
spam-resistant signup — not where legal identity is required.

You also need a WhatsApp Business (WABA) number on Meta's Cloud API
(directly or via a provider) and a public HTTPS webhook URL. That setup
is Meta's, and it is the slowest part.

## Why I built it

I build AI agents and free tools for small businesses in India, where every
rupee of per-message SMS cost matters and customers already live on
WhatsApp. This is the verification module from that stack, cleaned up and
open-sourced. More at [visionquantech.com](https://visionquantech.com).

## License

MIT. Issues and PRs welcome — especially provider adapters and a small
demo frontend.
