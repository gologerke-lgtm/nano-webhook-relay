# nano-webhook-relay

Zero-dependency Node.js **Webhook Inspector, HMAC-SHA256 Verifier & Replay Server** with a real-time Server-Sent Events (SSE) web UI, one-click cURL command export, and persistent JSON disk history.

## Features
- **Zero Dependencies**: Built exclusively on Node.js built-in modules (`node:http`, `node:crypto`, `node:fs`).
- **Real-Time SSE Dashboard**: Live feed of incoming `POST`/`GET`/`PUT` requests to `/hook/*` with collapsible request headers.
- **HMAC-SHA256 Verification**: Automatically validates `X-Hub-Signature-256` and `X-Webhook-Signature` headers using timing-safe comparison.
- **One-Click Replay & cURL Export**: Forward any captured webhook to a local target endpoint or copy a ready-to-run `curl` command.
- **Persistent History**: Save captured events to disk with `--store` or `WEBHOOK_STORE`.

## Quick Start
```bash
node src/server.js --port 4300 --secret dev_secret_123 --store ./data/events.json

