# nano-webhook-relay

Zero-dependency outbound webhook dispatcher and relay server with HMAC-SHA256 payload signatures, event-type filtering, exponential retry backoff, dead-letter delivery logs, and one-click replay.

## Features

- **Zero external dependencies**: Built strictly on `node:crypto`, `node:http`, `node:fs`, `node:events`, and `node:url`.
- **HMAC-SHA256 Signatures (`X-Webhook-Signature`)**: Signs every outbound request with `t=<unixSec>,v1=<hmacHex>` and exports `verifySignature()` with timing-safe comparison and replay-window validation.
- **Exponential Retry Backoff & Replay API**: Automatically retries `5xx`/network errors with exponential backoff, persists delivery logs atomically to disk, and supports `POST /deliveries/:id/replay`.
- **HTTP Control API (`--port 8160`)**: Register endpoints (`POST /endpoints`), dispatch events (`POST /dispatch`), inspect failed deliveries (`GET /deliveries?status=FAILED`), and monitor stats (`GET /stats`).

## Quick Start

```bash
# Start webhook relay on :8160 with persistent state and an initial target endpoint
node bin/cli.js --port 8160 --state-file ./relay-state.json --endpoint "https://example.com|whsec_demo|order.created"

# Dispatch an event to matching subscribers
curl -X POST http://127.0.0 \
  -H "Content-Type: application/json" \
  -d '{"event":"order.created","data":{"orderId":101}}'

# Run unit and integration tests
npm test
