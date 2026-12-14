# nano-webhook-relay

Zero-dependency HMAC-SHA256 signed webhook delivery relay with exponential backoff retries and dead-letter queue (DLQ) replay.

## Features
- **HMAC-SHA256 Signatures**: Signs every payload with `x-webhook-timestamp` and `x-webhook-signature` (`sha256=...`) using timing-safe comparison helpers.
- **Exponential Backoff Retries**: Automatically retries non-2xx responses and network timeouts up to `--max-attempts`.
- **Dead-Letter Queue (DLQ)**: Captures exhausted deliveries at `GET /dlq` and replays them on demand via `POST /dlq/replay`.
- **Zero Dependencies**: Built exclusively on Node.js built-in modules (`node:http`, `node:https`, `node:crypto`).

## Usage
```bash
node bin/cli.js --port 8090 --secret my-signing-secret --max-attempts 3
```

## Testing
```bash
npm test
```
