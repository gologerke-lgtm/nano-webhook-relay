#!/usr/bin/env node
const { parseArgs } = require("node:util");
const { WebhookRelay } = require("../src/relay");

const { values } = parseArgs({
  options: {
    port: { type: "string", short: "p", default: "8090" },
    secret: { type: "string", short: "s", default: "default-webhook-secret" },
    "max-attempts": { type: "string", short: "m", default: "3" },
    backoff: { type: "string", short: "b", default: "250" },
    help: { type: "boolean", short: "h", default: false }
  }
});

if (values.help) {
  console.log(`Usage: nano-webhook [options]

Options:
  -p, --port <number>          HTTP control API port (default: 8090)
  -s, --secret <string>        Default HMAC-SHA256 signing secret
  -m, --max-attempts <count>   Max delivery attempts before DLQ (default: 3)
  -b, --backoff <ms>           Base exponential backoff in ms (default: 250)
  -h, --help                   Show this help message
`);
  process.exit(0);
}

const relay = new WebhookRelay({
  port: Number(values.port),
  secret: values.secret,
  maxAttempts: Number(values["max-attempts"]),
  baseBackoffMs: Number(values.backoff)
});

relay.start().then((addr) => {
  console.log("nano-webhook-relay listening on http://127.0.0.1:" + addr.port);
});

process.on("SIGINT", async () => {
  await relay.stop();
  process.exit(0);
});
