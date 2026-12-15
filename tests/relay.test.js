const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const http = require("node:http");
const os = require("node:os");
const path = require("node:path");
const { WebhookRelay, verifySignature, createRelayServer } = require("../src");

function createReceiver(handler) {
  return new Promise((resolve) => {
    const srv = http.createServer((req, res) => {
      let raw = "";
      req.on("data", (c) => (raw += c.toString()));
      req.on("end", () => handler(req, raw, res));
    });
    srv.listen(0, "127.0.0.1", () => {
      const { port } = srv.address();
      resolve({
        url: `http://127.0.0.1:${port}/hook`,
        close: () => new Promise((r) => srv.close(() => r()))
      });
    });
  });
}

test("signs outbound webhooks with HMAC-SHA256 and filters subscribed event types", async () => {
  const received = [];
  const secret = "whsec_test_secret_123";

  const receiver = await createReceiver((req, rawBody, res) => {
    const validSig = verifySignature(secret, req.headers["x-webhook-signature"], rawBody);
    received.push({
      event: req.headers["x-webhook-event"],
      validSig,
      body: JSON.parse(rawBody)
    });
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ ok: true }));
  });

  const relay = new WebhookRelay();
  relay.registerEndpoint({
    id: "orders-hook",
    url: receiver.url,
    secret,
    events: ["order.created"]
  });

  try {
    // Unsubscribed event is ignored
    const ignored = await relay.dispatch("user.deleted", { userId: "u1" });
    assert.equal(ignored.length, 0);

    // Subscribed event is delivered with valid HMAC signature
    const delivered = await relay.dispatch("order.created", { orderId: 9001, total: 49.99 });
    assert.equal(delivered.length, 1);
    assert.equal(delivered[0].status, "DELIVERED");
    assert.equal(received.length, 1);
    assert.equal(received[0].validSig, true);
    assert.deepEqual(received[0].body.data, { orderId: 9001, total: 49.99 });
  } finally {
    await receiver.close();
  }
});

test("retries failing deliveries with exponential backoff, records FAILED status, persists state, and replays via HTTP API", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "nano-relay-"));
  const stateFile = path.join(tmpDir, "relay-state.json");

  let failMode = true;
  let attemptsSeen = 0;

  const receiver = await createReceiver((req, rawBody, res) => {
    attemptsSeen += 1;
    if (failMode) {
      res.writeHead(502);
      res.end("bad gateway");
      return;
    }
    res.writeHead(200);
    res.end("accepted");
  });

  const relay = new WebhookRelay({
    stateFile,
    defaultMaxRetries: 2,
    defaultBackoffMs: 15
  });
  const srv = createRelayServer(relay);
  const addr = await srv.listen(0);
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  try {
    const regRes = await (
      await fetch(`${baseUrl}/endpoints`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          id: "billing-hook",
          url: receiver.url,
          secret: "whsec_billing",
          maxRetries: 2,
          backoffMs: 15
        })
      })
    ).json();
    assert.equal(regRes.endpoint.id, "billing-hook");

    // Dispatch while receiver is returning 502 -> 1 initial + 2 retries = 3 attempts -> FAILED
    const dispRes = await (
      await fetch(`${baseUrl}/dispatch`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ event: "invoice.paid", data: { invoiceId: "inv_77" } })
      })
    ).json();
    assert.equal(dispRes.deliveries[0].status, "FAILED");
    assert.equal(dispRes.deliveries[0].attempts, 3);
    assert.equal(attemptsSeen, 3);

    const failedId = dispRes.deliveries[0].id;

    // Recover receiver and replay the failed delivery via HTTP API
    failMode = false;
    const replayRes = await (
      await fetch(`${baseUrl}/deliveries/${failedId}/replay`, { method: "POST" })
    ).json();
    assert.equal(replayRes.delivery.status, "DELIVERED");
    assert.equal(replayRes.delivery.replayOf, failedId);

    // Reload persisted state into fresh WebhookRelay instance
    const restored = new WebhookRelay({ stateFile });
    assert.equal(restored.endpoints.size, 1);
    assert.equal(restored.stats.succeeded, 1);
    assert.equal(restored.stats.failed, 1);
  } finally {
    await srv.close();
    await receiver.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
