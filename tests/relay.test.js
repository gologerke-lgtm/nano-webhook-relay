const test = require("node:test");
const assert = require("node:assert/strict");
const http = require("node:http");
const { execFile } = require("node:child_process");
const { promisify } = require("node:util");
const { WebhookRelay, verifySignature } = require("../src/relay");

const execFileAsync = promisify(execFile);
const wait = (ms) => new Promise((r) => setTimeout(r, ms));

test("WebhookRelay signs payloads with HMAC-SHA256 and delivers successfully", async () => {
  let receivedHeaders = null;
  let receivedRaw = "";

  const receiver = http.createServer((req, res) => {
    receivedHeaders = req.headers;
    req.on("data", (c) => { receivedRaw += c; });
    req.on("end", () => {
      res.writeHead(200);
      res.end("ok");
    });
  });
  await new Promise((r) => receiver.listen(0, r));
  const rxPort = receiver.address().port;

  const relay = new WebhookRelay({ port: 0, secret: "top-secret", baseBackoffMs: 20 });
  const relayAddr = await relay.start();
  const base = "http://127.0.0.1:" + relayAddr.port;

  const postRes = await fetch(base + "/webhooks", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      url: "http://127.0.0.1:" + rxPort + "/hook",
      event: "order.created",
      payload: { orderId: 42 }
    })
  });
  assert.equal(postRes.status, 202);
  const { id } = await postRes.json();

  await wait(80);
  assert.ok(receivedHeaders);
  const valid = verifySignature(
    "top-secret",
    receivedHeaders["x-webhook-timestamp"],
    receivedRaw,
    receivedHeaders["x-webhook-signature"]
  );
  assert.equal(valid, true);

  const statusRes = await fetch(base + "/webhooks/" + id);
  const job = await statusRes.json();
  assert.equal(job.status, "delivered");
  assert.equal(job.attempts, 1);

  await relay.stop();
  receiver.closeAllConnections();
  await new Promise((r) => receiver.close(r));
});

test("WebhookRelay retries failed deliveries, moves to DLQ, and replays DLQ", async () => {
  let failMode = true;
  let hits = 0;

  const receiver = http.createServer((req, res) => {
    hits += 1;
    req.resume();
    req.on("end", () => {
      if (failMode) {
        res.writeHead(500);
        res.end("boom");
      } else {
        res.writeHead(200);
        res.end("recovered");
      }
    });
  });
  await new Promise((r) => receiver.listen(0, r));
  const rxPort = receiver.address().port;

  const relay = new WebhookRelay({ port: 0, maxAttempts: 2, baseBackoffMs: 25 });
  const relayAddr = await relay.start();
  const base = "http://127.0.0.1:" + relayAddr.port;

  await fetch(base + "/webhooks", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      url: "http://127.0.0.1:" + rxPort + "/hook",
      event: "invoice.paid",
      payload: { amount: 99 }
    })
  });

  await wait(120);
  assert.equal(hits, 2);

  const dlqRes = await fetch(base + "/dlq");
  const dlqData = await dlqRes.json();
  assert.equal(dlqData.count, 1);

  failMode = false;
  const replayRes = await fetch(base + "/dlq/replay", { method: "POST" });
  const replayData = await replayRes.json();
  assert.equal(replayData.replayed, 1);

  await wait(80);
  const healthRes = await fetch(base + "/health");
  const health = await healthRes.json();
  assert.equal(health.stats.delivered, 1);
  assert.equal(health.dlqSize, 0);

  await relay.stop();
  receiver.closeAllConnections();
  await new Promise((r) => receiver.close(r));
});

test("CLI --help exits 0 and prints usage", async () => {
  const { stdout } = await execFileAsync(process.execPath, ["bin/cli.js", "--help"], { encoding: "utf8" });
  assert.match(stdout, /Usage: nano-webhook/);
});
