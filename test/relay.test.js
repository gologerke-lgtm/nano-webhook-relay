const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { createRelayServer, verifyHmac } = require("../src/server");

test("verifyHmac validates SHA-256 webhook signatures", () => {
  const payload = JSON.stringify({ event: "payment.success", amount: 500 });
  const secret = "top_secret_key";
  const validSig = "sha256=" + crypto.createHmac("sha256", secret).update(payload).digest("hex");

  assert.equal(verifyHmac(payload, secret, validSig), true);
  assert.equal(verifyHmac(payload, secret, "sha256=deadbeef"), false);
});

test("server captures incoming webhooks, persists to disk, and restores on restart", async () => {
  const tmpStore = path.join(os.tmpdir(), `relay-test-${Date.now()}.json`);
  const { server } = createRelayServer({ secret: "my_secret", storeFile: tmpStore });
  await new Promise(r => server.listen(0, r));
  const port = server.address().port;
  const base = `http://127.0.0.1:${port}`;

  try {
    const body = JSON.stringify({ hello: "world" });
    const sig = "sha256=" + crypto.createHmac("sha256", "my_secret").update(body).digest("hex");

    const postRes = await fetch(`${base}/hook/orders`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Hub-Signature-256": sig },
      body
    });
    const postJson = await postRes.json();
    assert.equal(postRes.status, 200);
    assert.equal(postJson.received, true);
    assert.equal(postJson.hmacValid, true);
  } finally {
    server.close();
  }

  const { server: server2, events: restored } = createRelayServer({ storeFile: tmpStore });
  assert.equal(restored.length, 1);
  assert.equal(restored[0].path, "/hook/orders");
  server2.close();
  fs.rmSync(tmpStore, { force: true });
});
