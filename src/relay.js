const http = require("node:http");
const https = require("node:https");
const crypto = require("node:crypto");
const { URL } = require("node:url");

function signPayload(secret, timestamp, rawBody) {
  const base = timestamp + "." + rawBody;
  return "sha256=" + crypto.createHmac("sha256", secret).update(base).digest("hex");
}

function verifySignature(secret, timestamp, rawBody, signatureHeader) {
  if (!secret || !timestamp || !signatureHeader) return false;
  const expected = signPayload(secret, timestamp, rawBody);
  const a = Buffer.from(expected);
  const b = Buffer.from(String(signatureHeader));
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      try {
        const raw = Buffer.concat(chunks).toString("utf8").trim();
        resolve(raw ? JSON.parse(raw) : {});
      } catch (err) {
        reject(err);
      }
    });
    req.on("error", reject);
  });
}

function sendHttpPost(targetUrl, headers, body, timeoutMs) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(targetUrl);
    const transport = parsed.protocol === "https:" ? https : http;
    const req = transport.request({
      hostname: parsed.hostname,
      port: parsed.port || (parsed.protocol === "https:" ? 443 : 80),
      path: parsed.pathname + parsed.search,
      method: "POST",
      headers: {
        "content-type": "application/json",
        "content-length": Buffer.byteLength(body),
        ...headers
      },
      timeout: timeoutMs
    }, (res) => {
      res.resume();
      res.on("end", () => resolve({ statusCode: res.statusCode || 0 }));
    });
    req.on("timeout", () => req.destroy(new Error("Delivery timeout")));
    req.on("error", reject);
    req.write(body);
    req.end();
  });
}

class WebhookRelay {
  constructor(opts = {}) {
    this.port = Number(opts.port ?? 8090);
    this.secret = opts.secret || "default-webhook-secret";
    this.maxAttempts = Number(opts.maxAttempts ?? 3);
    this.baseBackoffMs = Number(opts.baseBackoffMs ?? 100);
    this.timeoutMs = Number(opts.timeoutMs ?? 5000);
    this.deliveries = new Map();
    this.dlq = [];
    this.stats = {
      enqueued: 0,
      delivered: 0,
      failed: 0,
      retries: 0
    };
    this.server = http.createServer((req, res) => this.#handleRequest(req, res));
  }

  enqueue({ url, event = "event.default", payload = {}, secret }) {
    if (!url) throw new Error("Target url is required");
    const id = crypto.randomUUID();
    const job = {
      id,
      url,
      event,
      payload,
      secret: secret || this.secret,
      status: "pending",
      attempts: 0,
      lastStatusCode: null,
      lastError: null,
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString()
    };
    this.deliveries.set(id, job);
    this.stats.enqueued += 1;
    this.#scheduleAttempt(job, 0);
    return job;
  }

  #scheduleAttempt(job, delayMs) {
    const timer = setTimeout(() => this.#attemptDelivery(job), delayMs);
    if (timer.unref) timer.unref();
  }

  async #attemptDelivery(job) {
    job.attempts += 1;
    job.status = "delivering";
    job.updatedAt = new Date().toISOString();

    const timestamp = String(Math.floor(Date.now() / 1000));
    const rawBody = JSON.stringify({
      id: job.id,
      event: job.event,
      createdAt: job.createdAt,
      data: job.payload
    });
    const signature = signPayload(job.secret, timestamp, rawBody);

    try {
      const res = await sendHttpPost(job.url, {
        "x-webhook-id": job.id,
        "x-webhook-event": job.event,
        "x-webhook-timestamp": timestamp,
        "x-webhook-signature": signature
      }, rawBody, this.timeoutMs);

      job.lastStatusCode = res.statusCode;
      if (res.statusCode >= 200 && res.statusCode < 300) {
        job.status = "delivered";
        job.lastError = null;
        job.updatedAt = new Date().toISOString();
        this.stats.delivered += 1;
        return;
      }
      throw new Error("HTTP " + res.statusCode);
    } catch (err) {
      job.lastError = err.message;
      job.updatedAt = new Date().toISOString();

      if (job.attempts < this.maxAttempts) {
        this.stats.retries += 1;
        job.status = "retrying";
        const backoff = this.baseBackoffMs * Math.pow(2, job.attempts - 1);
        this.#scheduleAttempt(job, backoff);
      } else {
        job.status = "dead";
        this.stats.failed += 1;
        this.dlq.push({ ...job });
      }
    }
  }

  replayDlq() {
    const items = this.dlq.splice(0, this.dlq.length);
    for (const item of items) {
      const job = this.deliveries.get(item.id);
      if (job) {
        job.attempts = 0;
        job.status = "pending";
        job.lastError = null;
        this.#scheduleAttempt(job, 0);
      }
    }
    return items.length;
  }

  getStats() {
    return {
      stats: { ...this.stats },
      dlqSize: this.dlq.length,
      totalTracked: this.deliveries.size
    };
  }

  async #handleRequest(req, res) {
    if (req.url === "/health" && req.method === "GET") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ status: "ok", ...this.getStats() }));
      return;
    }

    if (req.url === "/webhooks" && req.method === "POST") {
      try {
        const body = await readJsonBody(req);
        const job = this.enqueue(body);
        res.writeHead(202, { "content-type": "application/json" });
        res.end(JSON.stringify({ id: job.id, status: job.status }));
      } catch (err) {
        res.writeHead(400, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: err.message }));
      }
      return;
    }

    if (req.url && req.url.startsWith("/webhooks/") && req.method === "GET") {
      const id = req.url.slice("/webhooks/".length);
      const job = this.deliveries.get(id);
      if (!job) {
        res.writeHead(404, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: "Delivery not found" }));
        return;
      }
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify(job));
      return;
    }

    if (req.url === "/dlq" && req.method === "GET") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ count: this.dlq.length, items: this.dlq }));
      return;
    }

    if (req.url === "/dlq/replay" && req.method === "POST") {
      const replayed = this.replayDlq();
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ replayed }));
      return;
    }

    res.writeHead(404, { "content-type": "application/json" });
    res.end(JSON.stringify({ error: "Not found" }));
  }

  start() {
    return new Promise((resolve) => {
      this.server.listen(this.port, () => resolve(this.server.address()));
    });
  }

  stop() {
    return new Promise((resolve) => {
      this.server.closeAllConnections?.();
      this.server.close(() => resolve());
    });
  }
}

module.exports = { WebhookRelay, signPayload, verifySignature };
