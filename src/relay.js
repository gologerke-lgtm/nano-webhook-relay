const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const { EventEmitter } = require("node:events");

function signPayload(secret, timestampSec, rawBody) {
  const signedData = `${timestampSec}.${rawBody}`;
  const sig = crypto.createHmac("sha256", String(secret)).update(signedData).digest("hex");
  return `t=${timestampSec},v1=${sig}`;
}

function verifySignature(secret, headerVal, rawBody, toleranceSec = 300) {
  if (!headerVal || !secret) return false;
  const parts = Object.fromEntries(
    String(headerVal)
      .split(",")
      .map((kv) => kv.split("="))
      .filter((pair) => pair.length === 2)
  );
  const ts = Number(parts.t);
  const v1 = parts.v1;
  if (!Number.isFinite(ts) || !v1) return false;

  const nowSec = Math.floor(Date.now() / 1000);
  if (toleranceSec > 0 && Math.abs(nowSec - ts) > toleranceSec) {
    return false;
  }

  const expected = crypto
    .createHmac("sha256", String(secret))
    .update(`${ts}.${rawBody}`)
    .digest("hex");

  const a = Buffer.from(v1, "utf8");
  const b = Buffer.from(expected, "utf8");
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

class WebhookRelay extends EventEmitter {
  constructor(options = {}) {
    super();
    this.stateFile = options.stateFile || null;
    this.defaultMaxRetries = options.defaultMaxRetries ?? 3;
    this.defaultBackoffMs = options.defaultBackoffMs ?? 200;
    this.requestTimeoutMs = options.requestTimeoutMs ?? 5000;
    this.maxDeliveries = options.maxDeliveries || 200;

    this.endpoints = new Map(); // id -> endpointConfig
    this.deliveries = []; // recent delivery records
    this.stats = {
      dispatched: 0,
      succeeded: 0,
      failed: 0,
      retries: 0
    };

    if (this.stateFile && fs.existsSync(this.stateFile)) {
      this._loadState();
    }
  }

  _saveState() {
    if (!this.stateFile) return;
    fs.mkdirSync(path.dirname(this.stateFile), { recursive: true });
    const payload = {
      updatedAt: new Date().toISOString(),
      stats: this.stats,
      endpoints: Array.from(this.endpoints.values()),
      deliveries: this.deliveries.slice(0, this.maxDeliveries)
    };
    const tmp = `${this.stateFile}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(payload, null, 2) + "\n", "utf8");
    fs.renameSync(tmp, this.stateFile);
  }

  _loadState() {
    try {
      const raw = JSON.parse(fs.readFileSync(this.stateFile, "utf8"));
      if (raw.stats) this.stats = { ...this.stats, ...raw.stats };
      if (Array.isArray(raw.endpoints)) {
        for (const ep of raw.endpoints) {
          this.endpoints.set(ep.id, ep);
        }
      }
      if (Array.isArray(raw.deliveries)) {
        this.deliveries = raw.deliveries;
      }
    } catch {
      // Ignore invalid initial state
    }
  }

  registerEndpoint(spec) {
    if (!spec || !spec.url) throw new Error("Endpoint url is required");
    const parsedUrl = new URL(spec.url);
    if (parsedUrl.protocol !== "http:" && parsedUrl.protocol !== "https:") {
      throw new Error("Endpoint url must use http: or https:");
    }

    const id = spec.id || crypto.randomUUID();
    const existing = this.endpoints.get(id);
    const events = Array.isArray(spec.events) && spec.events.length > 0 ? spec.events.map(String) : ["*"];
    const endpoint = {
      id,
      url: spec.url,
      secret: spec.secret !== undefined ? String(spec.secret) : existing?.secret || `whsec_${crypto.randomBytes(16).toString("hex")}`,
      events,
      enabled: spec.enabled !== undefined ? Boolean(spec.enabled) : true,
      maxRetries: spec.maxRetries ?? this.defaultMaxRetries,
      backoffMs: spec.backoffMs ?? this.defaultBackoffMs,
      createdAt: existing?.createdAt || new Date().toISOString()
    };

    this.endpoints.set(id, endpoint);
    this._saveState();
    return endpoint;
  }

  removeEndpoint(id) {
    const removed = this.endpoints.delete(String(id));
    if (removed) this._saveState();
    return removed;
  }

  listEndpoints(maskSecret = true) {
    return Array.from(this.endpoints.values()).map((ep) => ({
      ...ep,
      secret: maskSecret && ep.secret ? `${ep.secret.slice(0, 8)}...` : ep.secret
    }));
  }

  _matchesEvent(endpoint, eventName) {
    if (!endpoint.enabled) return false;
    return endpoint.events.includes("*") || endpoint.events.includes(eventName);
  }

  async _deliverToEndpoint(endpoint, delivery) {
    const rawBody = JSON.stringify({
      id: delivery.id,
      event: delivery.event,
      createdAt: delivery.createdAt,
      data: delivery.payload
    });

    const maxAttempts = endpoint.maxRetries + 1;

    for (let attempt = 1; attempt <= maxAttempts; attempt++) {
      delivery.attempts = attempt;
      delivery.lastAttemptAt = new Date().toISOString();
      const tsSec = Math.floor(Date.now() / 1000);
      const signature = signPayload(endpoint.secret, tsSec, rawBody);

      try {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), this.requestTimeoutMs);
        const res = await fetch(endpoint.url, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "User-Agent": "nano-webhook-relay/1.0",
            "X-Webhook-Id": delivery.id,
            "X-Webhook-Event": delivery.event,
            "X-Webhook-Signature": signature
          },
          body: rawBody,
          signal: controller.signal
        });
        clearTimeout(timer);

        delivery.responseStatus = res.status;
        if (res.ok) {
          delivery.status = "DELIVERED";
          delivery.error = null;
          this.stats.succeeded += 1;
          this._saveState();
          this.emit("delivered", delivery);
          return delivery;
        }
        throw new Error(`HTTP ${res.status}`);
      } catch (err) {
        delivery.error = err?.name === "AbortError" ? `Timeout after ${this.requestTimeoutMs}ms` : err.message;
        if (attempt < maxAttempts) {
          this.stats.retries += 1;
          const delay = endpoint.backoffMs * Math.pow(2, attempt - 1);
          await new Promise((r) => setTimeout(r, delay));
        }
      }
    }

    delivery.status = "FAILED";
    this.stats.failed += 1;
    this._saveState();
    this.emit("failed", delivery);
    return delivery;
  }

  async dispatch(eventName, payload = {}) {
    const cleanEvent = String(eventName || "").trim();
    if (!cleanEvent) throw new Error("Event name is required");

    const targets = Array.from(this.endpoints.values()).filter((ep) => this._matchesEvent(ep, cleanEvent));
    const records = targets.map((ep) => {
      const delivery = {
        id: crypto.randomUUID(),
        endpointId: ep.id,
        url: ep.url,
        event: cleanEvent,
        payload,
        status: "PENDING",
        attempts: 0,
        responseStatus: null,
        error: null,
        createdAt: new Date().toISOString(),
        lastAttemptAt: null
      };
      this.deliveries.unshift(delivery);
      if (this.deliveries.length > this.maxDeliveries) {
        this.deliveries.length = this.maxDeliveries;
      }
      this.stats.dispatched += 1;
      return { ep, delivery };
    });

    this._saveState();
    const results = await Promise.all(records.map(({ ep, delivery }) => this._deliverToEndpoint(ep, delivery)));
    return results;
  }

  async replayDelivery(deliveryId) {
    const original = this.deliveries.find((d) => d.id === deliveryId);
    if (!original) throw new Error(`Delivery "${deliveryId}" not found`);
    const ep = this.endpoints.get(original.endpointId);
    if (!ep) throw new Error(`Endpoint "${original.endpointId}" no longer exists`);

    const replayRecord = {
      id: crypto.randomUUID(),
      replayOf: original.id,
      endpointId: ep.id,
      url: ep.url,
      event: original.event,
      payload: original.payload,
      status: "PENDING",
      attempts: 0,
      responseStatus: null,
      error: null,
      createdAt: new Date().toISOString(),
      lastAttemptAt: null
    };
    this.deliveries.unshift(replayRecord);
    if (this.deliveries.length > this.maxDeliveries) {
      this.deliveries.length = this.maxDeliveries;
    }
    this.stats.dispatched += 1;
    return this._deliverToEndpoint(ep, replayRecord);
  }

  snapshot() {
    return {
      stats: { ...this.stats },
      endpointCount: this.endpoints.size,
      endpoints: this.listEndpoints(true),
      recentDeliveries: this.deliveries.slice(0, 20)
    };
  }
}

module.exports = { WebhookRelay, signPayload, verifySignature };
