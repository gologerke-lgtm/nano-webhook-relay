#!/usr/bin/env node
const http = require("node:http");
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");

function verifyHmac(payload, secret, signatureHeader) {
  if (!secret || !signatureHeader) return null;
  const expected = "sha256=" + crypto.createHmac("sha256", secret).update(payload).digest("hex");
  const a = Buffer.from(expected);
  const b = Buffer.from(String(signatureHeader));
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function createRelayServer(options = {}) {
  const maxHistory = options.maxHistory || 50;
  const secret = options.secret !== undefined ? options.secret : (process.env.WEBHOOK_SECRET || "");
  const storeFile = options.storeFile !== undefined ? options.storeFile : (process.env.WEBHOOK_STORE || "");

  let events = [];
  if (storeFile && fs.existsSync(storeFile)) {
    try {
      const loaded = JSON.parse(fs.readFileSync(storeFile, "utf8"));
      if (Array.isArray(loaded)) events = loaded.slice(0, maxHistory);
    } catch {}
  }

  function persist() {
    if (!storeFile) return;
    fs.mkdirSync(path.dirname(path.resolve(storeFile)), { recursive: true });
    fs.writeFileSync(storeFile, JSON.stringify(events, null, 2));
  }

  const sseClients = new Set();

  function broadcast(event) {
    const data = `data: ${JSON.stringify(event)}\n\n`;
    for (const res of sseClients) res.write(data);
  }

  const html = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Nano Webhook Relay</title>
  <style>
    :root { --bg: #0f172a; --card: #1e293b; --accent: #38bdf8; --ok: #10b981; --bad: #ef4444; --text: #f8fafc; --muted: #94a3b8; }
    * { box-sizing: border-box; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
    body { margin: 0; background: var(--bg); color: var(--text); padding: 20px; max-width: 960px; margin-inline: auto; }
    header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 18px; flex-wrap: wrap; gap: 10px; }
    h1 { margin: 0; font-size: 1.25rem; color: var(--accent); }
    .bar { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 16px; }
    input, button { padding: 9px 12px; border-radius: 8px; border: 1px solid #334155; background: var(--card); color: var(--text); font-size: 0.85rem; }
    input { flex: 1; min-width: 240px; }
    button { background: var(--accent); color: #082f49; font-weight: 700; border: none; cursor: pointer; }
    button.sec { background: #334155; color: var(--text); }
    button.mini { padding: 4px 8px; font-size: 0.75rem; margin-left: 6px; }
    .card { background: var(--card); border: 1px solid #334155; border-radius: 12px; padding: 14px; margin-bottom: 12px; }
    .meta { display: flex; justify-content: space-between; align-items: center; font-size: 0.8rem; color: var(--muted); margin-bottom: 8px; flex-wrap: wrap; gap: 8px; }
    .badge { padding: 2px 8px; border-radius: 6px; font-weight: 700; font-size: 0.72rem; background: #0c4a6e; color: #7dd3fc; }
    .badge.ok { background: #064e3b; color: #6ee7b7; }
    .badge.bad { background: #7f1d1d; color: #fca5a5; }
    details { margin-bottom: 8px; }
    summary { cursor: pointer; font-size: 0.78rem; color: var(--accent); user-select: none; margin-bottom: 6px; }
    pre { margin: 0; background: #020617; padding: 12px; border-radius: 8px; overflow-x: auto; font-size: 0.8rem; color: #e2e8f0; }
  </style>
</head>
<body>
  <header>
    <h1>Nano Webhook Relay</h1>
    <span id="endpoint" style="font-size:0.82rem;color:var(--muted);">POST to /hook/*</span>
  </header>
  <div class="bar">
    <input id="replayUrl" placeholder="Forward/Replay Target URL (e.g., http://localhost:3000/callback)" />
    <button onclick="sendSample()">Send Test Webhook</button>
    <button class="sec" onclick="clearAll()">Clear</button>
  </div>
  <div id="feed"></div>
  <script>
    const feed = document.getElementById("feed");
    const store = new Map();
    document.getElementById("endpoint").textContent = "Ingest URL: " + location.origin + "/hook/test";

    function escapeHtml(s) {
      return String(s).replace(/[&<>]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;' }[c]));
    }

    function shQuote(str) {
      return "'" + String(str).split("'").join("'\\''") + "'";
    }

    function buildCurl(ev) {
      const skip = new Set(["host", "connection", "content-length"]);
      const hdrs = Object.entries(ev.headers || {})
        .filter(([k]) => !skip.has(k.toLowerCase()))
        .map(([k, v]) => "-H " + shQuote(k + ": " + v))
        .join(" \\\\\n  ");
      const target = document.getElementById("replayUrl").value.trim() || (location.origin + ev.path);
      const bodyPart = (!["GET", "HEAD"].includes(ev.method) && ev.body)
        ? " \\\\\n  -d " + shQuote(ev.body)
        : "";
      return "curl -X " + ev.method + " " + shQuote(target) + (hdrs ? " \\\\\n  " + hdrs : "") + bodyPart;
    }

    async function copyCurl(id, btn) {
      const ev = store.get(id);
      if (!ev) return;
      const cmd = buildCurl(ev);
      try {
        await navigator.clipboard.writeText(cmd);
        const old = btn.textContent;
        btn.textContent = "Copied!";
        setTimeout(() => (btn.textContent = old), 1400);
      } catch {
        prompt("Copy cURL command:", cmd);
      }
    }

    function renderItem(ev) {
      if (store.has(ev.id)) return;
      store.set(ev.id, ev);
      const div = document.createElement("div");
      div.className = "card";
      const hmacBadge = ev.hmacValid === true ? '<span class="badge ok">HMAC VALID</span>'
        : ev.hmacValid === false ? '<span class="badge bad">HMAC INVALID</span>' : '';
      const headerCount = Object.keys(ev.headers || {}).length;
      const headersJson = escapeHtml(JSON.stringify(ev.headers || {}, null, 2));
      div.innerHTML =
        '<div class="meta">' +
          '<div><span class="badge">' + escapeHtml(ev.method) + '</span> <strong>' + escapeHtml(ev.path) + '</strong> ' + hmacBadge + '</div>' +
          '<div>' + escapeHtml(ev.timestamp) +
            '<button class="sec mini" onclick=\'copyCurl(' + JSON.stringify(ev.id) + ', this)\'>Copy cURL</button>' +
            '<button class="sec mini" onclick=\'replay(' + JSON.stringify(ev.id) + ')\'>Replay</button>' +
          '</div>' +
        '</div>' +
        '<details><summary>Request Headers (' + headerCount + ')</summary><pre>' + headersJson + '</pre></details>' +
        '<pre>' + escapeHtml(ev.body || "(empty body)") + '</pre>';
      feed.prepend(div);
    }

    fetch("/api/events").then(r => r.json()).then(list => list.slice().reverse().forEach(renderItem));
    const es = new EventSource("/api/stream");
    es.onmessage = e => renderItem(JSON.parse(e.data));

    async function sendSample() {
      await fetch("/hook/mpesa-callback", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Source": "dashboard-sample" },
        body: JSON.stringify({ TransactionType: "Pay Bill", TransID: "TJ89X12K9P", TransAmount: "1500.00", BillRefNumber: "INV-104" }, null, 2)
      });
    }

    async function replay(id) {
      const target = document.getElementById("replayUrl").value.trim();
      if (!target) return alert("Enter a Replay Target URL first.");
      const res = await fetch("/api/replay", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ id, target }) });
      const out = await res.json();
      alert(out.ok ? "Replayed -> HTTP " + out.status : "Replay failed: " + out.error);
    }

    async function clearAll() {
      await fetch("/api/clear", { method: "POST" });
      store.clear();
      feed.innerHTML = "";
    }
  </script>
</body>
</html>`;

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url, `http://${req.headers.host || "localhost"}`);

    if (req.method === "GET" && url.pathname === "/") {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      return res.end(html);
    }

    if (req.method === "GET" && url.pathname === "/api/events") {
      res.writeHead(200, { "Content-Type": "application/json" });
      return res.end(JSON.stringify(events));
    }

    if (req.method === "GET" && url.pathname === "/api/stream") {
      res.writeHead(200, {
        "Content-Type": "text/event-stream",
        "Cache-Control": "no-cache",
        Connection: "keep-alive"
      });
      sseClients.add(res);
      req.on("close", () => sseClients.delete(res));
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/clear") {
      events.length = 0;
      persist();
      res.writeHead(200, { "Content-Type": "application/json" });
      return res.end(JSON.stringify({ ok: true }));
    }

    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const rawBody = Buffer.concat(chunks).toString("utf8");

    if (req.method === "POST" && url.pathname === "/api/replay") {
      try {
        const { id, target } = JSON.parse(rawBody);
        const found = events.find(e => e.id === id);
        if (!found) {
          res.writeHead(404, { "Content-Type": "application/json" });
          return res.end(JSON.stringify({ ok: false, error: "Event not found" }));
        }
        const fwd = await fetch(target, {
          method: found.method,
          headers: { "Content-Type": found.headers["content-type"] || "application/json", "X-Replayed-From": "nano-webhook-relay" },
          body: ["GET", "HEAD"].includes(found.method) ? undefined : found.body
        });
        res.writeHead(200, { "Content-Type": "application/json" });
        return res.end(JSON.stringify({ ok: true, status: fwd.status }));
      } catch (err) {
        res.writeHead(400, { "Content-Type": "application/json" });
        return res.end(JSON.stringify({ ok: false, error: err.message }));
      }
    }

    if (url.pathname.startsWith("/hook")) {
      const sig = req.headers["x-hub-signature-256"] || req.headers["x-webhook-signature"];
      const event = {
        id: crypto.randomUUID(),
        method: req.method,
        path: url.pathname + url.search,
        headers: req.headers,
        body: rawBody,
        hmacValid: verifyHmac(rawBody, secret, sig),
        timestamp: new Date().toISOString()
      };
      events.unshift(event);
      if (events.length > maxHistory) events.pop();
      persist();
      broadcast(event);
      res.writeHead(200, { "Content-Type": "application/json" });
      return res.end(JSON.stringify({ received: true, id: event.id, hmacValid: event.hmacValid }));
    }

    res.writeHead(404, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "Not found" }));
  });

  return { server, events };
}

function parseArgs(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--port" || a === "-p") out.port = Number(argv[++i]);
    else if (a === "--secret" || a === "-s") out.secret = argv[++i];
    else if (a === "--store" || a === "-f") out.storeFile = argv[++i];
    else if (a === "--max" || a === "-m") out.maxHistory = Number(argv[++i]);
  }
  return out;
}

if (require.main === module) {
  const cli = parseArgs(process.argv.slice(2));
  const port = cli.port || Number(process.env.PORT || 4300);
  const { server } = createRelayServer(cli);
  server.listen(port, () => console.log(`Nano Webhook Relay running on http://localhost:${port}`));
}

module.exports = { createRelayServer, verifyHmac };
