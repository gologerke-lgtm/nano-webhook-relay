const http = require("node:http");
const { URL } = require("node:url");

function readJson(req) {
  return new Promise((resolve, reject) => {
    let raw = "";
    req.on("data", (c) => {
      raw += c.toString();
      if (raw.length > 1024 * 1024) reject(new Error("Payload too large"));
    });
    req.on("end", () => {
      if (!raw.trim()) return resolve({});
      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(new Error("Invalid JSON body"));
      }
    });
    req.on("error", reject);
  });
}

function createRelayServer(relay) {
  const server = http.createServer(async (req, res) => {
    const parsedUrl = new URL(req.url || "/", "http://127.0.0.1");
    const pathname = parsedUrl.pathname;

    const send = (code, body) => {
      res.writeHead(code, { "Content-Type": "application/json" });
      res.end(JSON.stringify(body));
    };

    try {
      if (req.method === "GET" && pathname === "/health") {
        return send(200, { ok: true, endpoints: relay.endpoints.size });
      }

      if (req.method === "GET" && pathname === "/stats") {
        return send(200, relay.snapshot());
      }

      if (req.method === "GET" && pathname === "/endpoints") {
        return send(200, { endpoints: relay.listEndpoints(true) });
      }

      if (req.method === "POST" && pathname === "/endpoints") {
        const body = await readJson(req);
        const ep = relay.registerEndpoint(body);
        return send(201, { endpoint: ep });
      }

      const delMatch = /^\/endpoints\/([^/]+)$/.exec(pathname);
      if (req.method === "DELETE" && delMatch) {
        const id = decodeURIComponent(delMatch[1]);
        const removed = relay.removeEndpoint(id);
        return send(removed ? 200 : 404, { id, deleted: removed });
      }

      if (req.method === "GET" && pathname === "/deliveries") {
        const statusFilter = parsedUrl.searchParams.get("status");
        const list = statusFilter
          ? relay.deliveries.filter((d) => d.status === statusFilter.toUpperCase())
          : relay.deliveries;
        return send(200, { count: list.length, deliveries: list });
      }

      const replayMatch = /^\/deliveries\/([^/]+)\/replay$/.exec(pathname);
      if (req.method === "POST" && replayMatch) {
        const id = decodeURIComponent(replayMatch[1]);
        const result = await relay.replayDelivery(id);
        return send(200, { delivery: result });
      }

      if (req.method === "POST" && pathname === "/dispatch") {
        const body = await readJson(req);
        const event = body.event;
        const deliveries = await relay.dispatch(event, body.data ?? body.payload ?? {});
        return send(200, { event, deliveries });
      }

      return send(404, { error: "Not Found" });
    } catch (err) {
      return send(400, { error: err.message });
    }
  });

  return {
    server,
    listen(port = 8160, host = "127.0.0.1") {
      return new Promise((resolve) => {
        server.listen(port, host, () => resolve(server.address()));
      });
    },
    close() {
      return new Promise((resolve) => {
        server.close(() => resolve());
      });
    }
  };
}

module.exports = { createRelayServer };
