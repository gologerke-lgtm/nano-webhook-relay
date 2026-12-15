#!/usr/bin/env node
const { WebhookRelay, createRelayServer } = require("../src");

const args = process.argv.slice(2);
const opts = {
  port: 8160,
  host: "127.0.0.1",
  stateFile: null,
  endpoints: []
};

for (let i = 0; i < args.length; i++) {
  const arg = args[i];
  if (arg === "--port" || arg === "-p") opts.port = Number(args[++i]);
  else if (arg === "--host") opts.host = args[++i];
  else if (arg === "--state-file" || arg === "-s") opts.stateFile = args[++i];
  else if (arg === "--endpoint" || arg === "-e") {
    // Format: url[|secret[|event1,event2]]
    const spec = args[++i] || "";
    const [url, secret, eventsStr] = spec.split("|");
    if (!url) {
      console.error(`Invalid --endpoint "${spec}". Expected url[|secret[|ev1,ev2]]`);
      process.exit(1);
    }
    opts.endpoints.push({
      url: url.trim(),
      ...(secret ? { secret: secret.trim() } : {}),
      ...(eventsStr ? { events: eventsStr.split(",").map((s) => s.trim()).filter(Boolean) } : {})
    });
  } else if (arg === "--help" || arg === "-h") {
    console.log(`Usage: nano-webhook-relay [options]

Options:
  -p, --port <num>          HTTP relay API port (default: 8160)
      --host <addr>         Bind address (default: 127.0.0.1)
  -s, --state-file <path>   Persist endpoints and delivery logs atomically to JSON
  -e, --endpoint <spec>     Register target endpoint: url[|secret[|ev1,ev2]] (repeatable)`);
    process.exit(0);
  }
}

const relay = new WebhookRelay({ stateFile: opts.stateFile });
for (const ep of opts.endpoints) {
  relay.registerEndpoint(ep);
}

const srv = createRelayServer(relay);
srv.listen(opts.port, opts.host).then((addr) => {
  console.error(`nano-webhook-relay listening on http://${addr.address}:${addr.port} (${relay.endpoints.size} endpoints)`);
});

const shutdown = async () => {
  await srv.close();
  process.exit(0);
};
process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
