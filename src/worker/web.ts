import { configuration, errorResponse, HttpError, json, type RegistryEnv } from "./environment";

type Env = RegistryEnv & { ASSETS: Fetcher; RELAY: Fetcher };

const browserHeaders = {
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
  "Permissions-Policy": "publickey-credentials-create=(self), publickey-credentials-get=(self), camera=(), microphone=(), geolocation=()",
};
const relayRequestHeaders = [
  "Content-Type", "Origin", "CF-Connecting-IP",
  "Connection", "Upgrade", "Sec-WebSocket-Key", "Sec-WebSocket-Version", "Sec-WebSocket-Protocol", "Sec-WebSocket-Extensions",
];

async function assets(request: Request, env: Env) {
  const response = await env.ASSETS.fetch(request);
  const headers = new Headers(response.headers);
  for (const [key, value] of Object.entries(browserHeaders)) headers.set(key, value);
  if (headers.get("Content-Type")?.includes("text/html")) {
    const page = new URL(request.url);
    const manifest = await env.ASSETS.fetch(new URL("/_anchor-csp.json", page));
    if (!manifest.ok) throw new HttpError(503, "The app build is incomplete.");
    const hashes = await manifest.json() as string[];
    const connect = new Set(["'self'", `${env.ANCHOR_MODE === "local" ? "ws" : "wss"}://${page.host}`]);
    try {
      const config = configuration(env);
      for (const endpoint of config.rpcUrls ?? [config.rpcUrl]) connect.add(new URL(endpoint).origin);
    } catch { /* The app can show a configuration error. */ }
    headers.set("Content-Security-Policy", [
      "default-src 'none'", `script-src 'self' 'wasm-unsafe-eval' ${hashes.join(" ")}`, "style-src 'self'",
      "font-src 'self'", "img-src 'self' data:", `connect-src ${[...connect].join(" ")}`,
      "base-uri 'none'", "frame-ancestors 'none'", "form-action 'none'", "object-src 'none'",
    ].join("; "));
    headers.set("Cache-Control", "no-cache");
  }
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
}

async function proxyRelay(request: Request, env: Env) {
  const headers = new Headers();
  for (const key of relayRequestHeaders) {
    const value = request.headers.get(key);
    if (value !== null) headers.set(key, value);
  }
  const response = await env.RELAY.fetch(new Request(request, { headers }));
  if (response.status === 101 && response.webSocket && request.headers.get("Upgrade")?.toLowerCase() === "websocket" &&
      /^\/api\/users\/[^/]+\/socket\/[^/]+$/.test(new URL(request.url).pathname)) {
    return new Response(null, { status: 101, webSocket: response.webSocket, headers: browserHeaders });
  }
  const allowedStatus = [200, 201, 400, 401, 403, 404, 409, 413, 415, 429, 500, 502, 503, 504];
  if (!allowedStatus.includes(response.status) || !response.body || !/^application\/json(?:;|$)/i.test(response.headers.get("Content-Type") ?? "")) {
    throw new HttpError(502, "The relay returned an invalid response.");
  }
  // Relay bodies are data. Rebuild the headers so a relay cannot set cookies,
  // redirect navigation, or serve active content on the application origin.
  return new Response(response.body, {
    status: response.status,
    headers: {
      ...browserHeaders, "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store",
      "Content-Security-Policy": "default-src 'none'; sandbox; frame-ancestors 'none'",
    },
  });
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    try {
      const url = new URL(request.url);
      if (env.ANCHOR_MODE === "local" && url.hostname !== "localhost") {
        throw new HttpError(403, "Use localhost for the local preview.");
      }
      if (url.pathname === "/api/config") {
        if (request.method !== "GET") throw new HttpError(404, "Unknown route.");
        return json(configuration(env));
      }
      if (url.pathname.startsWith("/api/")) return await proxyRelay(request, env);
      return await assets(request, env);
    } catch (error) {
      return errorResponse(error);
    }
  },
} satisfies ExportedHandler<Env>;
