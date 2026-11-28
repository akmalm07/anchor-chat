import { handleHash } from "../protocol/encoding";
import { handle, uuid } from "../protocol/wire";
import { configuration, errorResponse, HttpError, json, type Env } from "./environment";
import { registerLocally, sponsor } from "./sponsorship";

export { UserMailboxDO } from "./mailbox";

const browserHeaders = {
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
  "Permissions-Policy": "publickey-credentials-create=(self), publickey-credentials-get=(self), camera=(), microphone=(), geolocation=()",
};

async function assets(request: Request, env: Env) {
  const response = await env.ASSETS.fetch(request);
  const headers = new Headers(response.headers);
  for (const [key, value] of Object.entries(browserHeaders)) headers.set(key, value);
  if (headers.get("Content-Type")?.includes("text/html")) {
    // The local build and the deployed Worker use the same generated inline-script hashes.
    const manifest = await env.ASSETS.fetch(new URL("/_anchor-csp.json", request.url));
    if (!manifest.ok) throw new HttpError(503, "The app build is incomplete.");
    const hashes = await manifest.json() as string[];
    const connect = new Set(["'self'"]);
    const page = new URL(request.url);
    if (env.ANCHOR_MODE === "local") connect.add(`ws://${page.host}`);
    else connect.add(`wss://${page.host}`);
    try { connect.add(new URL(configuration(env).rpcUrl).origin); } catch { /* The app can show a configuration error. */ }
    headers.set("Content-Security-Policy", [
      "default-src 'none'", `script-src 'self' ${hashes.join(" ")}`, "style-src 'self'",
      "font-src 'self'", "img-src 'self' data:", `connect-src ${[...connect].join(" ")}`,
      "base-uri 'none'", "frame-ancestors 'none'", "form-action 'none'", "object-src 'none'",
    ].join("; "));
    headers.set("Cache-Control", "no-cache");
  }
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    try {
      const url = new URL(request.url);
      if (env.ANCHOR_MODE === "local" && url.hostname !== "localhost") {
        throw new HttpError(403, "Use localhost for the local preview.");
      }
      if (!url.pathname.startsWith("/api/")) return await assets(request, env);
      if (url.pathname === "/api/config" && request.method === "GET") return json(configuration(env));
      const config = configuration(env);
      const origin = request.headers.get("Origin");
      const websocket = request.headers.get("Upgrade")?.toLowerCase() === "websocket";
      if ((request.method !== "GET" || websocket) && origin !== url.origin) {
        throw new HttpError(403, "Expected an Anchor Chat browser request.");
      }
      const ip = request.headers.get("CF-Connecting-IP") ?? "local";
      if (url.pathname === "/api/sponsor" && request.method === "POST") {
        if (!(await env.SIGNUP_LIMIT.limit({ key: ip })).success) throw new HttpError(429, "Too many signup requests.");
        return await sponsor(request, env, config);
      }
      if (url.pathname === "/api/local/register" && request.method === "POST") {
        return await registerLocally(request, config);
      }
      const match = /^\/api\/users\/([^/]+)\/(devices|revoke|socket)(?:\/([^/]+))?$/.exec(url.pathname);
      if (!match || !handle.safeParse(match[1]).success ||
          (match[2] === "socket" ? !uuid.safeParse(match[3]).success : !!match[3]) ||
          !["GET", "POST"].includes(request.method)) throw new HttpError(404, "Unknown route.");
      if (!(await env.API_LIMIT.limit({ key: `http:${ip}` })).success) throw new HttpError(429, "Too many mailbox requests.");
      return await env.MAILBOX.getByName(handleHash(match[1])).fetch(request);
    } catch (error) {
      return errorResponse(error);
    }
  },
} satisfies ExportedHandler<Env>;
