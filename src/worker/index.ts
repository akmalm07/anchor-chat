import { handleHash, scopeFor } from "../protocol/encoding";
import { handle, uuid } from "../protocol/wire";
import { configuration, errorResponse, HttpError, type Env } from "./environment";
import { registerLocally, sponsor } from "./sponsorship";
import { postDeviceList } from "./device-list";
import { postRecovery } from "./recovery";

export { UserMailboxDO } from "./mailbox";
export { SponsorBudgetDO } from "./sponsor-budget";

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    try {
      const url = new URL(request.url);
      if (env.ANCHOR_MODE === "local" && url.hostname !== "localhost") {
        throw new HttpError(403, "Use localhost for the local preview.");
      }
      const config = configuration(env);
      const origin = request.headers.get("Origin");
      const websocket = request.headers.get("Upgrade")?.toLowerCase() === "websocket";
      if ((request.method !== "GET" || websocket) && origin !== url.origin) {
        throw new HttpError(403, "Expected an Anchor Chat browser request.");
      }
      const ip = request.headers.get("CF-Connecting-IP") ?? "local";
      if (url.pathname === "/api/device-list" && request.method === "POST") {
        if (!(await env.SIGNUP_LIMIT.limit({ key: `device-list:${ip}` })).success) throw new HttpError(429, "Too many device updates.");
        return await postDeviceList(request, env, config);
      }
      if (url.pathname === "/api/recovery" && request.method === "POST") {
        if (!(await env.SIGNUP_LIMIT.limit({ key: `recovery:${ip}` })).success) throw new HttpError(429, "Too many recovery requests.");
        return await postRecovery(request, env, config);
      }
      if (url.pathname === "/api/sponsor" && request.method === "POST") {
        if (!(await env.SIGNUP_LIMIT.limit({ key: ip })).success) throw new HttpError(429, "Too many signup requests.");
        return await sponsor(request, env, config);
      }
      if (url.pathname === "/api/local/register" && request.method === "POST") {
        return await registerLocally(request, config);
      }
      const match = /^\/api\/users\/([^/]+)\/(devices|revoke|socket|prekey)(?:\/([^/]+))?$/.exec(url.pathname);
      if (!match || !handle.safeParse(match[1]).success ||
          (match[2] === "socket" ? !uuid.safeParse(match[3]).success : !!match[3]) ||
          !["GET", "POST"].includes(request.method)) throw new HttpError(404, "Unknown route.");
      if (!(await env.API_LIMIT.limit({ key: `http:${ip}` })).success) throw new HttpError(429, "Too many mailbox requests.");
      return await env.MAILBOX.getByName(`${scopeFor(config)}:${handleHash(match[1])}`).fetch(request);
    } catch (error) {
      return errorResponse(error);
    }
  },
} satisfies ExportedHandler<Env>;
