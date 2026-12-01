import { publicConfig, type PublicConfig } from "../protocol/wire";
import { independentRpcUrls } from "../protocol/rpc-quorum";
import type { SponsorBudgetDO } from "./sponsor-budget";

export type RegistryEnv = {
  REGISTRY_ADDRESS?: string;
  REGISTRY_RPC_URL?: string;
  REGISTRY_RPC_URLS?: string;
  ANCHOR_MODE?: string;
};

export type Env = RegistryEnv & {
  MAILBOX: DurableObjectNamespace;
  API_LIMIT: RateLimit;
  SIGNUP_LIMIT: RateLimit;
  PIMLICO_API_KEY?: string;
  PIMLICO_POLICY_ID?: string;
  PIMLICO_MAX_OP_WEI?: string;
  PIMLICO_GLOBAL_WEI?: string;
  SPONSOR_BUDGET: DurableObjectNamespace<SponsorBudgetDO>;
  DEVICE_LIST_RELAYER_KEY?: string;
};

export function configuration(env: RegistryEnv): PublicConfig {
  const local = env.ANCHOR_MODE === "local";
  const port = "8545";
  let rpcUrl: string;
  let rpcUrls: string[] | undefined;
  try {
    if (local) {
      rpcUrl = new URL(env.REGISTRY_RPC_URL ?? "").href;
      if (rpcUrl !== `http://localhost:${port}/`) throw new Error();
    } else {
      rpcUrls = independentRpcUrls(JSON.parse(env.REGISTRY_RPC_URLS ?? "[]"));
      rpcUrl = rpcUrls[0];
    }
  } catch {
    throw new HttpError(503, "Registry RPC is not configured.");
  }
  const config = publicConfig.safeParse({
    mode: local ? "local" : "sepolia",
    chainId: local ? 31337 : 84532,
    registry: env.REGISTRY_ADDRESS,
    rpcUrl, rpcUrls,
  });
  if (!config.success || /^0x0{40}$/i.test(config.data.registry)) throw new HttpError(503, "Identity registry is not configured.");
  return config.data;
}

export class HttpError extends Error {
  constructor(readonly status: number, message: string) {
    super(message);
  }
}

export function json(data: unknown, status = 200) {
  return Response.json(data, {
    status, headers: { "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" },
  });
}

export function errorResponse(error: unknown) {
  if (error instanceof HttpError) return json({ error: error.message }, error.status);
  return json({ error: "The service could not complete the request." }, 503);
}

export async function readJson(request: Request, limit = 16_384): Promise<unknown> {
  if (request.headers.get("Content-Type")?.split(";")[0].trim() !== "application/json" || !request.body) {
    throw new HttpError(415, "Expected JSON.");
  }
  const reader = request.body.getReader();
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let bytes = 0;
  let decoded = "";
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      bytes += value.byteLength;
      if (bytes > limit) {
        await reader.cancel();
        throw new HttpError(413, "Request is too large.");
      }
      decoded += decoder.decode(value, { stream: true });
    }
    return JSON.parse(decoded + decoder.decode());
  } catch (error) {
    if (error instanceof HttpError) throw error;
    throw new HttpError(400, "Invalid JSON.");
  }
}

export function parseBody<T>(parsed: { success: true; data: T } | { success: false }): T {
  if (!parsed.success) throw new HttpError(400, "Invalid request.");
  return parsed.data;
}
