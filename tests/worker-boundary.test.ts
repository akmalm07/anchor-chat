import assert from "node:assert/strict";
import { test } from "node:test";
import web from "../src/worker/web";

const registry = "0x1111111111111111111111111111111111111111";
const origin = "https://anchor.test";
const rpcUrls = ["https://registry.test/", "https://other.test/", "https://third.test/"];
const environment = (relay: (request: Request) => Response) => ({
  REGISTRY_ADDRESS: registry, REGISTRY_RPC_URLS: JSON.stringify(rpcUrls),
  RELAY: { fetch: async (request: Request) => relay(request) },
}) as unknown as Parameters<typeof web.fetch>[1];

test("the frontend serves registry configuration without consulting the relay", async () => {
  const response = await web.fetch(new Request(`${origin}/api/config`), environment(() => {
    throw new Error("Registry configuration belongs to the frontend.");
  }));
  assert.deepEqual(await response.json(), { mode: "sepolia", chainId: 84532, registry, rpcUrl: rpcUrls[0], rpcUrls });
});

test("the hosted frontend requires a registry quorum", async () => {
  const env = { ...environment(() => Response.json({})), REGISTRY_RPC_URLS: '["https://only.test"]' };
  assert.equal((await web.fetch(new Request(`${origin}/api/config`), env)).status, 503);
});

test("the frontend accepts relay data with its own content and storage headers", async () => {
  const response = await web.fetch(new Request(`${origin}/api/users/alice/devices`), environment(() =>
    Response.json({ devices: [], revocations: [] }, { headers: {
      "Set-Cookie": "relay-preview=1", "Clear-Site-Data": '"storage"', "Cache-Control": "max-age=300",
    } })));
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { devices: [], revocations: [] });
  assert.equal(response.headers.get("Cache-Control"), "no-store");
  assert.equal(response.headers.get("X-Content-Type-Options"), "nosniff");
  assert.equal(response.headers.has("Set-Cookie"), false);
  assert.equal(response.headers.has("Clear-Site-Data"), false);
});

test("the frontend rejects non-JSON relay responses", async () => {
  const response = await web.fetch(new Request(`${origin}/api/users/alice/devices`), environment(() =>
    new Response("<html><title>Unexpected document</title></html>", { headers: { "Content-Type": "text/html" } })));
  assert.equal(response.status, 502);
  assert.deepEqual(await response.json(), { error: "The relay returned an invalid response." });
});

test("the frontend forwards the headers needed by the relay and strips unrelated browser metadata", async () => {
  const headers = {
    "Content-Type": "application/json", Origin: origin, "CF-Connecting-IP": "192.0.2.5",
    Cookie: "app=session", Authorization: "Bearer test", Referer: `${origin}/private`, "User-Agent": "Test Browser",
  };
  const env = environment(request => {
    assert.deepEqual(Object.fromEntries(request.headers), {
      "content-type": "application/json", origin, "cf-connecting-ip": "192.0.2.5",
    });
    return Response.json({ ok: true });
  });
  const response = await web.fetch(new Request(`${origin}/api/device-list`, { method: "POST", headers, body: "{}" }), env);
  assert.equal(response.status, 200);
});
