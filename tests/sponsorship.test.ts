import assert from "node:assert/strict";
import { test } from "node:test";
import {
  encodeAbiParameters, encodeFunctionData, parseAbi, zeroAddress, type Address, type Hex,
} from "viem";
import { entryPoint06Address } from "viem/account-abstraction";
import { handleHash } from "../src/protocol/encoding";
import { registryAbi } from "../src/protocol/registry";
import type { PublicConfig } from "../src/protocol/wire";
import { HttpError, type Env } from "../src/worker/environment";
import { sponsor } from "../src/worker/sponsorship";
import { reservation } from "../src/worker/budget-policy";

const config = {
  mode: "sepolia", chainId: 84532, registry: "0x1111111111111111111111111111111111111111", rpcUrl: "https://registry.test/",
} as const satisfies PublicConfig;
const sender = "0x2222222222222222222222222222222222222222" as const;
const factory = "0xba5ed110efdba3d005bfc882d75358acbbb85842";
const master = "0x046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";
const walletAbi = parseAbi(["function execute(address target, uint256 value, bytes data)"]);
const factoryAbi = parseAbi(["function createAccount(bytes[] owners, uint256 nonce) returns (address)"]);
const settings = {
  PIMLICO_API_KEY: "test-credential", PIMLICO_POLICY_ID: "sp_configured-policy",
  PIMLICO_MAX_OP_WEI: "1000000", PIMLICO_GLOBAL_WEI: "2000000",
  SIGNUP_LIMIT: { limit: async () => ({ success: true }) },
  SPONSOR_BUDGET: { getByName: () => ({ authorize: async () => true }) },
} as unknown as Env;

function request(target: Address = config.registry, changes: Record<string, unknown> = {}) {
  const registration = encodeFunctionData({
    abi: registryAbi, functionName: "registerMasterKey", args: [handleHash("alice"), master],
  });
  const factoryData = encodeFunctionData({
    abi: factoryAbi, functionName: "createAccount", args: [[`0x${master.slice(4)}`], 0n],
  });
  return new Request("https://anchor.test/api/sponsor", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      jsonrpc: "2.0", id: 1, method: "pm_getPaymasterData",
      params: [{
        sender, initCode: `${factory}${factoryData.slice(2)}`, nonce: "0x0",
        callGasLimit: "0x100", verificationGasLimit: "0x200", preVerificationGas: "0x100",
        maxFeePerGas: "0x10", maxPriorityFeePerGas: "0x1",
        callData: encodeFunctionData({ abi: walletAbi, functionName: "execute", args: [target, 0n, registration] }),
        ...changes,
      }, entryPoint06Address, "0x14a34", { sponsorshipPolicyId: "browser-supplied-policy" }],
    }),
  });
}

test("the sponsorship proxy rejects foreign targets before calling providers", async () => {
  await assert.rejects(sponsor(request(sender), settings, config), { status: 403 });
});

test("missing policy, missing budget, and unsupported operation fields fail closed", async () => {
  await assert.rejects(sponsor(request(), { ...settings, PIMLICO_POLICY_ID: undefined }, config), { status: 503 });
  await assert.rejects(sponsor(request(), { ...settings, PIMLICO_GLOBAL_WEI: "0" }, config), { status: 503 });
  await assert.rejects(sponsor(request(config.registry, { nonce: "0x1" }), settings, config), { status: 400 });
  await assert.rejects(sponsor(request(config.registry, { factoryData: "0x" }), settings, config), { status: 400 });
});

test("lifetime budget reserves once per account and refuses additional exposure at the cap", () => {
  assert.deepEqual(reservation(0n, 0n, 10n, 20n, true), { total: 10n, amount: 10n });
  assert.deepEqual(reservation(10n, 10n, 10n, 20n, true), { total: 10n, amount: 10n });
  assert.deepEqual(reservation(10n, 10n, 15n, 20n, true), { total: 15n, amount: 15n });
  assert.equal(reservation(15n, 0n, 10n, 20n, true), null);
  assert.equal(reservation(10n, 0n, 1n, 20n, false), null);
});

test("a fresh passkey registration reaches Pimlico using the server policy", async context => {
  let upstreamCalls = 0;
  context.mock.method(globalThis, "fetch", async (input: Request | URL | string, init?: RequestInit) => {
    const url = new URL(input instanceof Request ? input.url : input);
    const body = JSON.parse(input instanceof Request ? await input.text() : String(init?.body)) as {
      id: number; method: string; params: unknown[];
    };
    if (url.hostname === "api.pimlico.io") {
      upstreamCalls++;
      assert.equal(url.searchParams.get("apikey"), settings.PIMLICO_API_KEY);
      assert.equal(body.method, "pm_getPaymasterData");
      assert.deepEqual(body.params[3], { sponsorshipPolicyId: "sp_configured-policy" });
      return Response.json({ jsonrpc: "2.0", id: body.id, result: { paymasterAndData: "0x1234" } });
    }
    assert.equal(url.hostname, "registry.test");
    let result: Hex;
    if (body.method === "eth_chainId") result = "0x14a34";
    else if (body.method === "eth_getCode") result = "0x";
    else if (body.method === "eth_call") {
      const { to } = body.params[0] as { to: string };
      result = to === factory
        ? encodeAbiParameters([{ type: "address" }], [sender])
        : encodeAbiParameters(registryAbi[0].outputs, [{ owner: zeroAddress, masterPubKey: "0x", updatedAt: 0n, keyVersion: 0 }]);
    } else {
      throw new HttpError(500, "Unexpected RPC method");
    }
    return Response.json({ jsonrpc: "2.0", id: body.id, result });
  });
  await assert.rejects(sponsor(request(config.registry, { maxFeePerGas: "0xffff" }), settings, config), { status: 403 });
  const denied = { ...settings, SPONSOR_BUDGET: {
    getByName: () => ({ authorize: async () => false }),
  } } as unknown as Env;
  await assert.rejects(sponsor(request(), denied, config), { status: 429 });
  await assert.rejects(sponsor(request(), { ...settings, SIGNUP_LIMIT: {
    limit: async () => ({ success: false }),
  } }, config), { status: 429 });
  assert.equal(upstreamCalls, 0);
  const response = await sponsor(request(), settings, config);
  assert.equal(upstreamCalls, 1);
  assert.deepEqual(await response.json(), { jsonrpc: "2.0", id: 1, result: { paymasterAndData: "0x1234" } });
});
