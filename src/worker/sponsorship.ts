import { createWalletClient, decodeFunctionData, http, parseAbi, type Address, type Hex } from "viem";
import { entryPoint06Address } from "viem/account-abstraction";
import { foundry } from "viem/chains";
import { z } from "zod";
import { importMaster, verifyCertificate } from "../protocol/crypto";
import { handleHash, scopeFor } from "../protocol/encoding";
import { masterKeyFormat, readIdentity, registryAbi, registryClient } from "../protocol/registry";
import { certificate, type PublicConfig } from "../protocol/wire";
import { type Env, HttpError, json, parseBody, readJson } from "./environment";

const factory = "0xba5ed110efdba3d005bfc882d75358acbbb85842";
const factoryAbi = parseAbi([
  "function createAccount(bytes[] owners, uint256 nonce) returns (address)",
  "function getAddress(bytes[] owners, uint256 nonce) view returns (address)",
]);
const walletAbi = parseAbi(["function execute(address target, uint256 value, bytes data)"]);
const hex = z.string().regex(/^0x(?:[0-9a-f]{2})*$/i);
const rpc = z.strictObject({
  jsonrpc: z.literal("2.0"),
  id: z.union([z.number().int().nonnegative(), z.string().max(40)]),
  method: z.enum([
    "pimlico_getUserOperationGasPrice", "eth_getUserOperationReceipt", "eth_estimateUserOperationGas",
    "pm_getPaymasterStubData", "pm_getPaymasterData", "eth_sendUserOperation",
  ]),
  params: z.array(z.unknown()).max(4).default([]),
});

const operation = z.object({
  sender: z.string().regex(/^0x[0-9a-f]{40}$/i),
  callData: hex,
  initCode: hex,
});

async function validateRegistration(config: PublicConfig, input: unknown, entryPoint: unknown) {
  const op = parseBody(operation.safeParse(input));
  if (typeof entryPoint !== "string" || entryPoint.toLowerCase() !== entryPoint06Address.toLowerCase() ||
      op.initCode.slice(0, 42).toLowerCase() !== factory) {
    throw new HttpError(403, "Sponsorship is available for new passkey accounts.");
  }
  const client = registryClient(config);
  let owners: readonly Hex[];
  let userId: Hex;
  try {
    const deploy = decodeFunctionData({ abi: factoryAbi, data: `0x${op.initCode.slice(42)}` });
    if (deploy.functionName !== "createAccount" || deploy.args[1] !== 0n ||
        deploy.args[0].length !== 1 || !/^0x[0-9a-f]{128}$/i.test(deploy.args[0][0])) throw new Error();
    owners = deploy.args[0];
    const call = decodeFunctionData({ abi: walletAbi, data: op.callData as Hex });
    if (call.args[0].toLowerCase() !== config.registry.toLowerCase() || call.args[1] !== 0n) throw new Error();
    const registration = decodeFunctionData({ abi: registryAbi, data: call.args[2] });
    if (registration.functionName !== "registerMasterKey" || !masterKeyFormat.test(registration.args[1])) throw new Error();
    await importMaster(registration.args[1]);
    userId = registration.args[0];
  } catch {
    throw new HttpError(403, "Only new Anchor Chat registrations may be sponsored.");
  }
  const [address, code, identity, chainId] = await Promise.all([
    client.readContract({ address: factory, abi: factoryAbi, functionName: "getAddress", args: [owners, 0n] }),
    client.getCode({ address: op.sender as Address }),
    client.readContract({ address: config.registry as Address, abi: registryAbi, functionName: "getIdentity", args: [userId] }),
    client.getChainId(),
  ]);
  if (address.toLowerCase() !== op.sender.toLowerCase() || (code && code !== "0x")) {
    throw new HttpError(403, "The registration operation must deploy the expected passkey account.");
  }
  if (chainId !== config.chainId) throw new HttpError(503, "The registry RPC returned the wrong chain.");
  if (identity.keyVersion > 0) throw new HttpError(409, "That handle is already registered.");
}

export async function sponsor(request: Request, env: Env, config: PublicConfig) {
  if (config.mode !== "sepolia" || !env.PIMLICO_API_KEY) throw new HttpError(503, "Signup sponsorship is unavailable.");
  const call = parseBody(rpc.safeParse(await readJson(request)));
  const { method, params } = call;
  const paymaster = method === "pm_getPaymasterData" || method === "pm_getPaymasterStubData";
  if (method === "eth_getUserOperationReceipt") {
    if (params.length !== 1 || typeof params[0] !== "string" || !/^0x[0-9a-f]{64}$/i.test(params[0])) {
      throw new HttpError(400, "Expected a user operation hash.");
    }
  } else if (method === "pimlico_getUserOperationGasPrice") {
    if (params.length !== 0) throw new HttpError(400, "Unexpected RPC parameters.");
  } else {
    await validateRegistration(config, params[0], params[1]);
    if (paymaster) {
      if (params[2] !== "0x14a34") throw new HttpError(400, "Unexpected sponsorship chain.");
      params[3] = env.PIMLICO_POLICY_ID ? { sponsorshipPolicyId: env.PIMLICO_POLICY_ID } : null;
    } else {
      params.length = 2;
    }
  }
  const endpoint = new URL("https://api.pimlico.io/v2/84532/rpc");
  endpoint.searchParams.set("apikey", env.PIMLICO_API_KEY);
  const upstream = await fetch(endpoint, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(call),
    signal: AbortSignal.timeout(12_000),
  });
  if (!upstream.ok) throw new HttpError(503, "The Base Sepolia sponsorship provider is unavailable.");
  const result = await upstream.json() as { result?: unknown; error?: { code?: number } };
  if (result.error) {
    return json({ jsonrpc: "2.0", id: call.id, error: { code: result.error.code ?? -32000, message: "The sponsorship provider rejected the operation." } });
  }
  return json({ jsonrpc: "2.0", id: call.id, result: result.result });
}

export async function registerLocally(request: Request, config: PublicConfig) {
  if (config.mode !== "local" || new URL(request.url).hostname !== "localhost") throw new HttpError(404, "Unknown route.");
  const { cert, masterPubKey } = parseBody(z.strictObject({
    cert: certificate, masterPubKey: z.string().regex(masterKeyFormat),
  }).safeParse(await readJson(request)));
  if (cert.keyVersion !== 1 || !await verifyCertificate(
    scopeFor(config), cert, await importMaster(masterPubKey as Hex), cert.handle, 1,
  )) throw new HttpError(401, "The certificate is not valid for this master key.");
  const existing = await readIdentity(config, cert.handle);
  if (existing) throw new HttpError(409, "That handle is already registered.");
  const client = createWalletClient({ chain: foundry, transport: http(config.rpcUrl) });
  const [account] = await client.getAddresses();
  const hash = await client.writeContract({
    account, address: config.registry as Address, abi: registryAbi, functionName: "registerMasterKey",
    args: [handleHash(cert.handle), masterPubKey as Hex],
  });
  const receipt = await registryClient(config).waitForTransactionReceipt({ hash, timeout: 12_000 });
  if (receipt.status !== "success") throw new HttpError(409, "Handle registration did not complete.");
  return json({ owner: account });
}
