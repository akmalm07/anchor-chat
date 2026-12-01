import { createWalletClient, decodeFunctionData, encodeFunctionData, http, parseAbi, type Address, type Hex } from "viem";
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

const quantity = z.string().regex(/^0x(?:0|[1-9a-f][0-9a-f]{0,31})$/i);
const operation = z.strictObject({
  sender: z.string().regex(/^0x[0-9a-f]{40}$/i),
  callData: hex,
  initCode: hex,
  nonce: z.literal("0x0"),
  callGasLimit: quantity.optional(),
  verificationGasLimit: quantity.optional(),
  preVerificationGas: quantity.optional(),
  maxFeePerGas: quantity.optional(),
  maxPriorityFeePerGas: quantity.optional(),
  paymasterAndData: hex.optional(),
  signature: hex.optional(),
});
type Operation = z.infer<typeof operation>;

function sponsorshipLimits(env: Env) {
  const wei = /^[1-9][0-9]{0,21}$/;
  if (!env.PIMLICO_API_KEY || !env.PIMLICO_POLICY_ID || !/^sp_[a-z0-9_-]{1,96}$/i.test(env.PIMLICO_POLICY_ID) ||
      !env.PIMLICO_MAX_OP_WEI || !wei.test(env.PIMLICO_MAX_OP_WEI) ||
      !env.PIMLICO_GLOBAL_WEI || !wei.test(env.PIMLICO_GLOBAL_WEI) ||
      BigInt(env.PIMLICO_GLOBAL_WEI) < BigInt(env.PIMLICO_MAX_OP_WEI)) {
    throw new HttpError(503, "Signup sponsorship requires a provider policy and spending limits.");
  }
  return { apiKey: env.PIMLICO_API_KEY, policy: env.PIMLICO_POLICY_ID, perOperation: env.PIMLICO_MAX_OP_WEI, global: env.PIMLICO_GLOBAL_WEI };
}

function maximumGasCost(op: Operation, estimated: boolean) {
  const values = [op.callGasLimit, op.verificationGasLimit, op.preVerificationGas, op.maxFeePerGas];
  if (estimated && values.some(value => !value || value === "0x0")) throw new HttpError(400, "Gas estimates and a fee are required.");
  const [call, verification, preVerification, fee] = values.map(value => BigInt(value ?? "0"));
  if (BigInt(op.maxPriorityFeePerGas ?? "0") > fee) throw new HttpError(400, "Invalid fee parameters.");
  // EntryPoint 0.6 can reserve three verification limits when a paymaster is used.
  return (call + 3n * verification + preVerification) * fee;
}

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
    if (`${factory}${encodeFunctionData({ abi: factoryAbi, functionName: "createAccount", args: deploy.args }).slice(2)}`.toLowerCase() !== op.initCode.toLowerCase()) throw new Error();
    owners = deploy.args[0];
    const call = decodeFunctionData({ abi: walletAbi, data: op.callData as Hex });
    if (call.args[0].toLowerCase() !== config.registry.toLowerCase() || call.args[1] !== 0n) throw new Error();
    const registration = decodeFunctionData({ abi: registryAbi, data: call.args[2] });
    if (registration.functionName !== "registerMasterKey" || !masterKeyFormat.test(registration.args[1])) throw new Error();
    if (encodeFunctionData({ abi: walletAbi, functionName: "execute", args: call.args }).toLowerCase() !== op.callData.toLowerCase() ||
        encodeFunctionData({ abi: registryAbi, functionName: "registerMasterKey", args: registration.args }).toLowerCase() !== call.args[2].toLowerCase()) throw new Error();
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
  return op;
}

export async function sponsor(request: Request, env: Env, config: PublicConfig) {
  if (config.mode !== "sepolia") throw new HttpError(503, "Signup sponsorship is unavailable.");
  const limits = sponsorshipLimits(env);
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
    const op = await validateRegistration(config, params[0], params[1]);
    if (!(await env.SIGNUP_LIMIT.limit({ key: `signup-sender:${op.sender.toLowerCase()}` })).success) {
      throw new HttpError(429, "Too many signup requests for this account.");
    }
    const send = method === "eth_sendUserOperation";
    const cost = maximumGasCost(op, send || method === "pm_getPaymasterData");
    if (cost > BigInt(limits.perOperation)) throw new HttpError(403, "This operation exceeds the signup gas cap.");
    if (send && (!op.paymasterAndData || op.paymasterAndData.length <= 42 || !op.signature || op.signature === "0x")) {
      throw new HttpError(403, "A sponsored, signed signup is required.");
    }
    if (paymaster) {
      if (params[2] !== "0x14a34") throw new HttpError(400, "Unexpected sponsorship chain.");
      params[3] = { sponsorshipPolicyId: limits.policy };
    } else {
      params.length = 2;
    }
    params[0] = op;
    if ((paymaster || send) && !await env.SPONSOR_BUDGET.getByName(`signup:${config.chainId}`).authorize(
      op.sender.toLowerCase(), paymaster ? limits.perOperation : cost.toString(), limits.global, paymaster,
    )) throw new HttpError(429, "The signup sponsorship budget is unavailable or exhausted.");
  }
  const endpoint = new URL("https://api.pimlico.io/v2/84532/rpc");
  endpoint.searchParams.set("apikey", limits.apiKey);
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
