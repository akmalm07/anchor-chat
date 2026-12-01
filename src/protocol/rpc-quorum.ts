import { z } from "zod";
import type { Hex } from "viem";

const hash = z.string().regex(/^0x[0-9a-f]{64}$/i);
const quantity = z.string().regex(/^0x(?:0|[1-9a-f][0-9a-f]{0,15})$/i);
const block = z.object({ number: quantity, hash, timestamp: quantity });
const callResult = z.string().regex(/^0x(?:[0-9a-f]{2})+$/i).max(32_770);

export const httpsRpc = (value: string) => {
  const url = new URL(value);
  if (url.protocol !== "https:" || url.username || url.password || url.search || url.hash) {
    throw new Error("Registry providers must use public HTTPS URLs.");
  }
  return url;
};

export function independentRpcUrls(values: readonly string[]) {
  const urls = values.map(httpsRpc);
  if (urls.length !== 3 || new Set(urls.map(url => url.hostname.replace(/\.$/, ""))).size !== 3) {
    throw new Error("Configure three distinct registry RPC hosts.");
  }
  return urls.map(url => url.href);
}

export type RpcRead = (method: string, params: unknown[]) => Promise<unknown>;

export async function readQuorum(
  readers: readonly RpcRead[], chainId: number, target: Hex, payload: Hex,
  clock = () => Math.floor(Date.now() / 1000),
): Promise<Hex> {
  if (readers.length !== 3) throw new Error("The registry RPC quorum is unavailable.");
  const unavailable = () => new Error("Registry providers could not agree on current state. Account operations are paused.");
  const fresh = (timestamp: string) => {
    const time = BigInt(timestamp);
    const seconds = clock();
    return time >= BigInt(seconds - 30) && time <= BigInt(seconds + 10);
  };
  const heads = (await Promise.allSettled(readers.map(async read => {
    const [chain, highest] = await Promise.all([read("eth_chainId", []), read("eth_getBlockByNumber", ["latest", false])]);
    if (BigInt(quantity.parse(chain)) !== BigInt(chainId)) throw unavailable();
    const head = block.parse(highest);
    if (!fresh(head.timestamp)) throw unavailable();
    return { read, height: BigInt(head.number) };
  }))).flatMap(item => item.status === "fulfilled" ? [item.value] : []);
  if (heads.length < 2) throw unavailable();
  heads.sort((a, b) => a.height > b.height ? -1 : a.height < b.height ? 1 : 0);
  const height = heads[1].height;
  const number = `0x${height.toString(16)}`;
  const votes = await Promise.allSettled(heads.filter(head => head.height >= height).map(async ({ read }) => {
    const header = block.parse(await read("eth_getBlockByNumber", [number, false]));
    if (BigInt(header.number) !== height || !fresh(header.timestamp)) throw unavailable();
    const digest = header.hash.toLowerCase();
    const result = callResult.parse(await read("eth_call", [
      { to: target, data: payload }, { blockHash: digest, requireCanonical: true },
    ])).toLowerCase() as Hex;
    return { digest, result, timestamp: header.timestamp };
  }));
  const counted = new Map<string, number>();
  for (const vote of votes) {
    if (vote.status !== "fulfilled") continue;
    const { digest, result, timestamp } = vote.value;
    if (!fresh(timestamp)) continue;
    const key = `${digest}:${result}`;
    const count = (counted.get(key) ?? 0) + 1;
    if (count >= 2) return result;
    counted.set(key, count);
  }
  throw unavailable();
}
