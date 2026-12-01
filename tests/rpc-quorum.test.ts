import assert from "node:assert/strict";
import { test } from "node:test";
import { independentRpcUrls, readQuorum, type RpcRead } from "../src/protocol/rpc-quorum";

const time = 100_000;
const target = `0x${"a".repeat(40)}` as const;
const digest = `0x${"b".repeat(64)}` as const;
const fork = `0x${"c".repeat(64)}` as const;
const header = (number: string, hash: string, timestamp: number) => ({
  number, hash, timestamp: `0x${timestamp.toString(16)}`,
});

function provider({ result = "0x0102", hash = digest as string, timestamp = time, chain = "0x14a34", head = "0x51" } = {}): RpcRead {
  return async (method, params) => {
    if (method === "eth_chainId") return chain;
    if (method === "eth_getBlockByNumber") {
      return header(params[0] === "latest" ? head : String(params[0]), hash, timestamp);
    }
    assert.equal(method, "eth_call");
    assert.deepEqual(params, [{ to: target, data: "0x1234" }, { blockHash: hash, requireCanonical: true }]);
    return result;
  };
}

const read = (...hosts: RpcRead[]) => readQuorum(hosts, 84532, target, "0x1234", () => time);

test("registry quorum pins canonical calls and tolerates one disagreeing provider", async () => {
  assert.equal(await read(provider({ head: "0x52" }), provider(), provider({ result: "0x0304", hash: fork })), "0x0102");
  assert.equal(await read(provider(), provider(), async () => { throw new Error("unreachable"); }), "0x0102");
});

test("registry quorum pauses on stale heads, wrong chains and unmatched fork or state votes", async () => {
  await assert.rejects(read(provider(), provider({ timestamp: time - 31 }), provider({ chain: "0x1" })), /paused/);
  await assert.rejects(read(provider(), provider({ hash: fork }), provider({ result: "0x0304" })), /paused/);
  await assert.rejects(read(provider(), provider()), /unavailable/);
});

test("hosted endpoints reject insecure schemes, URL credentials and hostname aliases", () => {
  for (const endpoint of ["http://third.test", "https://user@third.test", "https://third.test/?key=x", "https://ONE.test./other"]) {
    assert.throws(() => independentRpcUrls(["https://one.test", "https://two.test", endpoint]));
  }
});

test("a block that becomes stale while voting cannot authorize account state", async () => {
  let clock = time;
  const source = provider({ timestamp: time - 29 });
  const delayed: RpcRead = async (method, params) => {
    const result = await source(method, params);
    if (method === "eth_call") clock = time + 2;
    return result;
  };
  await assert.rejects(readQuorum([delayed, delayed, delayed], 84532, target, "0x1234", () => clock), /paused/);
});
