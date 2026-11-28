import { createHash } from "node:crypto";
import { readdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";

const hashes = new Set();
for (const file of await readdir("out", { recursive: true })) {
  if (!file.endsWith(".html")) continue;
  const html = await readFile(join("out", file), "utf8");
  for (const [, attributes, code] of html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)) {
    if (/(^|\s)src\s*=/i.test(attributes) || !code.trim()) continue;
    const hash = createHash("sha256").update(code.replace(/\r\n?/g, "\n")).digest("base64");
    hashes.add(`'sha256-${hash}'`);
  }
}
await writeFile(join("out", "_anchor-csp.json"), JSON.stringify([...hashes].sort()));
