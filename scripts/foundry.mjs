import { access } from "node:fs/promises";
import { join } from "node:path";

export async function foundryBinary(name) {
  const system = process.platform === "win32" ? "win32" : process.platform;
  const arch = process.arch === "x64" ? "amd64" : process.arch;
  const executable = process.platform === "win32" ? `${name}.exe` : name;
  const path = join(process.cwd(), "node_modules", "@foundry-rs", `${name}-${system}-${arch}`, "bin", executable);
  try {
    await access(path);
    return path;
  } catch {
    return executable;
  }
}
