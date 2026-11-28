import { spawnSync } from "node:child_process";
import { foundryBinary } from "./foundry.mjs";

const result = spawnSync(await foundryBinary("forge"), ["test", "--root", "contracts"], {
  stdio: "inherit", windowsHide: true,
});
if (result.error) console.error(result.error.message);
process.exitCode = result.status ?? 1;
