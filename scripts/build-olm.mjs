import { spawnSync } from "node:child_process";

function run(command, args) {
  const result = spawnSync(command, args, { stdio: "inherit", windowsHide: true });
  if (result.error) throw result.error;
  if (result.status !== 0) process.exit(result.status ?? 1);
}

run("cargo", ["build", "--locked", "--manifest-path", "olm/Cargo.toml", "--release", "--target", "wasm32-unknown-unknown", "--target-dir", "olm/target"]);
run("wasm-bindgen", ["--target", "web", "--out-dir", "public/olm", "olm/target/wasm32-unknown-unknown/release/anchor_olm.wasm"]);
