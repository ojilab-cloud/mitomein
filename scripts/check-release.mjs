import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../", import.meta.url));
const archive = join(root, "dist/release.tar");
await mkdir(join(root, "dist"), { recursive: true });
const scratch = await mkdtemp(join(root, "dist/release-check-"));
try {
  let previous;
  for (const marker of ["MUST_NOT_SHIP_FIRST", "MUST_NOT_SHIP_SECOND"]) {
    execFileSync(process.execPath, [join(root, "scripts/build-release.mjs")], {
      cwd: root,
      stdio: "inherit",
      env: { ...process.env, CLOUDFLARE_ACCOUNT_ID: marker, MITOMEIN_D1_ID: marker,
        VITE_PUBLIC_ORIGIN: marker, PUBLIC_ORIGIN: marker, OIDC_CLIENT_SECRET: marker,
        TAR_OPTIONS: "--gzip", TZ: "Pacific/Honolulu", SOURCE_DATE_EPOCH: "12345" },
    });
    const bytes = await readFile(archive);
    assert(!bytes.includes(Buffer.from(marker)), "Ambient environment entered release");
    assert(!bytes.includes(Buffer.from(root)), "Checkout path entered release");
    if (previous) assert.deepEqual(bytes, previous, "Release builds differ");
    previous = bytes;
  }
  const extracted = join(scratch, "extracted");
  await mkdir(extracted);
  execFileSync("tar", ["--extract", "--file", archive, "--directory", extracted], { env: { PATH: process.env.PATH } });
  // The receiver must work without source/build configuration or any network access.
  const guard = "import net from 'node:net'; import {syncBuiltinESMExports} from 'node:module'; const deny=()=>{throw new Error('Network forbidden in release dry run')}; globalThis.fetch=deny; net.Socket.prototype.connect=deny; net.connect=deny; net.createConnection=deny; syncBuiltinESMExports();";
  const dryRun = () => execFileSync(process.execPath, [join(root, "node_modules/cf/bin/cf"),
    "deploy", "--prebuilt", "--dry-run", "--no-provision"], {
    cwd: extracted,
    stdio: "inherit",
    env: { PATH: process.env.PATH, HOME: scratch, CI: "true", CF_TELEMETRY: "false",
      NODE_OPTIONS: `--import=data:text/javascript,${encodeURIComponent(guard)}` },
  });
  dryRun();
  const output = join(extracted, ".cloudflare/output/v0");
  const configPath = join(output, "config.json");
  const config = JSON.parse(await readFile(configPath, "utf8"));
  config.accountId = "00000000000000000000000000000000";
  await writeFile(configPath, JSON.stringify(config));
  const workerPath = join(output, "workers/default/worker.config.json");
  const worker = JSON.parse(await readFile(workerPath, "utf8"));
  worker.env = {
    DB: { type: "d1", id: "00000000-0000-4000-8000-000000000000" },
    PUBLIC_ORIGIN: { type: "text", value: "https://broker.example" },
    OIDC_CLIENT_SECRET_STORE: { type: "secrets-store-secret", storeId: "00000000000000000000000000000000", secretName: "MITOMEIN_OIDC_CLIENT_SECRET" },
  };
  await writeFile(workerPath, JSON.stringify(worker));
  dryRun();
  console.log("Release reproducibility, environment isolation and extracted prebuilt dry runs verified.");
} finally {
  await rm(scratch, { recursive: true, force: true });
}
