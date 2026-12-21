import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { cp, link, mkdir, mkdtemp, readFile, rm, stat, symlink, utimes, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { after, before, test } from "node:test";
import { archiveRelease, collectRelease, maxBytes, maxEntries, outputPath, regularFile, rejectEnvironmentFiles, safePath, workerPath } from "./lib/release-bundle.mjs";

const root = fileURLToPath(new URL("../", import.meta.url));
let scratch;
let entries;
before(async () => {
  await mkdir(join(root, "dist"), { recursive: true });
  scratch = await mkdtemp(join(root, "dist/release-test-"));
  execFileSync(process.execPath, [join(root, "scripts/build-release.mjs")], {
    cwd: root,
    env: { ...process.env, CLOUDFLARE_ACCOUNT_ID: "MUST_NOT_SHIP_ACCOUNT", MITOMEIN_D1_ID: "MUST_NOT_SHIP_DB", VITE_PUBLIC_ORIGIN: "MUST_NOT_SHIP_ORIGIN", OIDC_CLIENT_SECRET: "MUST_NOT_SHIP_SECRET" },
    stdio: "pipe",
  });
  entries = await collectRelease(root);
});
after(async () => { if (scratch) await rm(scratch, { recursive: true, force: true }); });

function tarEntries(archive) {
  const result = [];
  for (let offset = 0; offset + 512 <= archive.length;) {
    const header = archive.subarray(offset, offset + 512);
    if (header.every((byte) => byte === 0)) break;
    const text = (start, length) => header.subarray(start, start + length).toString().replace(/\0.*$/s, "");
    const size = parseInt(text(124, 12), 8);
    result.push({ name: text(0, 100), size, type: text(156, 1), mode: text(100, 8), uid: text(108, 8), gid: text(116, 8), mtime: text(136, 12), prefix: text(345, 155) });
    offset += 512 + Math.ceil(size / 512) * 512;
  }
  return result;
}

test("release is bounded, sorted, regular-only and contains exactly the public contract", async () => {
  const archive = await readFile(join(root, "dist/release.tar"));
  assert(archive.length <= maxBytes);
  const files = tarEntries(archive);
  assert(files.length <= maxEntries);
  assert.deepEqual(files.map((file) => file.name), [...entries.keys()].sort());
  for (const file of files) {
    safePath(file.name);
    assert.equal(file.type, "0");
    assert.equal(file.prefix, "");
    for (const value of [file.uid, file.gid, file.mtime]) assert.equal(parseInt(value, 8), 0);
    assert.equal(parseInt(file.mode, 8), 0o644);
    assert.match(file.name, /^(?:\.cloudflare\/output\/v0\/(?:config\.json|workers\/default\/(?:worker\.config\.json|bundle\/index\.js|assets\/.+))|migrations\/\d{4}_[a-z0-9_]+\.sql)$/);
  }
  assert(!archive.includes(Buffer.from("MUST_NOT_SHIP")));
  assert(!archive.includes(Buffer.from(root)));
});

test("two clean builds produce identical release bytes despite ambient deployment variables", async () => {
  const archive = await readFile(join(root, "dist/release.tar"));
  execFileSync(process.execPath, [join(root, "scripts/build-release.mjs")], {
    cwd: root,
    env: { ...process.env, PUBLIC_ORIGIN: "MUST_NOT_SHIP_SECOND_ORIGIN", VITE_SECOND: "MUST_NOT_SHIP_SECOND_VALUE", TAR_OPTIONS: "--gzip", TZ: "Pacific/Honolulu", SOURCE_DATE_EPOCH: "12345" },
    stdio: "pipe",
  });
  assert.deepEqual(await readFile(join(root, "dist/release.tar")), archive);
});

test("archive does not depend on source timestamps, insertion order or ambient tar options", async () => {
  const destination = join(scratch, "second.tar");
  const source = join(root, `apps/broker/${workerPath}/bundle/index.js`);
  const previous = await stat(source);
  try {
    await utimes(source, new Date(0), new Date(0));
    await archiveRelease(new Map([...entries].reverse()), destination, scratch);
    assert.deepEqual(await readFile(destination), await readFile(join(root, "dist/release.tar")));
  } finally { await utimes(source, previous.atime, previous.mtime); }
});

test("extracted output dry-runs offline without source, package files, sourcemaps or build config", async () => {
  const extracted = join(scratch, "extracted");
  await mkdir(extracted);
  execFileSync("tar", ["--extract", "--file", join(root, "dist/release.tar"), "--directory", extracted], { env: { PATH: process.env.PATH } });
  for (const [path, content] of entries) assert.deepEqual(await readFile(join(extracted, path)), content);
  // Disable fetch and all TCP connections in the cf process, including telemetry.
  const guard = `import net from 'node:net'; import {syncBuiltinESMExports} from 'node:module'; const deny=()=>{throw new Error('Network forbidden in release dry run')}; globalThis.fetch=deny; net.Socket.prototype.connect=deny; net.connect=deny; net.createConnection=deny; syncBuiltinESMExports();`;
  const env = { PATH: process.env.PATH, HOME: scratch, CI: "true", CF_TELEMETRY: "false", NODE_OPTIONS: `--import=data:text/javascript,${encodeURIComponent(guard)}` };
  const cli = join(root, "node_modules/cf/bin/cf");
  const run = () => {
    const result = spawnSync(process.execPath, [cli, "deploy", "--prebuilt", "--dry-run", "--no-provision"], { cwd: extracted, env, encoding: "utf8" });
    assert.equal(result.status, 0, `${result.stdout}\n${result.stderr}`);
    return `${result.stdout}\n${result.stderr}`;
  };
  assert.match(run(), /dry.run/i);
  const configPath = join(extracted, `${outputPath}/config.json`);
  const config = JSON.parse(await readFile(configPath, "utf8"));
  config.accountId = "00000000000000000000000000000000";
  await writeFile(configPath, JSON.stringify(config));
  const workerConfigPath = join(extracted, `${workerPath}/worker.config.json`);
  const workerConfig = JSON.parse(await readFile(workerConfigPath, "utf8"));
  workerConfig.env = {
    DB: { type: "d1", id: "00000000-0000-4000-8000-000000000000" },
    PUBLIC_ORIGIN: { type: "text", value: "https://broker.example" },
    OIDC_CLIENT_SECRET_STORE: { type: "secrets-store-secret", storeId: "00000000000000000000000000000000", secretName: "MITOMEIN_OIDC_CLIENT_SECRET" },
  };
  await writeFile(workerConfigPath, JSON.stringify(workerConfig));
  const configuredResult = run();
  assert.match(configuredResult, /dry.run/i);
  assert.match(configuredResult, /DB/);
  assert.match(configuredResult, /OIDC_CLIENT_SECRET_STORE/);
  assert.deepEqual(await readFile(join(extracted, `${workerPath}/bundle/index.js`)), entries.get(`${workerPath}/bundle/index.js`));
});

test("unsafe paths and archive limits are rejected before writing a release", async () => {
  for (const path of ["/absolute", "../escape", "./prefix", "a/../b", "a//b", "a\\b", "a\nb", "-option", "a/", "a".repeat(101)]) {
    assert.throws(() => safePath(path), undefined, path);
  }
  await assert.rejects(archiveRelease(new Map(Array.from({ length: maxEntries + 1 }, (_, i) => [`entry${i}`, Buffer.alloc(0)])), join(scratch, "count.tar"), scratch));
  await assert.rejects(archiveRelease(new Map([["huge", { length: maxBytes }]]), join(scratch, "large.tar"), scratch), /128 MiB/);
});

test("links, linked ancestors, hardlinks and special files are not release inputs", async () => {
  const dir = join(scratch, "links");
  await mkdir(dir);
  await writeFile(join(dir, "ordinary"), "synthetic");
  await symlink("ordinary", join(dir, "symbolic"));
  await assert.rejects(regularFile(dir, "symbolic"));
  await symlink(".", join(dir, "ancestor"));
  await assert.rejects(regularFile(dir, "ancestor/ordinary"));
  await link(join(dir, "ordinary"), join(dir, "hard"));
  await assert.rejects(regularFile(dir, "hard"));
  execFileSync("mkfifo", [join(dir, "pipe")]);
  await assert.rejects(regularFile(dir, "pipe"));
});

test("configured build output, extra migration names and dotenv inputs fail closed", async () => {
  const fixture = join(scratch, "fixture");
  await mkdir(join(fixture, "apps/broker"), { recursive: true });
  await mkdir(join(fixture, "apps/console"), { recursive: true });
  await cp(join(root, "apps/broker/.cloudflare"), join(fixture, "apps/broker/.cloudflare"), { recursive: true });
  await cp(join(root, "apps/console/dist"), join(fixture, "apps/console/dist"), { recursive: true });
  await cp(join(root, "apps/broker/src/store/migrations"), join(fixture, "apps/broker/src/store/migrations"), { recursive: true });
  const config = join(fixture, `apps/broker/${outputPath}/config.json`);
  const original = await readFile(config);
  await writeFile(config, JSON.stringify({ ...JSON.parse(original), accountId: "synthetic-account" }));
  await assert.rejects(collectRelease(fixture), /environment-independent/);
  await writeFile(config, original);
  const workerConfigPath = join(fixture, `apps/broker/${workerPath}/worker.config.json`);
  const workerOriginal = await readFile(workerConfigPath);
  await writeFile(workerConfigPath, JSON.stringify({ ...JSON.parse(workerOriginal), env: { SECRET: { type: "text", value: "synthetic" } } }));
  await assert.rejects(collectRelease(fixture), /environment-independent/);
  await writeFile(workerConfigPath, workerOriginal);
  await writeFile(join(fixture, "apps/broker/src/store/migrations/notes.txt"), "do not ship");
  await assert.rejects(collectRelease(fixture), /Unexpected migration/);
  await writeFile(join(fixture, "apps/console/.env.production"), "synthetic");
  await assert.rejects(rejectEnvironmentFiles(fixture), /environment file/);
});
