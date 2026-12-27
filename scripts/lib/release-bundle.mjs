import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { constants } from "node:fs";
import { lstat, mkdir, mkdtemp, open, readdir, readFile, rename, rm, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";

export const outputPath = ".cloudflare/output/v0";
export const workerPath = `${outputPath}/workers/default`;
export const maxBytes = 128 * 1024 * 1024;
export const maxEntries = 10_000;
const genericRoot = { buildContext: { isPreview: false, mode: "production" } };
const genericWorker = {
  name: "mitomein-broker",
  compatibilityDate: "2026-10-01",
  compatibilityFlags: ["webcrypto_modern_algorithms"],
  assets: { notFoundHandling: "none" },
  triggers: [{ type: "scheduled", schedule: "*/5 * * * *" }],
  workersDev: false,
  previewUrls: false,
  manifest: { type: "partial", mainModule: "index.js", modules: {} },
};

export function safePath(path) {
  assert.match(path, /^[A-Za-z0-9_.\/-]+$/, `Unsafe release path: ${path}`);
  assert(!path.startsWith("/") && !path.startsWith("-"));
  assert(path.split("/").every((part) => part && part !== "." && part !== ".."));
  // Avoid GNU/PAX long-path extension entries: the release uses only regular ustar files.
  assert(Buffer.byteLength(path) <= 100, `Release path exceeds 100 bytes: ${path}`);
  return path;
}

export async function regularFile(root, path) {
  safePath(path);
  const parts = path.split("/");
  for (let i = 1; i < parts.length; i++) {
    assert((await lstat(join(root, ...parts.slice(0, i)))).isDirectory(), `Not a real directory: ${path}`);
  }
  const metadata = await lstat(join(root, path));
  assert(metadata.isFile() && metadata.nlink === 1, `Not a standalone regular file: ${path}`);
  const handle = await open(join(root, path), constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const stat = await handle.stat();
    assert(stat.isFile() && stat.nlink === 1, `Not a standalone regular file: ${path}`);
    assert(stat.size <= maxBytes, `Release input too large: ${path}`);
    return await handle.readFile();
  } finally {
    await handle.close();
  }
}

export async function rejectEnvironmentFiles(root) {
  for (const dir of ["", "apps/console", "apps/broker"]) {
    for (const name of await readdir(join(root, dir))) {
      assert(!/^\.(env|dev\.vars)(\.|$)/.test(name), `Remove environment file before release build: ${join(dir, name)}`);
    }
  }
  const publicFiles = (await readdir(join(root, "apps/console/public"))).sort();
  assert.deepEqual(publicFiles, ["_headers", "_redirects", "manifest.webmanifest", "seal.svg"], "Unexpected Console public input");
  for (const name of publicFiles) await regularFile(root, `apps/console/public/${name}`);
}

export async function collectRelease(root) {
  const entries = new Map();
  let tarBytes = 1024;
  async function add(source, destination) {
    safePath(destination);
    assert(!entries.has(destination), `Duplicate release entry: ${destination}`);
    const content = await regularFile(root, source);
    tarBytes += 512 + Math.ceil(content.length / 512) * 512;
    assert(tarBytes <= maxBytes, "Release exceeds 128 MiB");
    entries.set(destination, content);
    assert(entries.size <= maxEntries, "Too many release entries");
  }
  for (const [path, expected] of [[`${outputPath}/config.json`, genericRoot], [`${workerPath}/worker.config.json`, genericWorker]]) {
    await add(`apps/broker/${path}`, path);
    assert.deepEqual(JSON.parse(entries.get(path).toString()), expected, "Release requires an environment-independent production build");
  }
  await add(`apps/broker/${workerPath}/bundle/index.js`, `${workerPath}/bundle/index.js`);
  const assets = ["_headers", "_redirects", "index.html", "licenses.txt", "manifest.webmanifest", "seal.svg"];
  const generated = await readdir(join(root, "apps/console/dist/assets"));
  assert(generated.some((name) => /^index-[A-Za-z0-9_-]+\.js$/.test(name)), "Missing Console script");
  assert(generated.some((name) => /^index-[A-Za-z0-9_-]+\.css$/.test(name)), "Missing Console stylesheet");
  for (const name of generated.sort()) {
    assert.match(name, /^index-[A-Za-z0-9_-]+\.(js|css)$/, `Unexpected Console asset: ${name}`);
    assets.push(`assets/${name}`);
  }
  for (const asset of assets) {
    await add(`apps/broker/${workerPath}/assets/${asset}`, `${workerPath}/assets/${asset}`);
    assert.deepEqual(entries.get(`${workerPath}/assets/${asset}`), await regularFile(root, `apps/console/dist/${asset}`), "Console/cf assets differ");
  }
  const migrationDir = "apps/broker/src/store/migrations";
  const migrations = (await readdir(join(root, migrationDir))).sort();
  assert(migrations.length > 0, "Missing migrations");
  const numbers = new Set();
  for (const name of migrations) {
    assert.match(name, /^\d{4}_[a-z0-9_]+\.sql$/, `Unexpected migration: ${name}`);
    assert(!numbers.has(name.slice(0, 4)), "Duplicate migration number");
    numbers.add(name.slice(0, 4));
    await add(`${migrationDir}/${name}`, `migrations/${name}`);
  }
  return entries;
}

export async function archiveRelease(entries, destination, scratchRoot) {
  assert(entries.size > 0 && entries.size <= maxEntries, "Invalid release entry count");
  const stage = await mkdtemp(join(scratchRoot, ".release-stage-"));
  try {
    let tarBytes = 1024;
    const paths = [...entries.keys()].sort();
    for (const path of paths) {
      safePath(path);
      const content = entries.get(path);
      tarBytes += 512 + Math.ceil(content.length / 512) * 512;
      assert(tarBytes <= maxBytes, "Release exceeds 128 MiB");
      await mkdir(dirname(join(stage, path)), { recursive: true });
      await writeFile(join(stage, path), content, { mode: 0o600 });
    }
    execFileSync("tar", ["--create", "--format=ustar", "--blocking-factor=1", "--mtime=@0", "--owner=0", "--group=0", "--numeric-owner", "--mode=0644", "--no-recursion", "--null", "--verbatim-files-from", "--file", join(stage, "release.tar"), "--files-from=-"], {
      cwd: stage,
      input: Buffer.from(`${paths.join("\0")}\0`),
      env: { PATH: process.env.PATH, LC_ALL: "C", TZ: "UTC" },
    });
    const archive = await readFile(join(stage, "release.tar"));
    assert(archive.length <= maxBytes, "Release exceeds 128 MiB");
    await mkdir(dirname(destination), { recursive: true });
    // Rename replaces a previous artifact atomically and never follows an output-file symlink.
    await rename(join(stage, "release.tar"), destination);
  } finally {
    await rm(stage, { recursive: true, force: true });
  }
}
