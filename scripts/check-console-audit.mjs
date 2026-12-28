import assert from 'node:assert/strict';
import { mkdir, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { build } from 'vite';

const output = resolve('target/console-audit-browser');
await mkdir(output, { recursive: true });
const bundle = await build({ configFile: false, logLevel: 'warn', build: {
  write: false, minify: false, target: 'node24', ssr: true,
  lib: { entry: resolve('apps/broker/test/e2e/console-audit-browser.ts'), formats: ['es'], fileName: 'check' },
  rollupOptions: { external: [/^node:/, 'miniflare', 'playwright-core', 'vite'] },
} });
const chunks = (Array.isArray(bundle) ? bundle : [bundle])[0].output.filter(item => item.type === 'chunk');
assert.equal(chunks.length, 1);
const path = resolve(output, 'check.mjs');
await writeFile(path, chunks[0].code);
await import(pathToFileURL(path).href);
