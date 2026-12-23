import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { chmodSync, mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { parse } from 'yaml';

const release = parse(readFileSync(new URL('../.github/workflows/release.yml', import.meta.url), 'utf8'));
const sha = 'a'.repeat(40);
const assets = { 'release.tar': 'opaque bytes', 'release.tar.sigstore.json': 'opaque provenance' };
const hash = bytes => createHash('sha256').update(bytes).digest('hex');

// Only the GitHub API is synthetic; the publication shell runs unchanged.
const fakeGh = `#!/usr/bin/env node
const fs = require('node:fs');
const a = process.argv.slice(2), file = process.env.STATE;
const s = JSON.parse(fs.readFileSync(file));
function save() { fs.writeFileSync(file, JSON.stringify(s)); }
function json(x) { console.log(JSON.stringify(x)); }
function missing() { console.error('gh: Not Found (HTTP 404)'); process.exit(1); }
function release() { return {id:42, tag_name:'sha-'+process.env.GITHUB_SHA.slice(0,12), draft:s.draft, assets:s.assets.filter(x=>x.name!==s.omitFromListing).map((x,i)=>({name:x.name,id:i+1,state:s.incompleteUpload?'starter':'uploaded'}))}; }
const endpoint = a.find(x => x.startsWith('repos/'));
const method = a[a.indexOf('--method')+1];
if (s.apiFailure) { console.error('HTTP 503'); process.exit(1); }
if (endpoint.includes('/git/ref/')) { if (!s.tag) missing(); json({object:{type:'commit',sha:s.tag}}); }
else if (endpoint.endsWith('/git/refs')) { if(s.tag) process.exit(1); s.tag=process.env.GITHUB_SHA; save(); }
else if (endpoint.includes('/releases/assets/')) {
  const asset=s.assets[Number(endpoint.split('/').pop())-1];
  process.stdout.write(s.corruptDownload===asset.name ? 'corrupted' : asset.bytes);
}
else if (endpoint.endsWith('/releases/42')) {
  if(method==='PATCH') { s.draft=false; s.published=true; save(); }
  json(release());
}
else if (endpoint.endsWith('/releases')) {
  if(method==='POST') { s.release=true; s.draft=true; save(); json(release()); }
  else { if(!a.includes('--paginate') || !a.includes('--slurp')) process.exit(2); json([[],s.release?[release()]:[]]); }
}
else process.exit(2);
`;
const fakeCurl = `#!/usr/bin/env node
const fs = require('node:fs');
const a=process.argv.slice(2), s=JSON.parse(fs.readFileSync(process.env.STATE));
const name=new URL(a.at(-1)).searchParams.get('name');
if(s.failUpload===name || s.assets.some(x=>x.name===name)) process.exit(1);
s.assets.push({name,bytes:fs.readFileSync(a[a.indexOf('--data-binary')+1].slice(1),'utf8')});
fs.writeFileSync(process.env.STATE,JSON.stringify(s));
console.log('{}');
`;
function publish(state, tar = assets['release.tar']) {
  const root = mkdtempSync(join(tmpdir(), 'mitomein-publish-'));
  try {
    mkdirSync(join(root, 'release'));
    for (const [name, bytes] of Object.entries(assets)) writeFileSync(join(root, 'release', name), name === 'release.tar' ? tar : bytes);
    writeFileSync(join(root, 'state.json'), JSON.stringify(state));
    for (const [name, script] of [['gh', fakeGh], ['curl', fakeCurl]]) {
      writeFileSync(join(root, name), script); chmodSync(join(root, name), 0o755);
    }
    const result = spawnSync('bash', ['-euo', 'pipefail', '-c', release.jobs.publish.steps.at(-1).run], {
      env: { ...process.env, PATH: `${root}:${process.env.PATH}`, RUNNER_TEMP: root,
        GITHUB_REPOSITORY: 'ojilab-cloud/mitomein', GITHUB_SHA: sha, STATE: join(root, 'state.json'),
        GH_TOKEN: 'synthetic-token', EXPECTED_DIGEST: hash(assets['release.tar']) },
      encoding: 'utf8', timeout: 10000,
    });
    return { result, state: JSON.parse(readFileSync(join(root, 'state.json'))) };
  } finally { rmSync(root, { recursive: true, force: true }); }
}

test('publication exposes both exact transferred assets only after upload and readback', () => {
  const output = publish({ assets: [] });
  assert.equal(output.result.status, 0, output.result.stderr);
  assert.equal(output.state.published, true);
  assert.deepEqual(Object.fromEntries(output.state.assets.map(x => [x.name, x.bytes])), assets);
});
test('existing published releases and partial drafts fail without replacing or comparing rebuilt assets', () => {
  for (const draft of [true, false]) {
    const state = { tag: sha, release: true, draft, assets: [{ name: 'release.tar', bytes: 'earlier build' }] };
    const output = publish(state);
    assert.notEqual(output.result.status, 0);
    assert.match(output.result.stderr, /Release or draft .* already exists/);
    assert.match(output.result.stderr, /incomplete draft.*delete only the draft.*keep the tag.*re-run this run/);
    assert.deepEqual(output.state, state);
  }
});
test('tag conflict, API failure, upload interruption and readback corruption never publish', () => {
  for (const state of [
    { tag: 'b'.repeat(40), assets: [] },
    { apiFailure: true, assets: [] },
    { failUpload: 'release.tar.sigstore.json', assets: [] },
    { corruptDownload: 'release.tar', assets: [] },
    { corruptDownload: 'release.tar.sigstore.json', assets: [] },
    { omitFromListing: 'release.tar.sigstore.json', assets: [] },
    { incompleteUpload: true, assets: [] },
  ]) {
    const output = publish(state);
    assert.notEqual(output.result.status, 0);
    assert.notEqual(output.state.published, true);
  }
  assert.notEqual(publish({ assets: [] }, 'changed after signing').result.status, 0);
});
