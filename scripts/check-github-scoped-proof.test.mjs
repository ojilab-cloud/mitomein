import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, readdirSync, readFileSync, statSync, rmSync, symlinkSync, unlinkSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { test } from 'node:test';
import { credentialHelper, runScopedProof } from './lib/github-scoped-proof.mjs';

// Public synthetic credential, not a GitHub-issued secret.
const token = 'ghu_OFFLINE_SENTINEL_DO_NOT_PERSIST';
const targets = { allowed: 'fixture/allowed', denied: 'fixture/denied', userId: '123', pushBranch: 'proof' };
const node = process.execPath;
const dummy = `#!${node}
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, readdirSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { join } from 'node:path';
const args = process.argv.slice(2);
const env = process.env;
for (const key of ['HOME', 'XDG_CONFIG_HOME', 'GH_CONFIG_DIR']) {
  assert.equal(readdirSync(env[key]).length, 0);
}
for (const key of ['GITHUB_TOKEN', 'GH_ENTERPRISE_TOKEN', 'GITHUB_ENTERPRISE_TOKEN',
  'GIT_CONFIG_COUNT', 'GIT_CONFIG_PARAMETERS', 'GIT_TRACE', 'GIT_CURL_VERBOSE',
  'GIT_DIR', 'GIT_WORK_TREE', 'HTTP_PROXY', 'NETRC', 'NODE_OPTIONS', 'XDG_CACHE_HOME']) {
  assert.equal(env[key], undefined);
}
assert.equal(env.GIT_CONFIG_GLOBAL, '/dev/null');
assert.equal(env.GIT_CONFIG_NOSYSTEM, '1');
assert.equal(env.GIT_TERMINAL_PROMPT, '0');
assert.equal(env.GH_PROMPT_DISABLED, '1');
assert.equal(env.GIT_ASKPASS, '');
assert.equal(env.SSH_ASKPASS, '');
assert.equal(env.GH_HOST, 'github.com');
assert.equal(existsSync(join(env.HOME, '.netrc')), false);
assert.equal(existsSync(join(process.cwd(), '.git')), false);
assert.equal(args.join(' ').includes(env.GH_TOKEN || 'NO_SUCH_SENTINEL'), false);
const authenticated = !!env.GH_TOKEN;
if (args.includes('--version')) { console.log('tool version 2.3.4'); process.exit(0); }
if (process.argv[1].endsWith('/git.mjs') || process.argv[1].endsWith('/git')) {
  assert.ok(args.includes('credential.helper='));
  assert.ok(args.includes('credential.useHttpPath=true'));
  assert.ok(args.includes('http.followRedirects=false'));
  const helper = args.find(a => a.startsWith('credential.helper=!')).slice('credential.helper=!'.length);
  const reply = spawnSync('/bin/sh', ['-c', helper + ' get'], { env, encoding: 'utf8' });
  assert.equal(reply.status, 0);
  assert.equal(reply.stdout, authenticated ? 'username=x-access-token\\npassword=' + env.GH_TOKEN + '\\n' : '');
  for (const operation of ['store', 'erase']) {
    const ignored = spawnSync('/bin/sh', ['-c', helper + ' ' + operation], { env, encoding: 'utf8' });
    assert.equal(ignored.status, 0);
    assert.equal(ignored.stdout, '');
  }
  if (args.includes('clone') && authenticated) mkdirSync(args.at(-1));
  if (args.includes('push')) {
    assert.ok(args.includes('--dry-run'));
    assert.ok(process.cwd().endsWith('clone.git'));
  }
  process.exit(authenticated && !args.some(a => a.includes('/denied')) ? 0 : 1);
}
if (args[0] === 'auth') {
  console.log('source: GH_TOKEN');
  // Deliberately noisy tool output must never escape the harness.
  console.error(env.GH_TOKEN || 'no token');
  process.exit(authenticated ? 0 : 1);
}
if (!authenticated) { console.log('HTTP/2.0 401 Unauthorized'); process.exit(1); }
if (args.includes('--jq')) { console.log('123'); process.exit(0); }
const denied = args.some(a => a.includes('/denied'));
console.log('HTTP/2.0 ' + (denied ? '404 Not Found' : '200 OK'));
console.log(env.GH_TOKEN);
process.exit(denied ? 1 : 0);
`;

function fixture(run) {
  const root = mkdtempSync(join(tmpdir(), 'scoped-proof-test-'));
  try {
    const gh = join(root, 'gh.mjs');
    const git = join(root, 'git.mjs');
    for (const file of [gh, git]) writeFileSync(file, dummy, { mode: 0o700 });
    function scan(dir) {
      for (const name of readdirSync(dir)) {
        const file = join(dir, name);
        if (statSync(file).isDirectory()) scan(file);
        else assert.equal(readFileSync(file).includes(Buffer.from(token)), false, 'credential persisted');
      }
    }
    const calls = [];
    const options = { ...targets, token, gh, git, tempParent: root,
      execute(tool, args, opts) {
        assert.equal(args.join(' ').includes(token), false, 'credential in argv');
        calls.push({ tool, args, opts });
        const result = spawnSync(tool, args, opts);
        scan(root);
        return result;
      } };
    run({ root, options, calls });
    assert.deepEqual(readdirSync(root).sort(), ['gh.mjs', 'git.mjs'], 'temporary proof data survived');
    scan(root);
  } finally { rmSync(root, { recursive: true, force: true }); }
}

test('isolates real child processes, verifies helper, and never returns tool output', () => fixture(({ options, calls }) => {
  const report = runScopedProof(options);
  assert.equal(report.passed, true, JSON.stringify(report));
  assert.equal(report.results.length, 12);
  assert.equal(JSON.stringify(report).includes(token), false);
  assert.equal(calls.some(c => c.args.includes('login')), false);
  assert.equal(calls.filter(c => !c.opts.env.GH_TOKEN).length, 5);
  assert.ok(calls.every(c => !c.opts.env.GITHUB_TOKEN));
  assert.equal(credentialHelper.includes(token), false);
}));

test('missing or wrong-type tokens never start scoped commands', () => fixture(({ options, calls }) => {
  for (const value of [undefined, 'ghs_not_a_user_token']) {
    calls.length = 0;
    const report = runScopedProof({ ...options, token: value });
    assert.equal(report.passed, false);
    assert.equal(calls.length, 5);
    assert.ok(calls.every(c => !c.opts.env.GH_TOKEN));
  }
}));

test('unexpected success, wrong identity, non-404 failure, and execution errors fail closed', () => fixture(({ options }) => {
  for (const fault of ['negative-success', 'identity', 'denied-403', 'timeout', 'clone-failure']) {
    const report = runScopedProof({ ...options, execute(tool, args, opts) {
      if ((fault === 'negative-success' && !opts.env.GH_TOKEN && args.includes('ls-remote'))
        || (fault === 'identity' && args.includes('--jq'))
        || (fault === 'denied-403' && args.includes('repos/fixture/denied'))
        || (fault === 'timeout' && args.includes('--jq'))
        || (fault === 'clone-failure' && args.includes('clone'))) {
        return { status: fault === 'denied-403' || fault === 'clone-failure' ? 1 : 0,
          stdout: fault === 'identity' ? '999' : 'HTTP/2.0 403 Forbidden', stderr: token,
          ...(fault === 'timeout' ? { error: new Error(token), signal: 'SIGTERM' } : {}) };
      }
      return options.execute(tool, args, opts);
    } });
    assert.equal(report.passed, false, fault);
    assert.equal(JSON.stringify(report).includes(token), false);
    if (fault === 'clone-failure') assert.equal(report.results.some(r => r.name === 'scoped.git-push-dry-run'), false);
  }
}));

test('API probes require explicit HTTP status evidence, not just exit codes', () => fixture(({ options }) => {
  for (const fault of ['no-token-no-status', 'no-token-403', 'allowed-no-status', 'allowed-201']) {
    const name = fault.startsWith('no-token') ? 'no-token.gh-user' : 'scoped.gh-allowed';
    const report = runScopedProof({ ...options, execute(tool, args, opts) {
      if ((name === 'no-token.gh-user' && !opts.env.GH_TOKEN && args[0] === 'api' && args.includes('user'))
        || (name === 'scoped.gh-allowed' && args.includes('repos/fixture/allowed'))) {
        return { status: name === 'no-token.gh-user' ? 1 : 0,
          stdout: fault === 'no-token-403' ? 'HTTP/2.0 403 Forbidden'
            : fault === 'allowed-201' ? 'HTTP/2.0 201 Created' : '', stderr: token };
      }
      return options.execute(tool, args, opts);
    } });
    assert.equal(report.passed, false, fault);
    assert.equal(report.results.find(r => r.name === name).met, false, fault);
    assert.ok(report.results.filter(r => r.name !== name).every(r => r.met), fault);
    assert.equal(JSON.stringify(report).includes(token), false);
  }
}));

test('cleanup also runs when a child runner throws a credential-bearing exception', () => fixture(({ options, root }) => {
  assert.throws(() => runScopedProof({ ...options, execute() { throw new Error(token); } }));
  assert.deepEqual(readdirSync(root).sort(), ['gh.mjs', 'git.mjs']);
}));

test('CLI emits only structured results despite poisoned inherited auth, config, and tracing', () => fixture(({ root }) => {
  symlinkSync(join(root, 'gh.mjs'), join(root, 'gh'));
  symlinkSync(join(root, 'git.mjs'), join(root, 'git'));
  try {
    const result = spawnSync(node, ['scripts/prove-github-scoped.mjs', targets.allowed, targets.denied,
      targets.userId, targets.pushBranch, 'a'.repeat(40)], { encoding: 'utf8', env: {
      PATH: root, GH_TOKEN: token, GITHUB_TOKEN: 'ambient-token', GH_ENTERPRISE_TOKEN: 'ambient-token',
      GITHUB_ENTERPRISE_TOKEN: 'ambient-token', GIT_CONFIG_COUNT: '1',
      GIT_CONFIG_KEY_0: 'credential.helper', GIT_CONFIG_VALUE_0: 'ambient-helper',
      GIT_CONFIG_PARAMETERS: 'ambient-config', GIT_TRACE: '1', GIT_CURL_VERBOSE: '1',
      HTTP_PROXY: 'http://ambient.invalid', NETRC: '/ambient/.netrc',
      HOME: '/ambient-home', GH_CONFIG_DIR: '/ambient-gh', XDG_CONFIG_HOME: '/ambient-xdg',
      GIT_DIR: '/ambient-git', GIT_WORK_TREE: '/ambient-worktree',
    } });
    assert.equal(result.status, 0, result.stderr);
    assert.equal(result.stderr, '');
    assert.equal(result.stdout.includes(token), false);
    const report = JSON.parse(result.stdout);
    assert.equal(report.commit, 'a'.repeat(40));
    assert.equal(report.passed, true);
  } finally {
    unlinkSync(join(root, 'gh'));
    unlinkSync(join(root, 'git'));
  }
}));

test('rejects SSH URLs, credential URLs, option injection, and identical targets before launch', () => {
  for (const change of [{ allowed: 'git@github.com:fixture/repo' }, { denied: 'https://token@github.com/a/b' },
    { allowed: '-evil/repo' }, { denied: targets.allowed }, { userId: '1\n2' }, { pushBranch: '--all' }]) {
    assert.throws(() => runScopedProof({ ...targets, ...change, execute() { assert.fail('child launched'); } }));
  }
});
