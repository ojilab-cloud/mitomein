import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync, symlinkSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { createInterface } from 'node:readline';
// GitHub-hosted runners disallow unshare's uid_map. Use the same Docker
// isolation locally and in CI, without mounting host credentials or toolchains.
if (process.argv[2] !== '--isolated-network') {
  const { buildCliExecutable } = await import('./lib/cli-https-harness.mjs');
  const executable = buildCliExecutable();
  assert.notEqual(process.getuid(), 0, 'run this test as a non-root host user');
  const mounts = ['scripts', 'apps/broker', 'packages', 'fixtures', 'node_modules',
    'package.json', 'tsconfig.json', 'tsconfig.base.json'].flatMap(path => [
    '--mount', `type=bind,src=${resolve(path)},dst=/project/${path},readonly`,
  ]);
  const result = spawnSync('docker', ['run', '--rm', '--init', '--network', 'none',
    '--user', `${process.getuid()}:${process.getgid()}`, '--cap-drop', 'ALL',
    '--security-opt', 'no-new-privileges', '--read-only', '--tmpfs', '/tmp:rw,exec,mode=1777',
    ...mounts, '--mount', `type=bind,src=${executable},dst=/mitomein,readonly`,
    '--workdir', '/project', '--env', 'HOME=/tmp', '--env', 'CI=true',
    'node:24.24.0-trixie@sha256:d1ad65ef0c4244223de9fb5fb5752cf756231585484fd1de67e1d66e156ca4c5',
    'node', 'scripts/check-cli-standard.mjs', '--isolated-network'], { stdio: 'inherit' });
  assert.equal(result.error, undefined, 'Docker is required; this test cannot be skipped');
  assert.equal(result.status, 0, 'isolated standard adapter test failed');
  process.exit(0);
}
assert.notEqual(process.getuid(), 0, 'isolated test must remain non-root');
const status = readFileSync('/proc/self/status', 'utf8');
assert.match(status, /^CapEff:\s+0+$/m, 'isolated test must have no effective capabilities');
assert.match(status, /^NoNewPrivs:\s+1$/m, 'isolated test must not gain privileges');
const interfaces = readFileSync('/proc/net/dev', 'utf8').split('\n').slice(2).filter(line => line.includes(':'));
assert.deepEqual(interfaces.map(line => line.split(':')[0].trim()), ['lo'], 'external interfaces must not exist');

const { createCliHttpsHarness } = await import('./lib/cli-https-harness.mjs');
const { cliPermitPolicyId } = await import('./lib/cli-delegation-fixture.mjs');
const h = await createCliHttpsHarness({ executable: '/mitomein', githubPermissions: {
  metadata: 'read', contents: 'write', issues: 'read', pull_requests: 'write', checks: 'read',
} });
try {
  const scope = h.scope('standard');
  const recordPath = join(scope.home, 'mitomein/dev');
  assert.equal((await h.command(scope, { command: 'login', session: 'dev', decision: 'approve' })).code, 0);
  const record = readFileSync(recordPath);
  const seed = record.subarray(5, 37).toString('base64url');
  const logins = await h.count('cli_logins');
  const config = { ...scope.runConfig, providerRevocation: 'recipient', connectTimeoutSeconds: 1,
    requestTimeoutSeconds: 2, approvalWaitSeconds: 10 };
  writeFileSync(scope.configPath, JSON.stringify(config));
  writeFileSync(join(scope.path, 'repositories.json'), JSON.stringify({
    owner: 'example', organizationId: 2, installationId: 1, repositories: { repo: 3 }, session: 'dev',
  }));
  const setId = 'i'.repeat(43);
  await h.db.prepare(`INSERT INTO permission_sets
    (id, human_id, name, description, permissions, created_at, retired_at)
    VALUES (?, 'human', 'standard-gh', 'Synthetic fixture', ?, ?, NULL)`)
    .bind(setId, JSON.stringify(['checks:read', 'issues:read', 'pull_requests:read', 'pull_requests:write'].map(operation => ({
      provider: 'github', resource: 'github:repository:3', operation: `github:${operation}`,
    }))), h.now() - 1).run();
  await h.db.prepare(`INSERT INTO delegation_policies
    (id, human_id, name, description, condition, permission_set_id, rule, expires_at, max_grant_duration, created_at, revoked_at)
    VALUES (?, 'human', 'standard-gh', 'Synthetic fixture', ?, ?, 'Permit', ?, 300, ?, NULL)`)
    .bind('j'.repeat(43), JSON.stringify({ kind: 'cli' }), setId, h.now() + 1000, h.now() - 1).run();

  const realGit = spawnSync('/bin/sh', ['-c', 'command -v git'], {
    env: { PATH: process.env.PATH, HOME: scope.home }, encoding: 'utf8',
  }).stdout.trim();
  assert.ok(realGit.startsWith('/'), 'real Git must be installed');
  const callsPath = join(scope.path, 'calls.json');
  writeFileSync(callsPath, '[]');
  const tools = `#!${process.execPath}
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { basename } from 'node:path';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
const args = process.argv.slice(2), tool = basename(process.argv[1]);
const callsPath = ${JSON.stringify(callsPath)};
const call = { tool, args };
const calls = JSON.parse(readFileSync(callsPath, 'utf8')); calls.push(call);
writeFileSync(callsPath, JSON.stringify(calls));
assert.equal(process.stdin.isTTY, undefined);
assert.equal(process.stdout.isTTY, undefined);
assert.equal(process.stderr.isTTY, undefined);
assert.equal(process.env.HOME, '/proc/self');
assert.equal(process.env.GH_CONFIG_DIR, '/proc/self');
assert.equal(process.env.GIT_CONFIG_GLOBAL, '/dev/null');
assert.equal(process.env.GIT_CONFIG_NOSYSTEM, '1');
for (const key of ['GITHUB_TOKEN', 'GH_ENTERPRISE_TOKEN', 'GITHUB_ENTERPRISE_TOKEN', 'SSH_AUTH_SOCK',
  'GIT_CONFIG_COUNT', 'GIT_CONFIG_PARAMETERS', 'HTTP_PROXY', 'NODE_OPTIONS']) assert.equal(process.env[key], undefined);
if (tool === 'git' && args[0] === 'remote') {
  assert.deepEqual(args, args.includes('--push') ? ['remote', 'get-url', '--all', '--push', 'origin'] : ['remote', 'get-url', '--all', 'origin']);
  assert.equal(process.env.GH_TOKEN, undefined);
  console.log('https://github.com/example/repo.git'); process.exit(0);
}
assert.ok(process.env.GH_TOKEN && createHash('sha256').update(process.env.GH_TOKEN).digest('hex') === ${JSON.stringify(createHash('sha256').update(h.token).digest('hex'))}, 'child must receive only the issued synthetic credential');
assert.equal(args.join(' ').includes(process.env.GH_TOKEN), false, 'credential must not enter argv');
if (tool === 'git') {
  const settings = [];
  while (args[0] === '-c') { settings.push(...args.splice(0, 2)); }
  // This is the actual child reached through the CLI adapter, not the isolated unit fixture.
  assert.equal(process.env.GIT_ALLOW_PROTOCOL, 'https');
  assert.ok(settings.includes('credential.helper='));
  for (const setting of ['credential.useHttpPath=true', 'http.extraHeader=', 'http.followRedirects=false',
    'core.askPass=', 'submodule.recurse=false', 'fetch.recurseSubmodules=false', 'push.recurseSubmodules=no',
    'core.hooksPath=/dev/null']) assert.ok(settings.includes(setting));
  function credential(operation, path, extra = '') {
    return spawnSync(${JSON.stringify(realGit)}, [...settings, 'credential', operation], {
      env: process.env, input: 'protocol=https\\nhost=github.com\\npath=' + path + '\\n' + extra + '\\n', encoding: 'utf8', timeout: 5000,
    });
  }
  for (const path of ['example/repo', 'example/repo.git']) {
    const accepted = credential('fill', path);
    assert.equal(accepted.status, 0);
    assert.ok(accepted.stdout.includes('password=' + process.env.GH_TOKEN), 'exact target helper failed');
  }
  const rejected = credential('fill', 'example/other.git');
  assert.notEqual(rejected.status, 0);
  assert.equal(rejected.stdout, '');
  assert.equal(rejected.stderr.includes(process.env.GH_TOKEN), false);
  for (const operation of ['approve', 'reject']) {
    const ignored = credential(operation, 'example/repo.git', 'username=x-access-token\\npassword=' + process.env.GH_TOKEN + '\\n');
    assert.equal(ignored.status, 0); assert.equal(ignored.stdout, ''); assert.equal(ignored.stderr, '');
  }
  const helper = settings.find(setting => setting.startsWith('credential.helper=!')).slice('credential.helper=!'.length);
  for (const operation of ['store', 'erase']) {
    const ignored = spawnSync('/bin/sh', ['-c', helper + ' "$@"', 'helper', operation], {
      env: process.env, input: 'password=' + process.env.GH_TOKEN + '\\n', encoding: 'utf8', timeout: 5000,
    });
    assert.equal(ignored.status, 0); assert.equal(ignored.stdout, ''); assert.equal(ignored.stderr, '');
  }
}
process.stdout.write(tool + ' stdout\\n');
process.stderr.write(tool + ' stderr\\n');
process.exit(args.includes('exit-17') ? 17 : 0);
`;
  for (const tool of ['git', 'gh']) writeFileSync(join(scope.path, tool), tools, { mode: 0o700 });
  symlinkSync(h.executable, join(scope.path, 'mitomein'));
  const decoy = 'synthetic-parent-standard-decoy';
  const env = { PATH: `${scope.path}:/usr/bin:/bin`, HOME: scope.home, XDG_RUNTIME_DIR: scope.home,
    MITOMEIN_CONFIG: scope.configPath, GH_TOKEN: decoy, GITHUB_TOKEN: decoy, GH_ENTERPRISE_TOKEN: decoy,
    GITHUB_ENTERPRISE_TOKEN: decoy, SSH_AUTH_SOCK: '/synthetic/no-agent', GIT_CONFIG_COUNT: '1',
    GIT_CONFIG_KEY_0: 'credential.helper', GIT_CONFIG_VALUE_0: 'synthetic-no-helper', HTTP_PROXY: 'http://synthetic.invalid' };
  let issued = 0;
  async function run(script, { approval, code = 0, stdout, permissions } = {}) {
    const beforeCalls = JSON.parse(readFileSync(callsPath, 'utf8')).length;
    const beforeRequests = h.requests.length;
    const child = spawn('/bin/bash', ['--noprofile', '--norc', '-eu', '-c', script], {
      cwd: scope.path, env, stdio: ['ignore', 'pipe', 'pipe'], timeout: 20000,
    });
    const exit = once(child, 'close');
    let actualStdout = '', stderr = '', judged = false;
    child.stdout.on('data', data => { actualStdout += data; });
    for await (const line of createInterface({ input: child.stderr })) {
      stderr += line + '\n';
      if (!approval || judged || !line.includes('#request=')) continue;
      const url = new URL(line.slice(line.indexOf('https://')));
      assert.equal(url.origin, h.origin);
      const path = `/v1/console/requests/${url.hash.slice('#request='.length)}`;
      const detail = (await h.browser(path)).json();
      assert.equal(detail.state, 'pending');
      assert.equal((await h.browser(`${path}/decision`, { action: approval, contentHash: detail.contentHash })).status, 200);
      judged = true;
    }
    const [actualCode, signal] = await exit;
    assert.equal(signal, null, 'non-TTY script timed out');
    assert.equal(actualCode, code, 'non-TTY exit code changed');
    assert.equal(actualStdout, stdout, 'child stdout changed');
    assert.equal(judged, Boolean(approval), 'approval URL was not usable during the wait');
    h.outputs.push({ stdout: actualStdout, stderr });
    const submissions = h.requests.slice(beforeRequests).filter(r => r.method === 'POST' && r.path === '/v1/requests');
    assert.equal(submissions.length, permissions.length);
    for (let i = 0; i < permissions.length; i++) {
      const body = JSON.parse(submissions[i].body);
      assert.deepEqual(body.github, { installationId: 1, organizationId: 2, repositoryIds: [3], permissions: permissions[i] });
      assert.equal(body.grantDurationSeconds, 120);
    }
    const calls = JSON.parse(readFileSync(callsPath, 'utf8')).slice(beforeCalls);
    const recipients = calls.filter(call => call.args[0] !== 'remote');
    if (code === 0 || code === 17) {
      assert.equal(recipients.length, permissions.length);
      for (const recipient of recipients) assert.ok(stderr.includes(`${recipient.tool} stderr\n`), 'child stderr was lost');
      issued += recipients.length;
    } else assert.equal(recipients.length, 0, 'denied script started a workload');
    assert.equal(await h.count('issuances'), issued);
    assert.equal(h.providerCalls, issued);
    const rows = (await h.db.prepare('SELECT revocation_actor, revocation_state FROM issuances').all()).results;
    assert.ok(rows.every(row => row.revocation_actor === 'recipient' && row.revocation_state === 'failed'),
      'offline provider failure must be reported, never claimed as confirmed');
    assert.ok(readFileSync(recordPath).equals(record), 'script must reuse the named session');
    assert.equal(await h.count('cli_logins'), logins, 'script must not silently pair again');
    return recipients;
  }
  const checkRuns = `repos/example/repo/commits/${'a'.repeat(40)}/check-runs`;
  const read = { metadata: 'read', contents: 'read' };
  const write = { metadata: 'read', contents: 'write' };
  const metadata = { metadata: 'read' };
  const issue = { metadata: 'read', issues: 'read' };
  const create = { metadata: 'read', pull_requests: 'write' };
  const merge = { metadata: 'read', pull_requests: 'read', contents: 'write' };
  const enable = 'eval "$(mitomein shell)"; ';
  for (const [command, permission, expectedArgs] of [
    ['git clone https://github.com/example/repo.git copy', read, ['clone', 'https://github.com/example/repo.git', 'copy']],
    ['git fetch', read, ['fetch', 'origin']],
    ['git pull --ff-only origin main', read, ['pull', '--ff-only', 'origin', 'main']],
    ['git push --dry-run origin feature', write, ['push', '--dry-run', 'origin', 'feature']],
    ['gh issue list -R example/repo --limit 5', issue, ['issue', 'list', '--limit', '5', '-R', 'example/repo']],
    ['gh pr create -R example/repo --head feature --title Title --body Body', create,
      ['pr', 'create', '--head', 'feature', '--title', 'Title', '--body', 'Body', '-R', 'example/repo']],
    ['gh pr merge 12 -R example/repo --squash', merge, ['pr', 'merge', '12', '--squash', '-R', 'example/repo']],
    ['gh api repos/example/repo/check-runs/12/annotations', { ...metadata, checks: 'read' },
      ['api', '--method', 'GET', '--hostname', 'github.com', 'repos/example/repo/check-runs/12/annotations']],
    [`gh api ${checkRuns}`, { ...metadata, checks: 'read' }, ['api', '--method', 'GET', '--hostname', 'github.com', checkRuns]],
    ['gh api repos/example/repo', metadata, ['api', '--method', 'GET', '--hostname', 'github.com', 'repos/example/repo']],
  ]) {
    const tool = command.startsWith('git ') ? 'git' : 'gh';
    const [recipient] = await run(enable + command, { stdout: `${tool} stdout\n`, permissions: [permission] });
    const actual = [...recipient.args];
    while (actual[0] === '-c') actual.splice(0, 2);
    assert.deepEqual(actual, expectedArgs);
  }
  await run('mitomein github git clone https://github.com/example/repo.git exit-17', {
    code: 17, stdout: 'git stdout\n', permissions: [read],
  });
  await run('mitomein github gh api repos/example/repo --jq exit-17', {
    code: 17, stdout: 'gh stdout\n', permissions: [metadata],
  });
  await run(enable + 'git fetch; gh issue list -R example/repo', {
    stdout: 'git stdout\ngh stdout\n', permissions: [read, issue],
  });
  const approvalId = 'a'.repeat(43);
  await h.db.prepare(`INSERT INTO delegation_policies
    (id, human_id, name, description, condition, permission_set_id, rule, expires_at, max_grant_duration, created_at, revoked_at)
    SELECT ?, human_id, 'standard-approval', description, condition, permission_set_id, 'ApprovalRequest',
      expires_at, max_grant_duration, created_at, NULL FROM delegation_policies WHERE id = ?`)
    .bind(approvalId, cliPermitPolicyId).run();
  await h.db.prepare('UPDATE delegation_policies SET revoked_at = ? WHERE id = ?').bind(h.now(), cliPermitPolicyId).run();
  await run(enable + 'gh api repos/example/repo', { approval: 'approve', stdout: 'gh stdout\n', permissions: [metadata] });
  writeFileSync(scope.configPath, JSON.stringify({ ...config, approvalWaitSeconds: 0 }));
  await run(enable + 'gh api repos/example/repo', { code: 4, stdout: '', permissions: [metadata] });
  writeFileSync(scope.configPath, JSON.stringify(config));
  await run(enable + 'git clone https://github.com/example/repo.git', {
    approval: 'reject', code: 4, stdout: '', permissions: [read],
  });
  await h.db.prepare('UPDATE delegation_policies SET revoked_at = ? WHERE id = ?').bind(h.now(), approvalId).run();
  await run(enable + 'gh api repos/example/repo', { code: 4, stdout: '', permissions: [metadata] });
  await h.assertSafe([decoy, seed], new Set([recordPath]));
  assert.equal(existsSync(join(scope.home, '.git-credentials')), false);
  console.log('Standard adapter acceptance passed: opt-in noninteractive Bash and explicit CLI, operation scopes, real Git helper path/store/erase, non-TTY streams/exit, approval and rejection, reuse and honest offline revocation reports.');
} finally {
  await h.close();
}
