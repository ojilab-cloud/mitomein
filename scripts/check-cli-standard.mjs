import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync, symlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import { createCliHttpsHarness, isolatedCli } from './lib/cli-https-harness.mjs';

const h = await createCliHttpsHarness({ executable: isolatedCli() });
try {
  const { permit, policy, revoke } = await h.delegate();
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
  async function run(script, { approval, code = 0, stdout = '', applications = 1 } = {}) {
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
      const { application } = (await h.browser(path)).json();
      assert.equal(application.state, 'pending');
      assert.equal((await h.browser(`${path}/decision`, { action: approval, reviewHash: application.reviewHash })).status, 200);
      judged = true;
    }
    const [actualCode, signal] = await exit;
    assert.equal(signal, null, 'non-TTY script timed out');
    assert.equal(actualCode, code, 'non-TTY exit code changed');
    assert.equal(actualStdout, stdout, 'child stdout changed');
    assert.equal(judged, Boolean(approval), 'approval URL was not usable during the wait');
    h.outputs.push({ stdout: actualStdout, stderr });
    const submissions = h.requests.slice(beforeRequests).filter(r => r.method === 'POST' && r.path === '/v1/requests');
    // Approval polls resubmit the same application, not new requests.
    assert.equal(new Set(submissions.map(r => JSON.parse(r.body).applicationId)).size, applications);
    const calls = JSON.parse(readFileSync(callsPath, 'utf8')).slice(beforeCalls);
    const recipients = calls.filter(call => call.args[0] !== 'remote');
    if (code === 0 || code === 17) {
      assert.equal(recipients.length, applications);
      for (const recipient of recipients) assert.ok(stderr.includes(`${recipient.tool} stderr\n`), 'child stderr was lost');
      issued += recipients.length;
    } else assert.equal(recipients.length, 0, 'denied script started a workload');
    await h.assertReported(issued);
    assert.ok(readFileSync(recordPath).equals(record), 'script must reuse the named session');
    assert.equal(await h.count('cli_logins'), logins, 'script must not silently pair again');
    return recipients;
  }
  const enable = 'eval "$(mitomein shell)"; ';
  const branches = 'gh api repos/example/repo/branches';
  for (const [command, expectedArgs] of [
    ['git clone https://github.com/example/repo.git copy', ['clone', 'https://github.com/example/repo.git', 'copy']],
    ['git fetch', ['fetch', 'origin']],
    ['git pull --ff-only origin main', ['pull', '--ff-only', 'origin', 'main']],
    [branches, ['api', '--method', 'GET', '--hostname', 'github.com', 'repos/example/repo/branches']],
  ]) {
    const tool = command.startsWith('git ') ? 'git' : 'gh';
    const [recipient] = await run(enable + command, { stdout: `${tool} stdout\n` });
    const actual = [...recipient.args];
    while (actual[0] === '-c') actual.splice(0, 2);
    assert.deepEqual(actual, expectedArgs);
  }
  await run('mitomein github git clone https://github.com/example/repo.git exit-17', { code: 17, stdout: 'git stdout\n' });
  await run('mitomein github gh api repos/example/repo/commits --jq exit-17', { code: 17, stdout: 'gh stdout\n' });
  await run(enable + `git fetch; ${branches}`, { stdout: 'git stdout\ngh stdout\n', applications: 2 });
  for (const command of ['git push origin feature', 'git clone https://github.com/example/other.git',
    'gh api repos/example/repo', 'gh issue list -R example/repo', 'gh api graphql']) {
    await run(enable + command, { code: 2, applications: 0 });
  }
  await revoke(permit.id);
  const approval = await policy('ApprovalRequest');
  await run(enable + branches, { approval: 'approve', stdout: 'gh stdout\n' });
  writeFileSync(scope.configPath, JSON.stringify({ ...config, approvalWaitSeconds: 0 }));
  await run(enable + branches, { code: 4 });
  writeFileSync(scope.configPath, JSON.stringify(config));
  await run(enable + 'git clone https://github.com/example/repo.git', { approval: 'reject', code: 4 });
  await revoke(approval.id);
  await run(enable + branches, { code: 4 });
  await h.assertSafe([decoy, seed], new Set([recordPath]));
  assert.equal(existsSync(join(scope.home, '.git-credentials')), false);
  console.log('Standard adapter acceptance passed: opt-in noninteractive Bash and explicit CLI, operation scopes, real Git helper path/store/erase, non-TTY streams/exit, approval and rejection, reuse and honest offline revocation reports.');
} finally {
  await h.close();
}
