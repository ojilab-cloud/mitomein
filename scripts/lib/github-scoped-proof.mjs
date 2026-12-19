import { spawnSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';

// The helper contains only a variable reference, never the credential value.
export const credentialHelper = '!f() { if [ "$1" = get ] && [ -n "$GH_TOKEN" ]; then printf "username=x-access-token\\npassword=%s\\n" "$GH_TOKEN"; fi; }; f';
const gitConfig = ['-c', 'credential.helper=', '-c', `credential.helper=${credentialHelper}`,
  '-c', 'credential.useHttpPath=true', '-c', 'http.followRedirects=false'];

export function validateTargets({ allowed, denied, userId, pushBranch }) {
  const repo = /^[A-Za-z0-9][A-Za-z0-9_-]*\/[A-Za-z0-9][A-Za-z0-9_.-]*$/;
  if (!repo.test(allowed) || !repo.test(denied) || allowed.toLowerCase() === denied.toLowerCase()
    || !/^[1-9][0-9]*$/.test(userId) || !/^[A-Za-z0-9][A-Za-z0-9_-]*$/.test(pushBranch)) {
    throw new Error('Invalid proof targets.');
  }
}

export function runScopedProof(options) {
  validateTargets(options);
  const { allowed, denied, userId, pushBranch, token, path = '/usr/local/bin:/usr/bin:/bin',
    gh = 'gh', git = 'git', tempParent = tmpdir(), execute = spawnSync } = options;
  const root = mkdtempSync(join(tempParent, 'mitomein-github-proof-'));
  const results = [];
  const environment = {
    PATH: path, HOME: join(root, 'home'), XDG_CONFIG_HOME: join(root, 'xdg'),
    GH_CONFIG_DIR: join(root, 'gh'), GH_HOST: 'github.com', GH_PROMPT_DISABLED: '1',
    GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '/dev/null', GIT_TERMINAL_PROMPT: '0',
    GIT_ASKPASS: '', SSH_ASKPASS: '', LANG: 'C', LC_ALL: 'C',
  };
  for (const dir of ['home', 'xdg', 'gh', 'work']) mkdirSync(join(root, dir), { mode: 0o700 });
  function command(tool, args, credential = false, cwd = join(root, 'work')) {
    const env = { ...environment };
    if (credential && token) env.GH_TOKEN = token;
    const result = execute(tool, args, { env, cwd, encoding: 'utf8', timeout: 30_000,
      maxBuffer: 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'] });
    return { ok: !result.error && !result.signal && result.status === 0,
      completed: !result.error && !result.signal && Number.isInteger(result.status),
      stdout: result.stdout ?? '', stderr: result.stderr ?? '' };
  }
  function check(name, result, expectation) {
    const met = result.completed && expectation(result);
    results.push({ name, met, outcome: !result.completed ? 'execution-error' : result.ok ? 'success' : 'nonzero-exit' });
    return met;
  }
  const url = repo => `https://github.com/${repo}.git`;
  const api = (endpoint, credential) => command(gh, ['api', '--hostname', 'github.com', '--include', endpoint], credential);
  const status = result => /^HTTP\/\S+\s+(\d{3})\b/m.exec(result.stdout)?.[1];
  try {
    const ghVersion = command(gh, ['--version']);
    const gitVersion = command(git, ['--version']);
    // Emit only numeric versions, even if a tool accidentally prints a secret.
    const version = result => result.ok ? /\b\d+\.\d+(?:\.\d+)?\b/.exec(result.stdout)?.[0] ?? 'unknown' : 'unavailable';
    const versions = { gh: version(ghVersion), git: version(gitVersion) };
    check('no-token.gh-auth', command(gh, ['auth', 'status', '--hostname', 'github.com']), r => !r.ok);
    check('no-token.gh-user', api('user', false), r => !r.ok && status(r) === '401');
    check('no-token.git-allowed-private', command(git, [...gitConfig, 'ls-remote', url(allowed)]), r => !r.ok);
    const prefix = typeof token === 'string' && /^ghu_[A-Za-z0-9_]+$/.test(token);
    results.push({ name: 'scoped.user-token-prefix', met: prefix, outcome: prefix ? 'match' : 'absent-or-wrong-type' });
    // Do not run authenticated probes with an absent or wrong token type.
    if (prefix) {
      check('scoped.gh-auth-environment', command(gh, ['auth', 'status', '--hostname', 'github.com'], true),
        r => r.ok && r.stdout.concat(r.stderr).includes('GH_TOKEN'));
      check('scoped.user-id', command(gh, ['api', '--hostname', 'github.com', 'user', '--jq', '.id'], true),
        r => r.ok && r.stdout.trim() === userId);
      check('scoped.gh-allowed', api(`repos/${allowed}`, true), r => r.ok && status(r) === '200');
      check('scoped.gh-denied-404', api(`repos/${denied}`, true), r => !r.ok && status(r) === '404');
      check('scoped.git-allowed', command(git, [...gitConfig, 'ls-remote', url(allowed)], true), r => r.ok);
      check('scoped.git-denied', command(git, [...gitConfig, 'ls-remote', url(denied)], true), r => !r.ok);
      const clone = command(git, [...gitConfig, 'clone', '--bare', url(allowed), join(root, 'clone.git')], true);
      if (check('scoped.git-clone', clone, r => r.ok)) {
        check('scoped.git-push-dry-run', command(git, [...gitConfig, 'push', '--dry-run', url(allowed),
          `HEAD:refs/heads/${pushBranch}`], true, join(root, 'clone.git')), r => r.ok);
      }
    }
    return { schemaVersion: 1, environment: { platform: process.platform, arch: process.arch, node: process.version },
      versions, targets: { allowed, denied, userId, pushBranch }, results,
      passed: results.every(r => r.met),
      limitations: ['Targets must independently be confirmed private.',
        'Git nonzero exits do not distinguish authentication refusal from transport failure.',
        'A successful push --dry-run does not prove write permission or branch protection enforcement.',
        'M2-M6, including the human role ceiling, token expiry and revocation, require separate live verification.'] };
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}
