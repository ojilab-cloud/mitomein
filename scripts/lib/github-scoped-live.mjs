import { spawn } from 'node:child_process';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { validateTargets } from './github-scoped-proof.mjs';

const apiRoot = 'https://api.github.com';
const proofScript = fileURLToPath(new URL('../prove-github-scoped.mjs', import.meta.url));
const positiveId = value => /^[1-9][0-9]*$/.test(value) && Number.isSafeInteger(Number(value));
const userToken = value => typeof value === 'string' && /^ghu_[A-Za-z0-9_]+$/.test(value);
const requireMatch = condition => { if (!condition) throw new Error('Verification failed.'); };

export function validateLiveOptions(options) {
  validateTargets(options);
  requireMatch(/^[A-Za-z0-9_.]{1,100}$/.test(options.clientId)
    && ['userId', 'targetId', 'repositoryId', 'installationId'].every(key => positiveId(options[key]))
    && /^[a-f0-9]{40}$/.test(options.commit));
}

// This is a separate process, not an imported invocation of the proof harness.
// No inherited environment (including base credentials or Node injection flags) is forwarded.
export function executeScopedProof(options, token, signal) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [proofScript, options.allowed, options.denied,
      options.userId, options.pushBranch, options.commit], {
      env: { PATH: options.path ?? '/usr/local/bin:/usr/bin:/bin', GH_TOKEN: token },
      stdio: ['ignore', 'pipe', 'pipe'], signal, timeout: 600_000,
    });
    let output = '';
    let oversized = false;
    child.stdout.on('data', chunk => {
      if (output.length + chunk.length > 128 * 1024) { oversized = true; child.kill(); }
      else output += chunk;
    });
    child.stderr.resume(); // Never forward tool diagnostics, even on failure.
    child.on('error', reject);
    child.on('close', (code, killed) => {
      try {
        requireMatch(!oversized && !killed && (code === 0 || code === 1));
        const report = JSON.parse(output);
        const expected = ['no-token.gh-auth', 'no-token.gh-user', 'no-token.git-allowed-private',
          'scoped.user-token-prefix', 'scoped.gh-auth-environment', 'scoped.user-id',
          'scoped.gh-allowed', 'scoped.gh-denied-404', 'scoped.git-allowed',
          'scoped.git-denied', 'scoped.git-clone', 'scoped.git-push-dry-run'];
        requireMatch(report.schemaVersion === 1 && report.results?.length === expected.length);
        const results = expected.map((name, i) => {
          const result = report.results[i];
          requireMatch(result.name === name && typeof result.met === 'boolean'
            && ['success', 'nonzero-exit', 'execution-error', 'match', 'absent-or-wrong-type'].includes(result.outcome));
          // For Contents read, dry-run push is diagnostic only. It cannot establish write access.
          return { name, met: result.met, outcome: result.outcome,
            required: name !== 'scoped.git-push-dry-run' };
        });
        const versions = Object.fromEntries(['gh', 'git'].map(tool => {
          const version = report.versions?.[tool];
          requireMatch(typeof version === 'string' && /^(\d+\.\d+(?:\.\d+)?|unknown|unavailable)$/.test(version));
          return [tool, version];
        }));
        resolve({ results, versions, passed: results.every(r => r.required ? r.met : r.outcome !== 'execution-error') });
      } catch { reject(new Error('Proof child failed.')); }
    });
  });
}

export async function runScopedLive(options, dependencies = {}) {
  validateLiveOptions(options);
  const { clientSecret } = options;
  requireMatch(typeof clientSecret === 'string' && /^[A-Za-z0-9_\-]{1,200}$/.test(clientSecret));
  const { request = fetch, sleep = ms => delay(ms, undefined, { signal: options.signal }),
    now = Date.now, showDevice, prove = executeScopedProof } = dependencies;
  requireMatch(typeof showDevice === 'function');
  const basic = `Basic ${Buffer.from(`${options.clientId}:${clientSecret}`).toString('base64')}`;
  const tokenPath = `/applications/${options.clientId}/token`;
  const report = { schemaVersion: 1, commit: options.commit,
    environment: { platform: process.platform, arch: process.arch, node: process.version },
    targets: Object.fromEntries(['clientId', 'userId', 'targetId', 'repositoryId', 'installationId',
      'allowed', 'denied', 'pushBranch'].map(key => [key, options[key]])),
    stages: [], revocations: [], passed: false };
  let base;
  let scoped;
  let stage = 'device';
  async function call(url, method = 'GET', body, authorization, cleanup = false) {
    const response = await request(url, { method, redirect: 'error',
      signal: cleanup ? AbortSignal.timeout(30_000)
        : AbortSignal.any([AbortSignal.timeout(30_000), ...(options.signal ? [options.signal] : [])]),
      headers: { Accept: 'application/json', 'Content-Type': 'application/json',
        'User-Agent': 'mitomein-scoped-live-proof',
        ...(url.startsWith(`${apiRoot}/`) ? { 'X-GitHub-Api-Version': '2022-11-28' } : {}),
        ...(authorization ? { Authorization: authorization } : {}) },
      ...(body ? { body: JSON.stringify(body) } : {}) });
    const data = response.status === 204 ? null : await response.json();
    return { status: response.status, data };
  }
  const api = (path, method, body, auth = basic, cleanup = false) => call(`${apiRoot}${path}`, method, body, auth, cleanup);
  const bearer = token => `Bearer ${token}`;
  function installationMatches(data) {
    const installation = data?.installation;
    const permissions = installation?.permissions;
    return data?.app?.client_id === options.clientId && String(data?.user?.id) === options.userId
      // The documented scoped-installation shape has no installation id.
      // Bind the supplied id through the scoped repository-list endpoint below.
      && String(installation?.account?.id) === options.targetId
      && installation?.repository_selection === 'selected'
      && permissions?.contents === 'read'
      && Object.entries(permissions).every(([key, value]) =>
        (key === 'contents' || key === 'metadata') && value === 'read');
  }
  function repositoryMatches(repo) {
    return String(repo?.id) === options.repositoryId && repo?.private === true
      && repo?.full_name?.toLowerCase() === options.allowed.toLowerCase()
      && String(repo?.owner?.id) === options.targetId;
  }
  try {
    const device = await call('https://github.com/login/device/code', 'POST', { client_id: options.clientId });
    requireMatch(device.status === 200 && /^[A-Za-z0-9_-]+$/.test(device.data?.device_code)
      && /^[A-Z0-9-]{4,32}$/.test(device.data?.user_code)
      && device.data?.verification_uri === 'https://github.com/login/device'
      && Number.isSafeInteger(device.data?.expires_in) && device.data.expires_in > 0 && device.data.expires_in <= 1800
      && Number.isSafeInteger(device.data?.interval ?? 5) && (device.data.interval ?? 5) >= 5);
    const deadline = now() + device.data.expires_in * 1000;
    let interval = device.data.interval ?? 5;
    showDevice({ uri: device.data.verification_uri, code: device.data.user_code });
    stage = 'authorization';
    while (true) {
      requireMatch(now() + interval * 1000 < deadline);
      await sleep(interval * 1000);
      const result = await call('https://github.com/login/oauth/access_token', 'POST', {
        client_id: options.clientId, device_code: device.data.device_code,
        grant_type: 'urn:ietf:params:oauth:grant-type:device_code',
      });
      // Retain a returned credential before any other validation so finally can revoke it.
      if (typeof result.data?.access_token === 'string' && result.data.access_token) base = result.data.access_token;
      requireMatch(result.status === 200 && now() < deadline);
      if (base) { requireMatch(userToken(base) && !result.data.error); break; }
      if (result.data?.error === 'authorization_pending') continue;
      if (result.data?.error === 'slow_down') {
        interval = Math.max(interval + 5, Number.isSafeInteger(result.data.interval) ? result.data.interval : 0);
        continue;
      }
      throw new Error('Device authorization failed.');
    }
    report.stages.push({ name: stage, met: true });
    stage = 'identity-and-private-target';
    const identity = await api('/user', 'GET', undefined, bearer(base));
    requireMatch(identity.status === 200 && String(identity.data?.id) === options.userId);
    const target = await api(`/repos/${options.allowed}`, 'GET', undefined, bearer(base));
    const denied = await api(`/repos/${options.denied}`, 'GET', undefined, bearer(base));
    requireMatch(target.status === 200 && repositoryMatches(target.data)
      && denied.status === 200 && denied.data?.private === true
      && denied.data?.full_name?.toLowerCase() === options.denied.toLowerCase()
      && String(denied.data?.id) !== options.repositoryId);
    report.stages.push({ name: stage, met: true });
    stage = 'scope-and-check';
    const issued = await api(`${tokenPath}/scoped`, 'POST', { access_token: base,
      target_id: Number(options.targetId), repository_ids: [Number(options.repositoryId)],
      permissions: { contents: 'read' } });
    if (typeof issued.data?.token === 'string' && issued.data.token) scoped = issued.data.token;
    requireMatch(issued.status === 200 && userToken(scoped) && scoped !== base);
    // The creation response and an independent token check must agree.
    const checked = await api(tokenPath, 'POST', { access_token: scoped });
    requireMatch(installationMatches(issued.data) && checked.status === 200 && installationMatches(checked.data));
    const expiry = issued.data.expires_at;
    requireMatch(expiry === null || (typeof expiry === 'string' && Number.isFinite(Date.parse(expiry)) && Date.parse(expiry) > now()));
    report.expiresAt = expiry === null ? null : new Date(expiry).toISOString(); // Measurement, not an expiry policy.
    const repositories = await api(`/user/installations/${options.installationId}/repositories?per_page=100`,
      'GET', undefined, bearer(scoped));
    requireMatch(repositories.status === 200 && repositories.data?.total_count === 1
      && repositories.data?.repositories?.length === 1 && repositoryMatches(repositories.data.repositories[0]));
    report.stages.push({ name: stage, met: true });
    stage = 'proof-child';
    const proofOptions = { ...report.targets, commit: options.commit, path: options.path };
    report.proof = await prove(proofOptions, scoped, options.signal);
    requireMatch(report.proof.passed);
    report.stages.push({ name: stage, met: true });
    report.passed = true;
  } catch {
    report.stages.push({ name: stage, met: false });
  } finally {
    // Revoke individually: never delete the grant or disturb other authorizations.
    for (const [kind, token] of [['scoped', scoped], ['base', base]]) {
      if (!token) continue;
      let deleted = false;
      let rejected = false;
      try {
        const deletion = await api(tokenPath, 'DELETE', { access_token: token }, basic, true);
        deleted = deletion.status === 204;
        const checked = await api(tokenPath, 'POST', { access_token: token }, basic, true);
        const user = await api('/user', 'GET', undefined, bearer(token), true);
        rejected = checked.status === 404 && user.status === 401;
      } catch { /* Unknown cleanup outcome is explicitly not success. */ }
      report.revocations.push({ kind, deleted, rejected });
      if (!deleted || !rejected) report.passed = false;
    }
  }
  return report;
}
