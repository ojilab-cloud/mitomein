import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { lstatSync, readFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { verifyPolicy } from './lib/release-policy.mjs';

try {
  const { values, positionals } = parseArgs({ allowPositionals: true, options: {
    policy: { type: 'string' }, source: { type: 'string' }, bundle: { type: 'string' },
    'trusted-root': { type: 'string' },
  } });
  if (positionals.length !== 1 || !values.policy || !/^[a-f0-9]{40}$/.test(values.source ?? '')) {
    throw Error('Usage: node scripts/verify-release.mjs <tar> --policy <trusted expectations.json> --source <40-digit SHA> [--bundle <bundle>] [--trusted-root <root>]');
  }
  const file = positionals[0];
  const stat = lstatSync(file);
  if (!stat.isFile() || stat.isSymbolicLink() || stat.size < 1 || stat.size > 134217728) throw Error('Invalid release file');
  const policy = JSON.parse(readFileSync(values.policy, 'utf8'));
  const digest = createHash('sha256').update(readFileSync(file)).digest('hex');
  let verified = false;
  let lastError = '';
  for (const signer of policy.allowedSignerDigests) {
    if (!/^[a-f0-9]{40}$/.test(signer)) throw Error('Invalid signer digest');
    const args = ['attestation', 'verify', file, '--repo', policy.repository,
      '--signer-workflow', policy.signerWorkflow, '--signer-digest', signer,
      '--source-ref', policy.sourceRef, '--source-digest', values.source,
      '--deny-self-hosted-runners', '--predicate-type', policy.predicateType, '--format', 'json'];
    if (values.bundle) args.push('--bundle', values.bundle);
    if (values['trusted-root']) args.push('--custom-trusted-root', values['trusted-root']);
    const result = spawnSync('gh', args, { encoding: 'utf8', timeout: 120000, maxBuffer: 16 * 1024 * 1024 });
    if (result.status !== 0) {
      lastError = result.stderr?.trim() || result.error?.message || `gh exited with status ${result.status}`;
      continue;
    }
    try {
      verifyPolicy(JSON.parse(result.stdout), policy, values.source, digest, signer);
      verified = true;
      break;
    } catch { /* Another allowed signer may match; never trust unverified JSON. */ }
  }
  if (!verified) {
    if (lastError) console.error(lastError);
    throw Error('Release attestation verification failed');
  }
  console.log(`Verified ${values.source} sha256:${digest}`);
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}
