import { readFileSync, openSync, writeSync, closeSync } from 'node:fs';
import { runScopedLive, validateLiveOptions } from './lib/github-scoped-live.mjs';

const keys = ['clientId', 'userId', 'targetId', 'repositoryId', 'installationId',
  'allowed', 'denied', 'pushBranch', 'commit'];
const args = process.argv.slice(2);
let tty;
try {
  if (args.length !== keys.length || process.stdin.isTTY) throw new Error('Invalid invocation.');
  const options = Object.fromEntries(keys.map((key, index) => [key, args[index]]));
  validateLiveOptions(options);
  // Receive the client secret via an anonymous pipe, never argv, environment or a config file.
  options.clientSecret = readFileSync(0, 'utf8').trim();
  tty = openSync('/dev/tty', 'w');
  const controller = new AbortController();
  for (const signal of ['SIGINT', 'SIGTERM']) process.on(signal, () => controller.abort());
  options.signal = controller.signal;
  options.path = process.env.PATH;
  const report = await runScopedLive(options, {
    showDevice: ({ uri, code }) => writeSync(tty,
      `Authorize this GitHub App in your browser: ${uri}\nDevice user code: ${code}\n`),
  });
  console.log(JSON.stringify(report, null, 2));
  process.exitCode = report.passed ? 0 : 1;
} catch {
  console.error('Live scoped proof failed. Supply the client secret on piped stdin and nine non-secret arguments: CLIENT_ID USER_ID TARGET_ID REPOSITORY_ID INSTALLATION_ID ALLOWED_OWNER/PRIVATE_REPO DENIED_OWNER/PRIVATE_REPO DRY_RUN_BRANCH COMMIT_SHA. An interactive /dev/tty is required.');
  process.exitCode = 2;
} finally {
  if (tty !== undefined) closeSync(tty);
}
