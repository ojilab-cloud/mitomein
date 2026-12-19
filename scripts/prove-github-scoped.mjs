import { runScopedProof } from './lib/github-scoped-proof.mjs';

// Launch this script *inside* mitomein run. Only the children get isolated HOME;
// the CLI must retain its original configuration and session storage.
const args = process.argv.slice(2);
if (args.length !== 5 || !/^[a-f0-9]{40}$/.test(args[4])) {
  console.error('Usage: mitomein run [options] -- node scripts/prove-github-scoped.mjs ALLOWED_OWNER/PRIVATE_REPO DENIED_OWNER/PRIVATE_REPO EXPECTED_USER_ID DRY_RUN_BRANCH COMMIT_SHA');
  process.exitCode = 2;
} else {
  try {
    const [allowed, denied, userId, pushBranch, commit] = args;
    const report = runScopedProof({ allowed, denied, userId, pushBranch, token: process.env.GH_TOKEN,
      path: process.env.PATH });
    console.log(JSON.stringify({ ...report, commit }, null, 2));
    process.exitCode = report.passed ? 0 : 1;
  } catch {
    // Never print exceptions from tools, paths, or inherited environment values.
    console.error('Scoped proof failed before a complete report could be produced.');
    process.exitCode = 2;
  }
}
