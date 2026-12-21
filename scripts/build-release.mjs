import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { archiveRelease, collectRelease, rejectEnvironmentFiles } from "./lib/release-bundle.mjs";

const root = fileURLToPath(new URL("../", import.meta.url));
if (process.argv.length !== 2) throw new Error("Usage: pnpm run release:bundle (no arguments)");
await rejectEnvironmentFiles(root);
// Neither deployment variables, VITE_* nor NODE_OPTIONS enter the release build.
execFileSync("pnpm", ["run", "build"], {
  cwd: root,
  stdio: "inherit",
  env: { PATH: process.env.PATH, HOME: process.env.HOME, CI: "true", CF_TELEMETRY: "false", LC_ALL: "C", TZ: "UTC" },
});
await archiveRelease(await collectRelease(root), `${root}dist/release.tar`, root);
console.log("Created dist/release.tar (environment-independent cf prebuilt output and migrations)");
