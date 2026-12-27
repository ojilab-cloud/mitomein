import { execFileSync } from "node:child_process";
import { globSync, readFileSync } from "node:fs";
import { dirname, relative, resolve, sep } from "node:path";
import ts from "typescript";

const read = (file) => JSON.parse(readFileSync(file, "utf8"));
const root = read("package.json");
const manifests = new Map();
const violations = [];
const exact = /^\d+\.\d+\.\d+(?:-[\w.-]+)?$/;

for (const file of globSync(["package.json", "apps/*/package.json", "packages/*/package.json"])) {
  const pkg = read(file);
  const dir = dirname(file);
  if (manifests.has(pkg.name)) violations.push(`${file}: duplicate workspace name`);
  manifests.set(pkg.name, pkg);
  if (pkg.packageManager && pkg.packageManager !== root.packageManager) {
    violations.push(`${file}: package manager must match the root`);
  }
  for (const [name, version] of Object.entries(pkg.devDependencies ?? {})) {
    if (!exact.test(version) || name === "wrangler") violations.push(`${file}: unexpected ${name}@${version}`);
  }
  if (pkg.peerDependencies || pkg.optionalDependencies) violations.push(`${file}: review runtime dependencies`);
  if (dir !== ".") checkSource(dir, pkg);
}

function consoleDependency(pkg, target) {
  const name = target === "solid-js/web" ? "solid-js" : target;
  return pkg.name === "@mitomein/console" && (name === "solid-js" || name === "lit") && exact.test(pkg.dependencies?.[name]);
}

for (const pkg of manifests.values()) {
  for (const [name, version] of Object.entries(pkg.dependencies ?? {})) {
    if (name !== "solid-js/web" && consoleDependency(pkg, name)) continue;
    const dep = manifests.get(name);
    if (version !== "workspace:*" || !dep) {
      violations.push(`${pkg.name}: runtime dependency must be local: ${name}`);
    } else if (pkg.mitomein?.kind === "standard" && dep.mitomein?.kind !== "standard") {
      violations.push(`${pkg.name}: standard packages cannot depend on ${name}`);
    }
  }
}

function checkSource(dir, pkg) {
  const src = resolve(dir, "src");
  for (const file of globSync("**/*.{ts,tsx,js,mts,mjs,cts,cjs}", { cwd: src })) {
    const path = resolve(src, file);
    const code = ts.createSourceFile(file, readFileSync(path, "utf8"), ts.ScriptTarget.Latest);
    function inspect(node) {
      if (pkg.name === "@mitomein/console" && ts.isIdentifier(node) &&
          /^(innerHTML|outerHTML|insertAdjacentHTML|localStorage|indexedDB|serviceWorker|setInterval)$/.test(node.text)) {
        violations.push(`${path}: forbidden Console API: ${node.text}`);
      }
      if (ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) {
        if (node.moduleSpecifier) checkSpecifier(node.moduleSpecifier);
      } else if (ts.isImportEqualsDeclaration(node)) {
        violations.push(`${path}: use ESM imports`);
      } else if (ts.isCallExpression(node) &&
        (node.expression.kind === ts.SyntaxKind.ImportKeyword || node.expression.getText(code) === "require")) {
        checkSpecifier(node.arguments[0]);
      }
      ts.forEachChild(node, inspect);
    }
    function checkSpecifier(specifier) {
      if (!specifier || !ts.isStringLiteralLike(specifier)) {
        violations.push(`${path}: non-literal module specifier`);
        return;
      }
      const target = specifier.text;
      if (target.startsWith("./") || target.startsWith("../")) {
        const destination = resolve(dirname(path), target);
        const rel = relative(src, destination);
        if (relative(resolve(), destination).split(sep).some(part => part === "test" || part === "tests")) {
          violations.push(`${path}: production source cannot import test code: ${target}`);
          return;
        }
        if (rel !== ".." && !rel.startsWith(".." + sep)) return;
      } else if (pkg.dependencies?.[target] === "workspace:*" || consoleDependency(pkg, target)) {
        return;
      }
      violations.push(`${path}: import outside the declared boundary: ${target}`);
    }
    inspect(code);
  }
}

const cargo = JSON.parse(execFileSync("cargo", ["metadata", "--locked", "--offline", "--no-deps", "--format-version", "1"], { encoding: "utf8" }));
for (const pkg of cargo.packages) {
  for (const dep of pkg.dependencies) {
    if (!dep.path && !(dep.req.startsWith("=") && exact.test(dep.req.slice(1)))) {
      violations.push(`${pkg.name}: unpinned crate ${dep.name}`);
    }
  }
}
const cargoTree = execFileSync("cargo", ["tree", "-p", "mitomein", "-p", "mitomein-github-app", "--locked", "--offline", "-e", "normal"], { encoding: "utf8" });
for (const crate of ["webpki-roots", "rustls-native-certs", "rustls-platform-verifier", "openssl-probe"]) {
  if (new RegExp(`\\b${crate} v`).test(cargoTree)) {
    violations.push(`mitomein / mitomein-github-app: implicit TLS trust roots are forbidden: ${crate}`);
  }
}
if (violations.length) {
  console.error(violations.join("\n"));
  process.exitCode = 1;
}
