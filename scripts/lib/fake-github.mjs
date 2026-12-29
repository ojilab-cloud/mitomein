import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { mkdirSync, readFileSync } from 'node:fs';
import { createServer } from 'node:https';
import { join } from 'node:path';

const gitEnv = { PATH: process.env.PATH, HOME: '/proc/self', GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_AUTHOR_NAME: 'fixture', GIT_AUTHOR_EMAIL: 'fixture@example.invalid', GIT_COMMITTER_NAME: 'fixture',
  GIT_COMMITTER_EMAIL: 'fixture@example.invalid' };
export function git(directory, args, input) {
  const output = spawnSync('git', ['-C', directory, ...args], { encoding: 'utf8', env: gitEnv, input });
  assert.equal(output.status, 0, `fixture git ${args[0]} failed`);
  return output.stdout.trim();
}

/** A loopback-only listener. It never logs headers; a request is summarised without its token. */
export async function listen(tls, handler) {
  const server = createServer(tls, (request, response) => {
    handler(request, response).catch(() => { server.failures++; response.destroy(); });
  });
  server.failures = 0;
  server.on('tlsClientError', () => {});
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  return { origin: `https://localhost:${server.address().port}`, failures: () => server.failures,
    /** For new connections only. */
    setTls: next => server.setSecureContext(next),
    async close() { server.closeAllConnections(); await new Promise(done => server.close(done)); } };
}

/** Synthetic private GitHub: real `git http-backend` behind token checks. `tokens`
 * maps a token to the repository IDs it was minted for; revocation removes it. */
export async function createFakeGithub({ directory, tls, tokens, onRequest }) {
  const project = join(directory, 'example/repo.git');
  mkdirSync(project, { recursive: true });
  git(project, ['init', '--quiet', '--bare', '--initial-branch=main']);
  const blob = git(project, ['hash-object', '-w', '--stdin'], 'synthetic fixture\n');
  const tree = git(project, ['mktree'], `100644 blob ${blob}\tfixture.txt\n`);
  const commit = git(project, ['commit-tree', tree, '-m', 'fixture']);
  git(project, ['update-ref', 'refs/heads/main', commit]);

  // Per-run behaviour, replaced by the harness.
  const state = { mode: {}, requests: [] };
  const listener = await listen(tls, async (request, response) => {
    const chunks = [];
    for await (const chunk of request) chunks.push(chunk);
    const { pathname, searchParams, search } = new URL(request.url, 'https://localhost');
    const { mode } = state, authorization = request.headers.authorization;
    if (pathname === '/installation/token' && request.method === 'DELETE') {
      const token = authorization?.replace(/^Bearer /, '');
      state.requests.push('revoke');
      if (mode.revoke === 'drop') return void request.socket.destroy();
      if (mode.revoke) return void response.writeHead(mode.revoke).end();
      return void response.writeHead(tokens.delete(token) ? 204 : 401).end();
    }
    state.requests.push(`${request.method}${authorization ? ' authenticated' : ''}`);
    onRequest(request);
    const redirect = authorization ? mode.redirectAuthenticated : mode.redirectFirst;
    if (redirect) return void response.writeHead(302, { location: `${redirect}${pathname}${search}` }).end();
    const basic = Buffer.from(authorization?.replace(/^Basic /, '') ?? '', 'base64').toString();
    const repositories = basic.startsWith('x-access-token:') ? tokens.get(basic.slice(15)) : undefined;
    if (!repositories || mode.deny) {
      return void response.writeHead(401, { 'www-authenticate': 'Basic realm="synthetic"' }).end();
    }
    // The name may come to denote another repository; the token's ID set does not follow it.
    if (!pathname.startsWith('/example/repo.git/') || !repositories.includes(mode.repositoryId ?? 31)) {
      return void response.writeHead(404).end();
    }
    const service = searchParams.get('service');
    if (!(request.method === 'GET' && pathname.endsWith('/info/refs') && service === 'git-upload-pack')
      && !(request.method === 'POST' && pathname.endsWith('/git-upload-pack'))) return void response.writeHead(403).end();
    const backend = spawn('git', ['http-backend'], { stdio: ['pipe', 'pipe', 'ignore'], env: { ...gitEnv,
      GIT_PROJECT_ROOT: directory, GIT_HTTP_EXPORT_ALL: '1', PATH_INFO: pathname, QUERY_STRING: search.slice(1),
      REQUEST_METHOD: request.method, CONTENT_TYPE: request.headers['content-type'] ?? '',
      HTTP_CONTENT_ENCODING: request.headers['content-encoding'] ?? '', GIT_PROTOCOL: request.headers['git-protocol'] ?? '',
      CONTENT_LENGTH: String(Buffer.concat(chunks).length) } });
    backend.stdin.end(Buffer.concat(chunks));
    const output = [];
    for await (const chunk of backend.stdout) output.push(chunk);
    const result = Buffer.concat(output), split = result.indexOf('\r\n\r\n');
    assert(split > 0, 'http-backend returned no CGI response');
    const headers = Object.fromEntries(result.subarray(0, split).toString().split('\r\n').map(line => line.split(/:\s*/, 2)));
    const { Status = '200', ...rest } = headers;
    response.writeHead(Number.parseInt(Status, 10), rest).end(result.subarray(split + 4));
  });
  return { ...listener, state, commit };
}

export const fixtureTls = { key: readFileSync(new URL('../../fixtures/tls/server-key.pem', import.meta.url)),
  cert: readFileSync(new URL('../../fixtures/tls/server.pem', import.meta.url)) };
