export const githubWebhookLimit = 1024 * 1024;
const events = ['installation', 'installation_repositories', 'installation_target'] as const;
export interface GithubEvent {
  v: 1;
  installationId: number;
  deliveryId: string | null;
  event: typeof events[number];
  action: string | null;
}
export type GithubEventProducer = Pick<Queue<GithubEvent>, 'send'>;
const record = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value);
const metadata = (value: unknown): string | null => typeof value === 'string' && value.length <= 128 ? value : null;

/** Verify raw bytes before parsing. Never persist the body or apply event deltas. */
export async function receiveGithubWebhook(request: Request, secret: unknown, queue: unknown): Promise<Response> {
  const reply = (status: number) => new Response(null, { status, headers: { 'Cache-Control': 'no-store' } });
  if (typeof secret !== 'string' || !secret.length || !record(queue) || typeof queue.send !== 'function') return reply(503);
  const length = request.headers.get('Content-Length');
  if (length !== null && /^\d+$/.test(length) && Number(length) > githubWebhookLimit) return reply(413);
  const chunks: Uint8Array[] = [];
  let size = 0;
  const reader = request.body?.getReader();
  if (reader) {
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        size += value.byteLength;
        if (size > githubWebhookLimit) { void reader.cancel().catch(() => {}); return reply(413); }
        chunks.push(value);
      }
    } finally { reader.releaseLock(); }
  }
  const body = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) { body.set(chunk, offset); offset += chunk.byteLength; }
  const signature = request.headers.get('X-Hub-Signature-256');
  if (!signature || !/^sha256=[a-fA-F0-9]{64}$/.test(signature)) return reply(401);
  const bytes = Uint8Array.from(signature.slice(7).match(/../g)!, hex => Number.parseInt(hex, 16));
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['verify']);
  if (!await crypto.subtle.verify('HMAC', key, bytes, body)) return reply(401);
  const event = request.headers.get('X-GitHub-Event');
  if (!events.includes(event as typeof events[number])) return reply(204);
  let payload: unknown;
  try { payload = JSON.parse(new TextDecoder('utf-8', { fatal: true, ignoreBOM: false }).decode(body)); } catch { return reply(400); }
  if (!record(payload) || !record(payload.installation) || typeof payload.installation.id !== 'number'
    || !Number.isSafeInteger(payload.installation.id) || payload.installation.id <= 0) return reply(400);
  const message: GithubEvent = { v: 1, installationId: payload.installation.id,
    deliveryId: metadata(request.headers.get('X-GitHub-Delivery')), event: event as GithubEvent['event'], action: metadata(payload.action) };
  try { await (queue as unknown as GithubEventProducer).send(message); } catch { return reply(503); }
  return reply(202);
}
