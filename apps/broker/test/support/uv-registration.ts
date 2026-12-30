import { base64urlEncode } from '@mitomein/base64url';
import type { Miniflare } from 'miniflare';
import type { TrialCommand } from '../webauthn-registration-worker.js';

/** Registers and removes through the real store behind hyperv-direct-worker.ts, so
 * issuance tests depend on its transitions. The credential itself is synthetic. */
export function uvRegistrations(runtime: Pick<Miniflare, 'dispatchFetch'>, origin: string, sessionId: string) {
  const actor = { humanId: 'owner', sessionId };
  const run = async (operation: TrialCommand['operation'], value: Record<string, string>, at: number): Promise<unknown> =>
    (await runtime.dispatchFetch(`${origin}/test/webauthn`, { method: 'POST',
      body: JSON.stringify({ operation, value: { ...actor, ...value }, at } satisfies TrialCommand) })).json();
  const generate = async () => {
    const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
    return base64urlEncode(new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey)));
  };
  return {
    /** Pass the key of a removed registration to register the same key again. */
    async register(at: number, publicKey?: string) {
      const key = publicKey ?? await generate();
      const issued = await run('challenge', {}, at) as { challenge: string };
      const id = await run('register', { challenge: issued.challenge, publicKey: key,
        credentialId: base64urlEncode(crypto.getRandomValues(new Uint8Array(32))) }, at);
      if (typeof id !== 'string' || id === 'unconfirmed') throw new Error('Registration refused');
      return { id, publicKey: key };
    },
    remove: (registrationId: string, at: number) => run('remove', { registrationId }, at),
  };
}
