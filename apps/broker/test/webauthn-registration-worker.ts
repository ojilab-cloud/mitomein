import { base64urlDecode, base64urlEncode } from '@mitomein/base64url';
import { WebauthnRegistrationStore, type VerifiedWebauthnRegistration, type WebauthnRegistrationAuthority } from '../src/store/webauthn-registration.js';

export interface TrialCommand {
  readonly operation: 'challenge' | 'register' | 'remove' | 'resolve';
  /** Null stands for a request that verification refused. */
  readonly value: Readonly<Record<string, string>> | null;
  /** Time at commit, after verification. */
  readonly at: number;
  /** SQL that takes effect while verification is still running. */
  readonly during?: string;
}
/** Test-only authority: it trusts the test body and verifies nothing. It is not
 * imported by any production entry and must never be used as real verification. */
export default {
  async fetch(request: Request, env: { DB: D1Database }): Promise<Response> {
    const command = await request.json() as TrialCommand;
    let clock = 0;
    async function confirm<T>(convert: (value: Readonly<Record<string, string>>) => T) {
      if (command.during) await env.DB.prepare(command.during).run();
      clock = command.at;
      return command.value ? { status: 'verified' as const, value: convert(command.value) }
        : { status: 'unavailable' as const, reason: 'Synthetic refusal' };
    }
    const authority: WebauthnRegistrationAuthority = {
      challenge: () => confirm(v => ({ humanId: v['humanId']!, sessionId: v['sessionId']! })),
      registration: () => confirm((v): VerifiedWebauthnRegistration => ({ humanId: v['humanId']!, sessionId: v['sessionId']!,
        challenge: v['challenge']!, credentialId: base64urlDecode(v['credentialId']!), publicKey: base64urlDecode(v['publicKey']!) })),
      removal: () => confirm(v => ({ humanId: v['humanId']!, sessionId: v['sessionId']!, registrationId: v['registrationId']! })),
    };
    const store = new WebauthnRegistrationStore(env.DB, authority, () => clock);
    try {
      if (command.operation !== 'resolve') return Response.json(await store[command.operation](null));
      const key = await store.resolve(command.value!['humanId']!, command.value!['registrationId']!);
      return Response.json(key.status === 'verified' ? { ...key.value, credentialId: base64urlEncode(key.value.credentialId),
        publicKey: base64urlEncode(key.value.publicKey) } : null);
    } catch { return Response.json('unconfirmed', { status: 503 }); }
  },
};
