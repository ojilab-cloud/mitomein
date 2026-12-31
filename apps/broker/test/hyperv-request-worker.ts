import { base64urlDecode } from '@mitomein/base64url';
import { createDaIssuanceState } from '../src/domain/da-issuance.js';
import { EnvironmentDaIssuer, type CurrentEnvironment } from '../src/domain/environment-authentication.js';
import type { Evidence } from '../src/domain/policy.js';
import { hypervRequestTrial, verifyHypervRequest } from '../src/http/hyperv-request.js';

const verified = <T>(value: T): Evidence<T> => ({ status: 'verified', value });
const permissions = [{ resource: 'repository:1', operation: 'write' }];

/** Test entry only. Keys, VM/user association, current state and UV are synthetic;
 * the isolated D1 holds registrations but no CLI Session. */
export default {
  async fetch(incoming: Request, env: { DB: D1Database; CHALLENGE: string }) {
    const reject = () => Response.json({ status: 'rejected', delegations: 0 }, { status: 401 });
    const proof = await verifyHypervRequest(env.DB, incoming, {
      payload: base64urlDecode(incoming.headers.get('x-trial-host-payload') ?? ''),
      signature: base64urlDecode(incoming.headers.get('x-trial-host-signature') ?? ''),
    }, verified({ humanId: 'owner', host: 'host', guest: 'guest-1', challenge: env.CHALLENGE }),
      { publicOrigin: 'https://broker.example', clockSkewSeconds: 0, maxValiditySeconds: 60 }, 10, hypervRequestTrial);
    if (proof.status !== 'verified') return reject();
    const { request, guest, attestation } = proof.value;
    const context = request.operation.context;
    const current: CurrentEnvironment = { human: 'owner', host: 'host', loginGeneration: 'login-1', vm: 'vm-1',
      runGeneration: 'run-1', workload: 'workload', presenterKeyRef: guest.presenterKeyRef, login: 'active',
      running: true, revoked: false, hostRegistered: true, guestRegistrationId: guest.id, vmPermissionUntil: 100, loginUntil: 100 };
    const state = createDaIssuanceState({ human: 'owner', maxTtl: 40, now: 10 }, verified({ human: 'owner', approvals: [],
      policies: [{ binding: { delegator: { kind: 'human', id: 'owner' }, delegatee: 'workload', recipient: 'local', useMode: 'direct' },
        allowsRedelegation: false, policy: { id: 'policy', delegator: 'owner', permissionSetId: 'set',
          condition: { kind: 'hyperv', target: { kind: 'all-vms', host: 'host' } }, rule: 'Permit', validFrom: 0,
          validUntil: 100, maxGrantDuration: 40, permissions } }] }));
    const result = new EnvironmentDaIssuer(state, () => { throw new Error('Reusable UV must not consume'); }).issue(10, {
      request: verified(request), current: verified(current), policy: verified({ policyId: 'policy', limits: {}, uvMode: 'reusable' }), selection: null,
      evidence: verified({ authentication: { context, actor: 'workload', sessionId: 'synthetic-vm-auth', sessionUntil: 100 },
        attestation, uv: { kind: 'uv', mode: 'reusable', observedAt: 0, validUntil: 100,
          human: 'owner', host: 'host', loginGeneration: 'login-1' } }),
      checks: { presenter: verified({ context, presenterKeyRef: request.presenterKeyRef, sessionUntil: 100 }),
        verifier: verified({ context, permissions, audience: 'broker' }), authority: verified(permissions), mandatoryApproval: verified([]) },
    });
    return Response.json({ status: result.status, delegations: result.state.delegations.length,
      ...(result.status === 'issued' ? { requestDigest: request.requestDigest, delegation: result.delegation } : {}) });
  },
};
