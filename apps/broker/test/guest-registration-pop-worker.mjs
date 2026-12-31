import { verifyGuestRegistrationPoP } from '../src/domain/hyperv-guest-registration-pop.ts';

export default {
  async fetch(request) {
    const { packet, context } = await request.json();
    return Response.json((await verifyGuestRegistrationPoP(packet, context)) ?? null);
  },
};
