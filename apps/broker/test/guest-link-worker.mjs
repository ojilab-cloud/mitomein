import { verifyGuestRegistrationPoP } from '../src/domain/hyperv-guest-registration-pop.ts';
import { prepareGuestLink, verifyGuestLink } from '../../../scripts/hyperv-peer/guest-link.mjs';

// Local synthetic check only; not part of the product router or bundle.
export default {
  async fetch(request) {
    try {
      const { action, packet, context, guestThumbprint, observation, fingerprint } = await request.json();
      let result;
      if (action === 'pop') result = await verifyGuestRegistrationPoP(packet, context);
      else if (action === 'prepare') result = await prepareGuestLink(packet, context, guestThumbprint);
      else if (action === 'link') result = await verifyGuestLink(packet, context, guestThumbprint, observation, fingerprint);
      else return new Response(null, { status: 400 });
      return Response.json(result ?? null);
    } catch {
      return new Response(null, { status: 400 });
    }
  },
};
