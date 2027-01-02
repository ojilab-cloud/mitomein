import type { CurrentRegistration } from '../../src/domain/authenticated-subject.js';

/** An active CLI registration, whose session is also its principal. */
export const cliRegistration = (session: string, delegator: string, validUntil: number): CurrentRegistration => ({
  principal: session, delegator, active: true,
  binding: { method: 'cli', id: session, keyThumbprint: `key-${session}`, validUntil },
});
