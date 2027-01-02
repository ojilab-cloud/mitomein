import * as fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { assertionExpiresAt, proofTimesAccepted } from '../src/domain/assertion-time.js';

const instant = fc.integer({ min: 1_000, max: 4_000_000_000 });
// Concentrate on both sides of every limit instead of the whole integer range.
const near = (...points: number[]) => fc.oneof(...points.map(p => fc.integer({ min: p - 2, max: p + 2 })));
const notATime = fc.constantFrom(-1, 0.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1);

describe('assertion issuance time', () => {
  const basis = fc.option(near(0, 120, 300, 600, 86_400));

  it('ends at the earliest of the lifetime and every adopted basis, or issues nothing', async () => {
    await fc.assert(fc.property(instant, fc.array(basis, { minLength: 1, maxLength: 5 }), fc.option(near(2, 300, 600), { nil: undefined }),
      (issuedAt, offsets, lifetime) => {
        const expiresAt = assertionExpiresAt(issuedAt, offsets.map(o => o === null ? null : issuedAt + o), lifetime);
        const bounds = [lifetime ?? 300, ...offsets.filter(o => o !== null)];
        if (bounds.some(b => b <= 0) || (lifetime ?? 300) > 600) { expect(expiresAt).toBeNull(); return; }
        // Exactly one of the bounds, and none of them is exceeded.
        expect(bounds).toContain(expiresAt! - issuedAt);
        expect(bounds.every(b => expiresAt! - issuedAt <= b)).toBe(true);
      }));
  });

  it('issues nothing without a basis or from an unusable time', async () => {
    await fc.assert(fc.property(instant, notATime, (issuedAt, bad) => {
      expect(assertionExpiresAt(issuedAt, [])).toBeNull();
      expect(assertionExpiresAt(bad, [null])).toBeNull();
      expect(assertionExpiresAt(issuedAt, [null, bad])).toBeNull();
      expect(assertionExpiresAt(issuedAt, [null], bad)).toBeNull();
    }));
    expect(assertionExpiresAt(Number.MAX_SAFE_INTEGER, [null])).toBeNull();
  });
});

describe('presentation time', () => {
  const fresh = (now: number) => ({ createdAt: now, expiresAt: now + 60 });

  it('limits an assertion by its age and its own expiry, not by its whole lifetime', async () => {
    await fc.assert(fc.property(instant, near(1, 300, 600, 3_600), near(0, 300, 600), (issuedAt, lifetime, age) => {
      const now = issuedAt + age;
      expect(proofTimesAccepted(now, { issuedAt, expiresAt: issuedAt + lifetime }, fresh(now)))
        .toBe(age >= 0 && age < Math.min(lifetime, 300));
    }));
  });

  it('limits a proof of possession by its whole lifetime, even just after signing', async () => {
    await fc.assert(fc.property(instant, near(1, 60, 300), near(0, 60), (createdAt, lifetime, age) => {
      const now = createdAt + age;
      expect(proofTimesAccepted(now, { issuedAt: now, expiresAt: now + 300 }, { createdAt, expiresAt: createdAt + lifetime }))
        .toBe(lifetime <= 60 && age >= 0 && age < lifetime);
    }));
  });

  it('rejects any value that is not a time', async () => {
    await fc.assert(fc.property(instant, notATime, fc.nat(4), (now, bad, position) => {
      const t = [now, now, now + 300, now, now + 60];
      const accepts = (v: number[]) => proofTimesAccepted(v[0]!, { issuedAt: v[1]!, expiresAt: v[2]! }, { createdAt: v[3]!, expiresAt: v[4]! });
      expect(accepts(t)).toBe(true);
      expect(accepts(t.with(position, bad))).toBe(false);
    }));
  });
});
