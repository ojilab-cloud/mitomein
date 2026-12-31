import { describe, expect, it } from 'vitest';
import { evaluateAuthenticationFreshness, type FreshnessEvidence, type FreshnessSelection } from '../src/domain/authentication-freshness.js';

const policy = { attestationMaxAge: 20, uvMaxAge: 50 };
const evidence: FreshnessEvidence = {
  attestation: { observedAt: 10, validUntil: 90 }, uv: { observedAt: 0, validUntil: 90 },
};
const evaluate = (now: number, value: FreshnessEvidence, selection: FreshnessSelection | null = null,
  limits: FreshnessSelection = policy) => evaluateAuthenticationFreshness(now, { status: 'verified', value }, limits, selection);
const until = (validUntil: number) => ({ status: 'verified', value: { validUntil } });

describe('independent attestation and UV freshness', () => {
  it('defaults to five minutes and 24 hours, which Policy cannot extend', () => {
    const long = { attestation: { observedAt: 86200, validUntil: 200000 }, uv: { observedAt: 0, validUntil: 200000 } };
    for (const limits of [{}, { attestationMaxAge: 301, uvMaxAge: 86401 }]) {
      expect(evaluate(86200, long, null, limits)).toEqual(until(86400));
      expect(evaluate(86200, { ...long, uv: { ...long.uv, observedAt: 86200 } }, null, limits)).toEqual(until(86500));
      expect(evaluate(86400, long, null, limits).status).toBe('unavailable');
    }
  });

  it('refreshes only the observed factor', () => {
    expect(evaluate(10, evidence)).toEqual(until(30));
    expect(evaluate(30, evidence).status).toBe('unavailable');
    const attestationRefreshed = { ...evidence, attestation: { observedAt: 40, validUntil: 90 } };
    expect(evaluate(40, attestationRefreshed)).toEqual(until(50));
    expect(evaluate(50, { ...evidence, attestation: { observedAt: 50, validUntil: 90 } }).status).toBe('unavailable');
    const uvRefreshed = { ...evidence, uv: { observedAt: 29, validUntil: 90 } };
    expect(evaluate(29, uvRefreshed)).toEqual(until(30));
    expect(evaluate(30, uvRefreshed).status).toBe('unavailable');
  });

  it('allows selection only to tighten Policy, with absence retaining both Policy limits', () => {
    for (const selection of [null, {}, { attestationMaxAge: 200 }, { uvMaxAge: 500 }]) {
      expect(evaluate(10, evidence, selection)).toEqual(until(30));
    }
    expect(evaluate(10, evidence, { attestationMaxAge: 5 })).toEqual(until(15));
    expect(evaluate(10, evidence, { uvMaxAge: 12 })).toEqual(until(12));
    for (const invalid of [0, -1, 1.5, NaN, Infinity, undefined, null]) {
      for (const field of ['attestationMaxAge', 'uvMaxAge'] as const) {
        const limits: FreshnessSelection = {};
        Object.assign(limits, { [field]: invalid });
        expect(evaluate(10, evidence, limits).status).toBe('unavailable');
        expect(evaluate(10, evidence, null, limits).status).toBe('unavailable');
      }
    }
  });

  it('requires verified evidence and rejects future, expired and unrepresentable time bounds', () => {
    expect(evaluateAuthenticationFreshness(10, { status: 'unavailable', reason: 'UV missing' }, policy, null).status).toBe('unavailable');
    for (const field of ['attestation', 'uv'] as const) {
      for (const observation of [
        { observedAt: 11, validUntil: 90 }, { observedAt: 0, validUntil: 10 }, { observedAt: 10, validUntil: 10 },
        { observedAt: NaN, validUntil: 90 }, { observedAt: 0, validUntil: Infinity },
      ]) expect(evaluate(10, { ...evidence, [field]: observation }).status).toBe('unavailable');
      expect(evaluate(10, { ...evidence, [field]: { ...evidence[field], validUntil: 11 } })).toEqual(until(11));
    }
    const max = Number.MAX_SAFE_INTEGER;
    const latest = { observedAt: max - 1, validUntil: max };
    expect(evaluate(max - 1, { attestation: latest, uv: latest }).status).toBe('unavailable');
  });
});
