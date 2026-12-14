import type { JwsAlgorithm } from '@mitomein/jws';

/** Operator-supplied H4 and H2 values. No environment or browser input is trusted implicitly. */
export interface ConsoleLoginConfig {
  readonly issuer: string;
  readonly clientId: string;
  readonly clientSecret: string;
  readonly hostedDomain: string;
  readonly algorithms: readonly JwsAlgorithm[];
  readonly consoleOrigin: string;
  readonly sessionLifetimeSeconds: number;
  readonly loginLifetimeSeconds: number;
}

/** Validates runtime configuration as well as TypeScript callers; no implicit trust or lifetime defaults. */
export function validConsoleLoginConfig(config: ConsoleLoginConfig | undefined): config is ConsoleLoginConfig {
  if (!config) return false;
  try {
    const issuer = new URL(config.issuer);
    const origin = new URL(config.consoleOrigin);
    return issuer.protocol === 'https:' && !issuer.username && !issuer.password && !issuer.search && !issuer.hash &&
      origin.protocol === 'https:' && origin.origin === config.consoleOrigin &&
      [config.clientId, config.clientSecret, config.hostedDomain].every(v => typeof v === 'string' && v.trim().length > 0) &&
      Array.isArray(config.algorithms) && config.algorithms.length > 0 &&
      config.algorithms.every(alg => alg === 'RS256' || alg === 'Ed25519') &&
      new Set(config.algorithms).size === config.algorithms.length &&
      [config.sessionLifetimeSeconds, config.loginLifetimeSeconds].every(v => Number.isSafeInteger(v) && v > 0);
  } catch {
    return false;
  }
}
