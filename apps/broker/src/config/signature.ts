/** Human-selected limits, in integer Unix seconds. No production defaults. */
export interface SignatureConfig {
  publicOrigin: string;
  clockSkewSeconds: number;
  maxValiditySeconds: number;
}

export function signatureConfig(value: unknown): SignatureConfig | undefined {
  if (typeof value !== "object" || value === null) return undefined;
  const candidate = value as Partial<SignatureConfig>;
  const { publicOrigin, clockSkewSeconds, maxValiditySeconds } = candidate;
  if (typeof publicOrigin !== "string" || typeof clockSkewSeconds !== "number" || !Number.isSafeInteger(clockSkewSeconds)
    || clockSkewSeconds < 0 || typeof maxValiditySeconds !== "number" || !Number.isSafeInteger(maxValiditySeconds) || maxValiditySeconds <= 0) return undefined;
  try {
    const url = new URL(publicOrigin);
    if (url.protocol !== "https:" || url.origin !== publicOrigin || url.username || url.password) return undefined;
  } catch { return undefined; }
  return { publicOrigin, clockSkewSeconds, maxValiditySeconds };
}
