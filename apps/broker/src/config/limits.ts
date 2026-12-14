/** H2 values supplied by a Human. No production defaults. All durations use seconds. */
export interface RequestLimits {
  approvalDurationSeconds: number;
  maxGrantDurationSeconds: number;
  permitMaxIssuances: number;
}
export function validRequestLimits(value: RequestLimits | undefined): value is RequestLimits {
  return value !== undefined && value !== null && [value.approvalDurationSeconds, value.maxGrantDurationSeconds,
    value.permitMaxIssuances].every(n => Number.isSafeInteger(n) && n > 0);
}
