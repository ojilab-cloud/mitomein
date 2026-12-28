/** Legacy defaults are independent of the opt-in ceiling for explicit owner selections. */
export interface CliLoginLifetimes {
  readonly loginLifetimeSeconds: number;
  readonly cliSessionLifetimeSeconds: number;
  readonly workloadSessionLifetimeSeconds: number;
  readonly maxSessionHours?: number;
}

export function validCliLoginLifetimes(value: CliLoginLifetimes | undefined): value is CliLoginLifetimes {
  return !!value && [value.loginLifetimeSeconds,
    value.cliSessionLifetimeSeconds, value.workloadSessionLifetimeSeconds]
    .every(seconds => Number.isSafeInteger(seconds) && seconds > 0)
    && value.workloadSessionLifetimeSeconds <= value.cliSessionLifetimeSeconds
    && (value.maxSessionHours === undefined || Number.isInteger(value.maxSessionHours)
      && value.maxSessionHours >= 1 && value.maxSessionHours <= 24);
}

export function maxSessionHours(value: CliLoginLifetimes): number {
  return value.maxSessionHours ?? Math.min(24, Math.floor(value.workloadSessionLifetimeSeconds / 3600));
}
