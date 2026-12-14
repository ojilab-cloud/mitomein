/** Candidate H2 values only. No defaults or production environment adapter are supplied. */
export interface CliLoginLifetimes {
  readonly loginLifetimeSeconds: number;
  readonly codeLifetimeSeconds: number;
  readonly cliSessionLifetimeSeconds: number;
  readonly workloadSessionLifetimeSeconds: number;
}

export function validCliLoginLifetimes(value: CliLoginLifetimes | undefined): value is CliLoginLifetimes {
  return !!value && [value.loginLifetimeSeconds, value.codeLifetimeSeconds,
    value.cliSessionLifetimeSeconds, value.workloadSessionLifetimeSeconds]
    .every(seconds => Number.isSafeInteger(seconds) && seconds > 0)
    && value.workloadSessionLifetimeSeconds <= value.cliSessionLifetimeSeconds;
}
