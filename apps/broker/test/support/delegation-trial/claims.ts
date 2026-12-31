export const assertionType = 'da-trial-assertion+jws';
export type Principal = Readonly<{ issuer: string; subject: string }>;
export type Permission = Readonly<{ rprv: string; resource: string; operation: string }>;
export type Condition = Readonly<{ type: string; value: unknown }>;
export type Assertion = Readonly<{
  iss: string;
  aud: string;
  iat: number;
  exp: number;
  cnf: Readonly<{ jkt: string }>;
  delegation: Readonly<{
    id: string;
    delegator: Principal;
    delegatee: Principal;
    permission: Permission;
    conditions: readonly Condition[];
    // Mitomein trial metadata; not a common DA claim or evidence of Provider approval.
    approval: 'policy' | 'request';
  }>;
}>;

export function time(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

export function text(value: unknown): value is string {
  return typeof value === 'string' && value.length > 0 && value.isWellFormed();
}

export function object<K extends string>(value: unknown, ...keys: readonly K[]): value is Record<K, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
    && Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));
}

function principal(value: unknown): value is Principal {
  return object(value, 'issuer', 'subject') && text(value.issuer) && text(value.subject);
}

function permission(value: unknown): value is Permission {
  return object(value, 'rprv', 'resource', 'operation') && text(value.rprv) && text(value.resource) && text(value.operation);
}

export function isAssertion(value: unknown): value is Assertion {
  if (!object(value, 'iss', 'aud', 'iat', 'exp', 'cnf', 'delegation')) return false;
  const { iss, aud, iat, exp, cnf, delegation: d } = value;
  return text(iss) && text(aud) && time(iat) && time(exp) && iat < exp
    && object(cnf, 'jkt') && text(cnf.jkt)
    && object(d, 'id', 'delegator', 'delegatee', 'permission', 'conditions', 'approval')
    && text(d.id) && principal(d.delegator) && principal(d.delegatee) && permission(d.permission)
    && Array.isArray(d.conditions) && d.conditions.every(c => object(c, 'type', 'value') && text(c.type))
    && (d.approval === 'policy' || d.approval === 'request');
}
