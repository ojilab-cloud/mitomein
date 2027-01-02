type Parser<T> = (value: unknown) => T;
function object(value: unknown): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) throw Error("Invalid audit object");
  return value as Record<string, unknown>;
}
function shape<T extends Record<string, Parser<unknown>>>(parsers: T) {
  return (value: unknown): { [K in keyof T]: ReturnType<T[K]> } => {
    const row = object(value);
    if (Object.keys(row).length !== Object.keys(parsers).length || Object.keys(row).some(key => !Object.hasOwn(parsers, key))) throw Error("Unexpected audit members");
    return Object.fromEntries(Object.entries(parsers).map(([key, parse]) => [key, parse(row[key])])) as { [K in keyof T]: ReturnType<T[K]> };
  };
}
const text = (value: unknown): string => { if (typeof value !== "string" || !value.length || !value.isWellFormed()) throw Error("Invalid audit text"); return value; };
const seconds = (value: unknown): number => { if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) throw Error("Invalid audit time"); return value; };
const positive = (value: unknown) => { const n = seconds(value); if (!n) throw Error("Invalid positive number"); return n; };
const nullable = <T>(parse: Parser<T>) => (value: unknown): T | null => value === null ? null : parse(value);
const list = <T>(parse: Parser<T>) => (value: unknown): T[] => { if (!Array.isArray(value)) throw Error("Invalid audit list"); return value.map(parse); };
const oneOf = <T extends string>(...values: T[]) => (value: unknown): T => { if (!values.includes(value as T)) throw Error("Invalid audit state"); return value as T; };
const capability = shape({ resource: text, operation: text });
const actor = shape({ humanId: text, sessionId: text, at: seconds });
const github = shape({ installationId: positive, organizationId: positive, repositoryIds: list(positive), permissions(value: unknown) {
  return Object.fromEntries(Object.entries(object(value)).map(([key, level]) => [text(key), oneOf("read", "write")(level)]));
} });
const condition = (value: unknown) => {
  const row = object(value);
  return row.kind === "cli" ? shape({ kind: oneOf("cli") })(row) : shape({ kind: oneOf("cli-session"), sessionId: text })(row);
};
const issuance = shape({ id: text, state: oneOf("claimed", "issued", "unknown", "delivered", "failed"), claimedAt: seconds,
  providerResultAt: nullable(seconds), expiresAt: nullable(seconds), deliveredAt: nullable(seconds),
  withheldReason: nullable(oneOf("scope-mismatch", "expiry-out-of-range", "basis-changed")), withheldAt: nullable(seconds),
  revocationState: oneOf("not_requested", "requested", "confirmed", "failed", "unknown"),
  revocationActor: nullable(oneOf("broker", "recipient")), revocationUpdatedAt: nullable(seconds) });
function parseIssuance(value: unknown) {
  const row = issuance(value);
  if ((row.state === "issued" || row.state === "delivered") && (row.expiresAt === null || row.providerResultAt === null)
    || (row.state === "delivered") !== (row.deliveredAt !== null)
    || row.revocationState !== "not_requested" && (row.revocationActor === null || row.revocationUpdatedAt === null)) throw Error("Unconfirmed issuance result");
  return row;
}
const ground = shape({ issuer: text, delegationId: text, requestId: text, policyId: text,
  approvalBasis: nullable(oneOf("approved", "permit")),
  approvalRequired(value: unknown) { if (typeof value !== "boolean") throw Error("Invalid approval requirement"); return value; },
  permission: shape({ rprv: text, resource: text, operation: text }) });
export function parseGrounds(value: unknown) {
  const grounds = list(item => ground({ approvalBasis: null, ...object(item) }))(value);
  if (!grounds.length) throw Error("Missing issuance grounds");
  return grounds;
}
const issuanceAudit = shape({ kind: oneOf("issuance"), issuance: parseIssuance, grounds: parseGrounds, authorityEvidence: oneOf("not_recorded") });
export const parseAudit = shape({
  request: shape({ id: text, contentHash: text, workload: text, delegator: text, recipient: text, intent: text, environment: text,
    github: nullable(github), capabilities: list(capability), createdAt: seconds,
    state: oneOf("pending", "approved", "rejected", "expired", "cancelled"), resolvedAt: nullable(seconds) }),
  decision: nullable(shape({ id: text, status: oneOf("evaluated", "failed"), outcome: nullable(oneOf("permit", "require_approval", "deny")), reason: text, evaluatedAt: seconds })),
  policies: list(shape({ id: text, name: text, condition, rule: oneOf("Permit", "ApprovalRequest"), expiresAt: nullable(seconds),
    maxGrantDuration: positive, createdAt: seconds, revokedAt: nullable(seconds), capabilities: list(capability),
    permissionSet: shape({ id: text, name: text, permissions: list(shape({ provider: oneOf("github"), resource: text, operation: text })) }),
    creation: nullable(actor), revocation: nullable(actor) })),
  approval: nullable(shape({ humanId: text, sessionId: text, at: seconds, revokedAt: nullable(seconds) })),
  resolution: nullable(actor),
  grant: nullable(shape({ id: text, expiresAt: seconds, maxIssuances: positive, revokedAt: nullable(seconds) })),
  issuances: list(parseIssuance),
  authorityEvidence: oneOf("not_recorded"),
});
export type Audit = ReturnType<typeof parseAudit>;
const historyFields = { id: text, createdAt: seconds, status: nullable(oneOf("evaluated", "failed")),
  outcome: nullable(oneOf("permit", "require_approval", "deny")), issuanceCount: seconds };
const requestRow = shape(historyFields);
const issuanceRow = shape({ ...historyFields, kind: oneOf("issuance") });
export const parseHistory = shape({ rows: list(value => {
  if (!("kind" in object(value))) return { ...requestRow(value), kind: "request" as const };
  const row = issuanceRow(value);
  if (row.status !== null || row.outcome !== null || row.issuanceCount !== 1) throw Error("Invalid issuance summary");
  return row;
}), next: nullable(text) });

export function parseTrail(value: unknown, id: string, kind: "request" | "issuance") {
  if (!("kind" in object(value))) return validateAudit(value, id, kind);
  const audit = issuanceAudit(value);
  if (kind !== "issuance" || audit.issuance.id !== id) throw Error("Audit target mismatch");
  return audit;
}

export function validateAudit(value: unknown, id: string, kind: "request" | "issuance"): Audit {
  const audit = parseAudit(value);
  if (kind === "request" ? audit.request.id !== id : !audit.issuances.some(row => row.id === id)) throw Error("Audit target mismatch");
  if (audit.decision && (audit.decision.status === "failed") !== (audit.decision.outcome === null)) throw Error("Invalid decision result");
  if (audit.decision?.outcome === "permit" && audit.approval !== null) throw Error("Unexpected individual approval");
  if (audit.approval && (audit.decision?.outcome !== "require_approval" || audit.approval.humanId !== audit.request.delegator)) throw Error("Invalid approval basis");
  if (audit.grant && (!audit.decision || !["permit", "require_approval"].includes(audit.decision.outcome ?? "")
    || audit.decision.outcome === "require_approval" && !audit.approval)) throw Error("Invalid Grant basis");
  if (!audit.grant && audit.issuances.length) throw Error("Issuance without Grant");
  return audit;
}
