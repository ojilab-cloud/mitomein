import type { StoreDatabase } from './index.js';

export interface ConsoleHypervGuest {
  readonly id: string;
  readonly host: string;
  readonly vm: string;
  readonly uid: string;
  readonly workload: string;
  readonly thumbprint: string;
  readonly createdAt: number;
  readonly revokedAt: number | null;
  readonly hostRevokedAt: number | null;
}
/** Owner-scoped metadata only; never return public keys, challenges or packets. */
export async function listConsoleHypervGuests(db: StoreDatabase, humanId: string): Promise<readonly ConsoleHypervGuest[]> {
  const rows = await db.prepare(`SELECT g.id, g.host_id AS host, g.vm_id AS vm, g.os_user AS uid,
    g.workload, g.thumbprint, g.created_at AS createdAt, g.revoked_at AS revokedAt, h.revoked_at AS hostRevokedAt
    FROM hyperv_guests g JOIN hyperv_hosts h ON h.id = g.host_id
    WHERE h.human_id = ? ORDER BY g.created_at, g.id`).bind(humanId).all<ConsoleHypervGuest>();
  return rows.results;
}
