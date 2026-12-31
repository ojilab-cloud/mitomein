import type { Miniflare } from 'miniflare';
export { DaD1Store as LocalDaStore } from '../../../src/store/da.js';
export type LocalD1 = Awaited<ReturnType<Miniflare['getD1Database']>>;
