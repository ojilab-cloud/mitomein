import { hashCredential, type ConsoleLoginStore, type ConsoleSession } from '../store/login.js';

export type { ConsoleSession } from '../store/login.js';
export const CONSOLE_SESSION_COOKIE = '__Host-mitomein-session';
export const CONSOLE_LOGIN_COOKIE = '__Host-mitomein-login';

/** Reject duplicate or malformed credentials instead of choosing one interpretation. */
export function credentialCookie(request: Request, name: string): string | undefined {
  const matches = (request.headers.get('Cookie') ?? '').split(';').map(v => v.trim())
    .filter(v => v.split('=', 1)[0] === name);
  if (matches.length !== 1) return undefined;
  const value = matches[0]!.slice(name.length + 1);
  return /^[A-Za-z0-9_-]{43}$/.test(value) ? value : undefined;
}

/** Authentication only. Human authorization for each request remains the decision handler's responsibility. */
export async function readConsoleSession(
  request: Request, store: ConsoleLoginStore, now: number,
): Promise<ConsoleSession | undefined> {
  const token = credentialCookie(request, CONSOLE_SESSION_COOKIE);
  return token ? store.session(await hashCredential(token), now) : undefined;
}

/** Every Cookie-authenticated mutation must pass this before reading or changing application state. */
export function checkConsoleMutation(request: Request, consoleOrigin: string): boolean {
  try {
    const origin = new URL(consoleOrigin);
    return origin.protocol === 'https:' && origin.origin === consoleOrigin &&
      new URL(request.url).origin === consoleOrigin &&
      request.headers.get('Origin') === consoleOrigin &&
      request.headers.get('Content-Type')?.split(';', 1)[0]?.trim().toLowerCase() === 'application/json';
  } catch {
    return false;
  }
}
