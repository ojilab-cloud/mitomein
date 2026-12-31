import { parseLocator } from "./requests/model.js";

export const paths = { home: "/", tokens: "/tokens", sessions: "/cli-sessions", "hyperv-hosts": "/hyperv-hosts", "hyperv-guests": "/hyperv-guests", webauthn: "/webauthn", pending: "/requests", resolved: "/requests/history", integrations: "/integrations", policy: "/policies", "permission-sets": "/permission-sets" } as const;
type Page = keyof typeof paths;
export type Route = { kind: Page } | NonNullable<ReturnType<typeof parseLocator>>;
const pages = new Map<string, Page>(Object.entries(paths).map(([page, path]) => [path, page as Page]));
const returnKey = "mitomein.console.return-fragment";

export function remember(destination: string | null): void {
  try {
    if (destination === null) sessionStorage.removeItem(returnKey);
    else sessionStorage.setItem(returnKey, destination);
  } catch { /* Storage is optional. Never persist approval content elsewhere. */ }
}

export function replacePath(path: string): void {
  try { history.replaceState(null, "", path); }
  catch { /* A sandbox can prohibit URL replacement. A locator grants no authority. */ }
}

export function initialRoute(): Route {
  let saved: string | null = null;
  try { saved = sessionStorage.getItem(returnKey); sessionStorage.removeItem(returnKey); }
  catch { saved = null; }
  const { pathname, hash, search } = location;
  const resume = pathname === "/" && !hash && !search ? saved ?? "" : "";
  const target = parseLocator(hash || resume);
  const page = target ? "pending" : pages.get(resume) ?? pages.get(pathname) ?? "home";
  if (pathname === "/" || hash && hash !== "#console-content") {
    replacePath(paths[page] + search + (hash === "#console-content" ? hash : ""));
  }
  return target ?? { kind: page };
}

export function listen(show: (route: Route) => void): () => void {
  const navigation = window.navigation;
  function navigate(event: NavigateEvent): void {
    if (!event.canIntercept || event.navigationType === "reload" || event.downloadRequest !== null || event.formData !== null) return;
    const url = new URL(event.destination.url);
    if (url.origin !== location.origin || url.search) return;
    // Dropping the query of the current page with replacePath is not a move to another page.
    if (event.navigationType === "replace" && location.search && url.pathname === location.pathname) return;
    const locator = url.pathname === "/" ? parseLocator(url.hash) : null;
    const page = pages.get(url.pathname);
    if (!locator && (!page || url.hash || event.hashChange)) return;
    event.intercept({ focusReset: "manual", handler: async () => {
      if (event.signal.aborted) return;
      if (locator) replacePath(paths.pending);
      show(locator ?? { kind: page! });
      document.getElementById("console-content")?.focus({ preventScroll: true });
    } });
  }
  // From /, a fragment-only request link does not reload the document.
  function followFragment(): void {
    if (location.pathname !== "/") return;
    const locator = parseLocator(location.hash);
    if (!locator) return;
    replacePath(paths.pending);
    show(locator);
    document.getElementById("console-content")?.focus();
  }
  if (!navigation) {
    window.addEventListener("hashchange", followFragment);
    return () => window.removeEventListener("hashchange", followFragment);
  }
  navigation.addEventListener("navigate", navigate);
  return () => navigation.removeEventListener("navigate", navigate);
}
