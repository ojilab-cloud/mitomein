import { append, button, element } from "./requests/view.js";

export type ConsoleView = "pending" | "resolved" | "integrations" | "cli-login" | "delegation" | "policy";
export interface ConsoleNavigation {
  show(view: ConsoleView, actions: { pending(): void; resolved(): void; integrations(): void; delegation?: () => void; policy?: () => void; logout(): void }): void;
  hide(): void;
}

/** The shell owns navigation visibility, never the selected feature's DOM or input. */
export function mountShell(host: HTMLElement): { content: HTMLElement; navigation: ConsoleNavigation } {
  const document = host.ownerDocument;
  const shell = element(document, "div");
  shell.className = "app-shell";
  const header = element(document, "header");
  const seal = element(document, "img");
  seal.src = "/seal.svg";
  seal.alt = "";
  seal.width = 40;
  seal.height = 40;
  const toggle = button(document, "☰", () => setExpanded(!expanded));
  toggle.className = "navigation-toggle";
  toggle.setAttribute("aria-controls", "console-navigation");
  const brand = element(document, "strong", "Mitomein");
  append(header, toggle, seal, brand);
  const nav = element(document, "nav");
  nav.id = "console-navigation";
  nav.setAttribute("aria-label", "Console の表示");
  const content = element(document, "main");
  content.id = "console-content";
  content.tabIndex = -1;
  const skip = element(document, "a", "本文へ移動");
  skip.href = "#console-content";
  skip.className = "skip-link";
  const backdrop = button(document, "", () => { close(); toggle.focus(); });
  backdrop.className = "navigation-backdrop";
  backdrop.setAttribute("aria-label", "ナビゲーションを閉じる");
  backdrop.tabIndex = -1;
  const mobile = document.defaultView?.matchMedia?.("(max-width: 640px)");
  let expanded = !mobile?.matches;
  let authenticated = false;
  let actions: Parameters<ConsoleNavigation["show"]>[1];
  const authorityGroup = element(document, "div");
  authorityGroup.className = "authority-navigation"; authorityGroup.hidden = true;
  const authorityTitle = element(document, "span", "権限"); authorityTitle.className = "nav-label";
  append(authorityGroup, authorityTitle);
  const items = new Map<ConsoleView, HTMLButtonElement>();
  for (const [view, label, icon] of [
    ["pending", "承認待ち", "○"], ["resolved", "判断の履歴", "◷"],
    ["integrations", "外部連携", "◇"], ["delegation", "委譲権限", "⚿"], ["policy", "ポリシー", "≡"], ["cli-login", "CLI ログイン", "⌘"],
  ] as const) {
    const item = button(document, "", () => {
      if (!authenticated) return;
      if (view !== "cli-login") actions[view]?.();
      if (mobile?.matches) { close(); content.focus(); }
    });
    item.setAttribute("aria-label", label);
    item.hidden = view === "delegation" || view === "policy" || view === "cli-login";
    item.title = label;
    const symbol = element(document, "span", icon);
    symbol.className = "nav-icon";
    symbol.setAttribute("aria-hidden", "true");
    const text = element(document, "span", label);
    text.className = "nav-label";
    append(item, symbol, text);
    items.set(view, item);
    if (view === "delegation" || view === "policy") { append(authorityGroup, item); if (view === "delegation") append(nav, authorityGroup); }
    else append(nav, item);
  }
  const logout = button(document, "", () => { if (authenticated) actions.logout(); });
  logout.setAttribute("aria-label", "ログアウト");
  logout.title = "ログアウト";
  const logoutIcon = element(document, "span", "⇥");
  logoutIcon.className = "nav-icon";
  logoutIcon.setAttribute("aria-hidden", "true");
  const logoutText = element(document, "span", "ログアウト");
  logoutText.className = "nav-label";
  append(logout, logoutIcon, logoutText);
  append(nav, logout);
  function setExpanded(value: boolean): void {
    expanded = value;
    shell.setAttribute("data-expanded", String(expanded));
    shell.setAttribute("data-authenticated", String(authenticated));
    toggle.hidden = !authenticated;
    toggle.setAttribute("aria-expanded", String(expanded));
    toggle.setAttribute("aria-label", mobile?.matches
      ? (expanded ? "ナビゲーションを閉じる" : "ナビゲーションを開く")
      : (expanded ? "サイドバーを折りたたむ" : "サイドバーを展開"));
    nav.hidden = !authenticated || (!!mobile?.matches && !expanded);
    backdrop.hidden = !authenticated || !mobile?.matches || !expanded;
    content.inert = authenticated && !!mobile?.matches && expanded;
    skip.hidden = content.inert;
  }
  function close(): void { setExpanded(false); }
  shell.addEventListener("keydown", event => {
    if (event.key === "Escape" && expanded && authenticated) { close(); toggle.focus(); }
  });
  mobile?.addEventListener("change", () => setExpanded(!mobile.matches));
  append(shell, skip, header, nav, backdrop, content);
  host.replaceChildren(shell);
  setExpanded(expanded);
  return { content, navigation: {
    show(view, handlers) {
      authenticated = true;
      actions = handlers;
      authorityGroup.hidden = handlers.delegation === undefined;
      for (const [key, item] of items) {
        item.setAttribute("aria-current", key === view ? "page" : "false");
        item.hidden = (key === "cli-login" && view !== "cli-login") || ((key === "delegation" || key === "policy") && handlers[key] === undefined);
      }
      setExpanded(expanded);
    },
    hide() { authenticated = false; setExpanded(!mobile?.matches); },
  } };
}
