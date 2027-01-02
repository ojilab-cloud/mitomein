import { createEffect, createSignal, onCleanup, type JSX } from "solid-js";
import { messages as assertion } from "./assertions/strings.js";
import { paths, remember } from "./routes.js";

export function Layout(props: { authenticated: boolean; view: keyof typeof paths | "cli-login" | "assertion-request"; policyAvailable: boolean; assertionsAvailable?: boolean; logout: () => void; children: JSX.Element }) {
  const media = window.matchMedia?.("(max-width: 640px)");
  const [mobile, setMobile] = createSignal(media?.matches ?? false);
  const [expanded, setExpanded] = createSignal(!mobile());
  let toggle!: HTMLButtonElement;
  let content!: HTMLElement;
  let active = true;
  const modal = () => props.authenticated && mobile() && expanded();
  const close = () => setExpanded(false);
  const mediaChanged = () => { setMobile(media!.matches); setExpanded(!media!.matches); };
  media?.addEventListener("change", mediaChanged);
  onCleanup(() => { active = false; media?.removeEventListener("change", mediaChanged); });
  createEffect(() => { if (!props.authenticated) setExpanded(!mobile()); });
  const label = () => mobile() ? (expanded() ? "ナビゲーションを閉じる" : "ナビゲーションを開く") : (expanded() ? "サイドバーを折りたたむ" : "サイドバーを展開");
  function selected(event: MouseEvent): void {
    if (!active || event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    // An explicit trip home is not the return from the login provider.
    if (!props.authenticated) remember(null);
    else if (mobile()) { close(); content.focus(); }
  }
  const item = (view: keyof typeof paths, name: string, icon: string) => <a
    href={paths[view]} aria-label={name} title={name} aria-current={props.view === view ? "page" : "false"}
    hidden={(view === "policy" || view === "permission-sets") && !props.policyAvailable} on:click={selected}>
    <span class="nav-icon" aria-hidden="true">{icon}</span><span class="nav-label">{name}</span>
  </a>;
  return <div class="app-shell" data-expanded={String(expanded())} data-authenticated={String(props.authenticated)} on:keydown={event => {
    if (active && event.key === "Escape" && expanded() && props.authenticated) { close(); toggle.focus(); }
  }}>
    <a href="#console-content" class="skip-link" hidden={modal()}>本文へ移動</a>
    <header>
      <button ref={toggle} type="button" class="navigation-toggle" aria-controls="console-navigation" aria-expanded={expanded()} aria-label={label()} hidden={!props.authenticated} on:click={() => { if (active && props.authenticated) setExpanded(value => !value); }}>☰</button>
      <a class="brand" href={paths.home} on:click={selected}>
        <img src="/seal.svg" alt="" width="40" height="40" /><strong>Mitomein</strong>
      </a>
    </header>
    <nav id="console-navigation" aria-label="Console の表示" hidden={!props.authenticated || (mobile() && !expanded())}>
      {item("home", "概要", "⌂")}{item("pending", "承認待ち", "○")}{item("resolved", "判断の履歴", "◷")}
      {item("tokens", "トークン", "▣")}{item("sessions", "CLI セッション", "⌘")}{item("integrations", "外部連携", "◇")}{item("hyperv-hosts", "Hyper-V ホスト", "▱")}{item("hyperv-guests", "Hyper-V ゲスト", "▱")}
      <div class="authority-navigation" hidden={!props.policyAvailable}><span class="nav-label">権限</span>{item("policy", "ポリシー", "≡")}{item("permission-sets", "Permission Sets", "▤")}</div>
      <div class="authority-navigation" hidden={!props.assertionsAvailable}><span class="nav-label">{assertion.group}</span>{item("assertion-policies", assertion.policies, "≡")}{item("assertion-pending", assertion.pending, "○")}{item("assertion-history", assertion.history, "◷")}</div>
      <span aria-label="CLI ログイン" title="CLI ログイン" aria-current={props.view === "cli-login" ? "page" : "false"} hidden={props.view !== "cli-login"}><span class="nav-icon" aria-hidden="true">⌘</span><span class="nav-label">CLI ログイン</span></span>
      <button type="button" aria-label="ログアウト" title="ログアウト" on:click={() => { if (active && props.authenticated) props.logout(); }}><span class="nav-icon" aria-hidden="true">→</span><span class="nav-label">ログアウト</span></button>
    </nav>
    <button type="button" class="navigation-backdrop" aria-label="ナビゲーションを閉じる" tabIndex={-1} hidden={!modal()} on:click={() => { if (active) { close(); toggle.focus(); } }} />
    <main ref={content} id="console-content" tabIndex={-1} inert={modal()}>{props.children}</main>
  </div>;
}
